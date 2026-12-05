//! BTQ Dilithium multisig M-of-N sobre P2MR (BIP 360) — Fase 2.
//!
//! Implementa el esquema de **hoja acumuladora** de producción de btq-core
//! (`btq-multisig/src/multisig.cpp`, `GetScriptForDilithiumThreshold`), NO el
//! `OP_CHECKMULTISIGDILITHIUM` legacy. Firmas ML-DSA-87 (BTQ Core v0.6.0-testnet).

use crate::btq::{
    compact_size, tagged_hash, BtqDilithiumAddress, BtqNetwork, BtqTransaction, CONTROL_BLOCK,
    LEAF_VERSION, MAX_PUBKEYS_PER_MULTISIG, OP_ADD, OP_CHECKSIGDILITHIUM, OP_FROMALTSTACK,
    OP_GREATERTHANOREQUAL, OP_TOALTSTACK, SIGHASH_ALL,
};
use crate::dilithium::{btq_verify_raw, BtqDilithiumKeyPair};

/// Tamaño de pubkey ML-DSA-87 (Dilithium5, BTQ Core v0.6.0).
pub const DILITHIUM_PUBKEY_SIZE: usize = 2592;
/// Tamaño de firma cruda ML-DSA-87.
pub const DILITHIUM_SIG_RAW_SIZE: usize = 4627;
/// Tamaño de firma con byte de sighash (valor PSBT / witness).
pub const DILITHIUM_SIG_WITH_HASHTYPE_SIZE: usize = 4628;

/// Política multisig m-of-n: umbral + pubkeys en orden de script + red.
#[derive(Debug, Clone)]
pub struct BtqMultisigPolicy {
    pub threshold: u8,
    pub pubkeys: Vec<Vec<u8>>,
    pub network: BtqNetwork,
}

impl BtqMultisigPolicy {
    pub fn new(threshold: u8, pubkeys: Vec<Vec<u8>>, network: BtqNetwork) -> Result<Self, String> {
        let n = pubkeys.len();
        if n == 0 {
            return Err("multisig requires at least one pubkey".into());
        }
        if n > MAX_PUBKEYS_PER_MULTISIG {
            return Err(format!(
                "too many pubkeys: {} > {}",
                n, MAX_PUBKEYS_PER_MULTISIG
            ));
        }
        if threshold == 0 || threshold as usize > n {
            return Err(format!(
                "invalid threshold {} for {} keys (must be 1..={})",
                threshold, n, n
            ));
        }
        if threshold > 16 {
            return Err("threshold > 16 not encodable as OP_m".into());
        }
        for (i, pk) in pubkeys.iter().enumerate() {
            if pk.len() != DILITHIUM_PUBKEY_SIZE {
                return Err(format!(
                    "pubkey[{}] must be {} bytes (ML-DSA-87), got {}",
                    i,
                    DILITHIUM_PUBKEY_SIZE,
                    pk.len()
                ));
            }
        }
        Ok(BtqMultisigPolicy {
            threshold,
            pubkeys,
            network,
        })
    }

    pub fn num_keys(&self) -> usize {
        self.pubkeys.len()
    }

    pub fn leaf_script(&self) -> Vec<u8> {
        let mut script = Vec::new();
        script.push(0x00); // OP_0
        for pk in &self.pubkeys {
            script.push(OP_TOALTSTACK);
            push_data(&mut script, pk);
            script.push(OP_CHECKSIGDILITHIUM);
            script.push(OP_FROMALTSTACK);
            script.push(OP_ADD);
        }
        script.push(0x50 + self.threshold);
        script.push(OP_GREATERTHANOREQUAL);
        script
    }

    pub fn merkle_root(&self) -> [u8; 32] {
        let leaf_script = self.leaf_script();
        let mut leaf_data = Vec::new();
        leaf_data.push(LEAF_VERSION);
        leaf_data.extend_from_slice(&compact_size(leaf_script.len() as u64));
        leaf_data.extend_from_slice(&leaf_script);
        tagged_hash(b"TapLeaf", &[&leaf_data])
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        self.merkle_root()
    }

    pub fn address(&self) -> BtqDilithiumAddress {
        BtqDilithiumAddress {
            merkle_root: self.merkle_root(),
            network: self.network,
        }
    }

    pub fn control_block(&self) -> Vec<u8> {
        vec![CONTROL_BLOCK]
    }

    pub fn key_index(&self, pubkey: &[u8]) -> Option<usize> {
        self.pubkeys.iter().position(|pk| pk == pubkey)
    }
}

/// Firma parcial Dilithium de un co-firmante para un input P2MR.
#[derive(Debug, Clone)]
pub struct DilithiumPartialSig {
    /// Pubkey ML-DSA-87 del firmante (2,592 B).
    pub pubkey: Vec<u8>,
    /// Firma con byte de sighash: 4,627 B sig + 1 B SIGHASH_ALL = 4,628 B.
    pub signature: Vec<u8>,
}

impl DilithiumPartialSig {
    pub fn sig_raw(&self) -> &[u8] {
        &self.signature[..DILITHIUM_SIG_RAW_SIZE]
    }

    pub fn sighash_type(&self) -> u8 {
        self.signature[DILITHIUM_SIG_RAW_SIZE]
    }
}

/// Firma un input P2MR multisig con una clave, produciendo una firma parcial.
pub fn sign_input(
    tx: &BtqTransaction,
    input_index: usize,
    policy: &BtqMultisigPolicy,
    keypair: &BtqDilithiumKeyPair,
) -> Result<DilithiumPartialSig, String> {
    let pubkey = keypair.public_key_bytes();
    if policy.key_index(&pubkey).is_none() {
        return Err("signing key is not part of the multisig policy".into());
    }
    if input_index >= tx.inputs.len() {
        return Err(format!("input_index {} out of range", input_index));
    }

    let leaf_script = policy.leaf_script();
    let sighash = tx.sighash(input_index, &leaf_script, SIGHASH_ALL);
    let mut signature = keypair.sign(&sighash);
    if signature.len() != DILITHIUM_SIG_RAW_SIZE {
        return Err(format!(
            "unexpected signature size {} (expected {})",
            signature.len(),
            DILITHIUM_SIG_RAW_SIZE
        ));
    }
    signature.push(SIGHASH_ALL);

    Ok(DilithiumPartialSig { pubkey, signature })
}

/// Verifica una firma parcial contra el sighash del input y la política.
pub fn verify_partial_sig(
    tx: &BtqTransaction,
    input_index: usize,
    policy: &BtqMultisigPolicy,
    partial: &DilithiumPartialSig,
) -> Result<(), String> {
    if policy.key_index(&partial.pubkey).is_none() {
        return Err("PSBT_DILITHIUM_SIG_UNAUTHORIZED: pubkey not in policy".into());
    }
    if partial.signature.len() != DILITHIUM_SIG_WITH_HASHTYPE_SIZE {
        return Err(format!(
            "PSBT_DILITHIUM_SIG_INVALID: sig must be {} bytes, got {}",
            DILITHIUM_SIG_WITH_HASHTYPE_SIZE,
            partial.signature.len()
        ));
    }
    if partial.sighash_type() != SIGHASH_ALL {
        return Err(format!(
            "PSBT_DILITHIUM_SIGHASH_UNSUPPORTED: 0x{:02x} (only 0x01 allowed)",
            partial.sighash_type()
        ));
    }
    let leaf_script = policy.leaf_script();
    let sighash = tx.sighash(input_index, &leaf_script, SIGHASH_ALL);
    if !btq_verify_raw(&partial.pubkey, &sighash, partial.sig_raw()) {
        return Err("PSBT_DILITHIUM_SIG_INVALID: signature verification failed".into());
    }
    Ok(())
}

/// Finaliza el witness de un input multisig a partir de firmas parciales.
pub fn finalize_witness(
    tx: &BtqTransaction,
    input_index: usize,
    policy: &BtqMultisigPolicy,
    partial_sigs: &[DilithiumPartialSig],
) -> Result<Vec<Vec<u8>>, String> {
    let mut by_key: Vec<Option<&DilithiumPartialSig>> = vec![None; policy.num_keys()];
    for partial in partial_sigs {
        verify_partial_sig(tx, input_index, policy, partial)?;
        let idx = policy
            .key_index(&partial.pubkey)
            .ok_or("pubkey not in policy")?;
        if by_key[idx].is_some() {
            return Err("duplicate partial signature for the same key".into());
        }
        by_key[idx] = Some(partial);
    }

    let valid_count = by_key.iter().filter(|s| s.is_some()).count();
    if valid_count < policy.threshold as usize {
        return Err(format!(
            "not enough valid signatures: {} < {}",
            valid_count, policy.threshold
        ));
    }

    let mut witness = Vec::new();
    for slot in by_key.iter().rev() {
        match slot {
            Some(partial) => witness.push(partial.signature.clone()),
            None => witness.push(Vec::new()),
        }
    }
    witness.push(policy.leaf_script());
    witness.push(policy.control_block());
    Ok(witness)
}

fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 0x4c {
        script.push(len as u8);
    } else if len <= 0xff {
        script.push(0x4c);
        script.push(len as u8);
    } else if len <= 0xffff {
        script.push(0x4d);
        script.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        script.push(0x4e);
        script.extend_from_slice(&(len as u32).to_le_bytes());
    }
    script.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btq::BtqNetwork;

    fn keypair(seed_byte: u8) -> BtqDilithiumKeyPair {
        BtqDilithiumKeyPair::from_seed(&[seed_byte; 48])
    }

    fn policy_2of3() -> (BtqMultisigPolicy, Vec<BtqDilithiumKeyPair>) {
        let kps = [keypair(0x01), keypair(0x02), keypair(0x03)];
        let pubkeys = kps.iter().map(|k| k.public_key_bytes()).collect();
        let policy = BtqMultisigPolicy::new(2, pubkeys, BtqNetwork::Testnet).unwrap();
        (policy, kps.to_vec())
    }

    fn sample_tx(policy: &BtqMultisigPolicy) -> BtqTransaction {
        let addr = policy.address();
        let mut tx = BtqTransaction::new();
        let spk = {
            let mut s = vec![0x52, 0x20];
            s.extend_from_slice(&addr.merkle_root);
            s
        };
        tx.add_input([0x11u8; 32], 0, 100_000, spk);
        tx.add_output(90_000, addr.witness_program());
        tx
    }

    #[test]
    fn test_policy_validation() {
        let kps = [keypair(0x01), keypair(0x02), keypair(0x03)];
        let pubkeys: Vec<Vec<u8>> = kps.iter().map(|k| k.public_key_bytes()).collect();
        assert!(BtqMultisigPolicy::new(2, pubkeys.clone(), BtqNetwork::Testnet).is_ok());
        assert!(BtqMultisigPolicy::new(0, pubkeys.clone(), BtqNetwork::Testnet).is_err());
        assert!(BtqMultisigPolicy::new(4, pubkeys.clone(), BtqNetwork::Testnet).is_err());
        let bad = vec![vec![0u8; 33]];
        assert!(BtqMultisigPolicy::new(1, bad, BtqNetwork::Testnet).is_err());
    }

    #[test]
    fn test_leaf_script_structure() {
        let (policy, _) = policy_2of3();
        let script = policy.leaf_script();
        assert_eq!(script[0], 0x00);
        assert_eq!(script[script.len() - 2], 0x52);
        assert_eq!(script[script.len() - 1], OP_GREATERTHANOREQUAL);
        // 3 pubkeys de 2592 B → script ~ 1 + 3*(1+3+2592+1+1+1) + 2 = 7800
        assert!(script.len() > 7700);
        assert!(script.len() < 7900);
    }

    #[test]
    fn test_leaf_script_deterministic() {
        let (policy, _) = policy_2of3();
        assert_eq!(policy.leaf_script(), policy.leaf_script());
        assert_eq!(policy.merkle_root(), policy.merkle_root());
    }

    #[test]
    fn test_key_order_matters() {
        let kps = [keypair(0x01), keypair(0x02), keypair(0x03)];
        let pk: Vec<Vec<u8>> = kps.iter().map(|k| k.public_key_bytes()).collect();
        let p1 = BtqMultisigPolicy::new(2, pk.clone(), BtqNetwork::Testnet).unwrap();
        let mut reversed = pk.clone();
        reversed.reverse();
        let p2 = BtqMultisigPolicy::new(2, reversed, BtqNetwork::Testnet).unwrap();
        assert_ne!(p1.merkle_root(), p2.merkle_root());
    }

    #[test]
    fn test_address_bech32m_roundtrip() {
        let (policy, _) = policy_2of3();
        let addr = policy.address();
        let encoded = addr.to_bech32m().unwrap();
        assert!(encoded.starts_with("tbtq1z"));
        let decoded = BtqDilithiumAddress::from_bech32m(&encoded).unwrap();
        assert_eq!(decoded.merkle_root, addr.merkle_root);
    }

    #[test]
    fn test_control_block_single_byte() {
        let (policy, _) = policy_2of3();
        assert_eq!(policy.control_block(), vec![0xc1]);
    }

    #[test]
    fn test_sign_and_verify_partial() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let partial = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        assert_eq!(partial.signature.len(), 4628);
        assert_eq!(partial.sighash_type(), SIGHASH_ALL);
        assert!(verify_partial_sig(&tx, 0, &policy, &partial).is_ok());
    }

    #[test]
    fn test_sign_rejects_unauthorized_key() {
        let (policy, _) = policy_2of3();
        let tx = sample_tx(&policy);
        let outsider = keypair(0x99);
        assert!(sign_input(&tx, 0, &policy, &outsider).is_err());
    }

    #[test]
    fn test_finalize_2of3_witness_layout() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        let sig_b = sign_input(&tx, 0, &policy, &kps[1]).unwrap();
        let witness = finalize_witness(&tx, 0, &policy, &[sig_a, sig_b]).unwrap();

        assert_eq!(witness.len(), 5);
        assert!(witness[0].is_empty()); // key 2 unsigned
        assert_eq!(witness[1].len(), 4628); // sig_B
        assert_eq!(witness[2].len(), 4628); // sig_A
        assert_eq!(witness[3], policy.leaf_script());
        assert_eq!(witness[4], vec![0xc1]);
    }

    #[test]
    fn test_finalize_insufficient_sigs() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        assert!(finalize_witness(&tx, 0, &policy, &[sig_a]).is_err());
    }

    #[test]
    fn test_finalize_rejects_tampered_sig() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let mut sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        let sig_b = sign_input(&tx, 0, &policy, &kps[1]).unwrap();
        sig_a.signature[0] ^= 0xff;
        assert!(finalize_witness(&tx, 0, &policy, &[sig_a, sig_b]).is_err());
    }

    #[test]
    fn test_finalize_rejects_wrong_sighash_type() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let mut sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        let sig_b = sign_input(&tx, 0, &policy, &kps[1]).unwrap();
        let last = sig_a.signature.len() - 1;
        sig_a.signature[last] = 0x02;
        assert!(finalize_witness(&tx, 0, &policy, &[sig_a, sig_b]).is_err());
    }

    #[test]
    fn test_finalize_3of3_all_signed() {
        let kps = [keypair(0x01), keypair(0x02), keypair(0x03)];
        let pubkeys = kps.iter().map(|k| k.public_key_bytes()).collect();
        let policy = BtqMultisigPolicy::new(3, pubkeys, BtqNetwork::Testnet).unwrap();
        let tx = sample_tx(&policy);
        let sigs: Vec<DilithiumPartialSig> = kps
            .iter()
            .map(|k| sign_input(&tx, 0, &policy, k).unwrap())
            .collect();
        let witness = finalize_witness(&tx, 0, &policy, &sigs).unwrap();
        assert_eq!(witness.len(), 5);
        assert_eq!(witness[0].len(), 4628);
        assert_eq!(witness[1].len(), 4628);
        assert_eq!(witness[2].len(), 4628);
    }
}
