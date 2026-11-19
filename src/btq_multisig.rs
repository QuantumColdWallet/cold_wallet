//! BTQ Dilithium multisig M-of-N sobre P2MR (BIP 360) — Fase 2.
//!
//! Implementa el esquema de **hoja acumuladora** de producción de btq-core
//! (`btq-multisig/src/multisig.cpp`, `GetScriptForDilithiumThreshold`), NO el
//! `OP_CHECKMULTISIGDILITHIUM` legacy. Referencia normativa:
//! `doc-btq/DILITHIUM_PSBT_DESIGN.md` §2.2 y Apéndice A.
//!
//! ## Hoja acumuladora (m-of-n)
//!
//! ```text
//! OP_0                                     # acc = 0
//! for each pubkey pk[k] in script order:
//!   OP_TOALTSTACK <pk[k]> OP_CHECKSIGDILITHIUM OP_FROMALTSTACK OP_ADD
//! OP_m OP_GREATERTHANOREQUAL               # acc >= m
//! ```
//!
//! Cada clave no firmante aporta un slot de firma **vacío** (semántica
//! `OP_CHECKSIGADD` de BIP342). El orden de las pubkeys en el script es el
//! orden dado por los co-firmantes (no sorted): todos deben registrar el mismo
//! `m` y las mismas pubkeys en el mismo orden (`createdilithiummultisig`).
//!
//! ## Witness stack (normativo, `finalize.cpp`)
//!
//! ```text
//! [sig[n-1], …, sig[1], sig[0], leaf_script, control_block]
//! ```
//!
//! `sig[k]` = 2,421 B (2,420 sig + 1 sighash) si la clave `k` firmó, o vector
//! vacío si no. La clave 0 se procesa primero → su slot queda **arriba** de la
//! pila → los slots se empujan en **orden reverso** de claves.
//!
//! El control block de un árbol de una sola hoja es un byte: `0xc1`
//! (`leaf_version 0xc0 | parity 1`, sin internal key).

use crate::btq::{
    compact_size, tagged_hash, BtqDilithiumAddress, BtqNetwork, BtqTransaction, CONTROL_BLOCK,
    LEAF_VERSION, MAX_PUBKEYS_PER_MULTISIG, OP_ADD, OP_CHECKSIGDILITHIUM, OP_FROMALTSTACK,
    OP_GREATERTHANOREQUAL, OP_TOALTSTACK, SIGHASH_ALL,
};
use crate::dilithium::{btq_verify_raw, BtqDilithiumKeyPair};

/// Tamaño de pubkey ML-DSA-44 (Dilithium2).
pub const DILITHIUM_PUBKEY_SIZE: usize = 1312;
/// Tamaño de firma cruda ML-DSA-44.
pub const DILITHIUM_SIG_RAW_SIZE: usize = 2420;
/// Tamaño de firma con byte de sighash (valor PSBT / witness).
pub const DILITHIUM_SIG_WITH_HASHTYPE_SIZE: usize = 2421;

/// Política multisig m-of-n: umbral + pubkeys en orden de script + red.
#[derive(Debug, Clone)]
pub struct BtqMultisigPolicy {
    /// Número mínimo de firmas requeridas (m).
    pub threshold: u8,
    /// Pubkeys ML-DSA-44 (1,312 B cada una) en el orden del script.
    pub pubkeys: Vec<Vec<u8>>,
    pub network: BtqNetwork,
}

impl BtqMultisigPolicy {
    /// Crea una política m-of-n validando tamaños y umbral.
    ///
    /// Todos los co-firmantes deben usar el mismo `m` y las mismas pubkeys en
    /// el mismo orden para producir la misma dirección P2MR.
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
                    "pubkey[{}] must be {} bytes (ML-DSA-44), got {}",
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

    /// Número total de claves (n).
    pub fn num_keys(&self) -> usize {
        self.pubkeys.len()
    }

    /// Construye la hoja acumuladora m-of-n.
    ///
    /// `OP_0` + n×(`OP_TOALTSTACK <pk> OP_CHECKSIGDILITHIUM OP_FROMALTSTACK
    /// OP_ADD`) + `OP_m OP_GREATERTHANOREQUAL`.
    pub fn leaf_script(&self) -> Vec<u8> {
        let mut script = Vec::new();
        script.push(0x00); // OP_0 — acumulador inicial
        for pk in &self.pubkeys {
            script.push(OP_TOALTSTACK);
            push_data(&mut script, pk);
            script.push(OP_CHECKSIGDILITHIUM);
            script.push(OP_FROMALTSTACK);
            script.push(OP_ADD);
        }
        script.push(0x50 + self.threshold); // OP_m (m en 1..=16)
        script.push(OP_GREATERTHANOREQUAL);
        script
    }

    /// Merkle root del árbol de una sola hoja = hash de la hoja.
    ///
    /// `TaggedHash("TapLeaf", leaf_version || compact_size(script) || script)`.
    pub fn merkle_root(&self) -> [u8; 32] {
        let leaf_script = self.leaf_script();
        let mut leaf_data = Vec::new();
        leaf_data.push(LEAF_VERSION);
        leaf_data.extend_from_slice(&compact_size(leaf_script.len() as u64));
        leaf_data.extend_from_slice(&leaf_script);
        tagged_hash(b"TapLeaf", &[&leaf_data])
    }

    /// Hash de la hoja (igual que merkle_root para árbol de una hoja).
    pub fn leaf_hash(&self) -> [u8; 32] {
        self.merkle_root()
    }

    /// Dirección P2MR (witness v2) que compromete la hoja multisig.
    pub fn address(&self) -> BtqDilithiumAddress {
        BtqDilithiumAddress {
            merkle_root: self.merkle_root(),
            network: self.network,
        }
    }

    /// Control block de una sola hoja: `[0xc1]` (sin internal key).
    pub fn control_block(&self) -> Vec<u8> {
        vec![CONTROL_BLOCK]
    }

    /// Índice (posición en el script) de una pubkey, si pertenece a la política.
    pub fn key_index(&self, pubkey: &[u8]) -> Option<usize> {
        self.pubkeys.iter().position(|pk| pk == pubkey)
    }
}

/// Firma parcial Dilithium de un co-firmante para un input P2MR.
#[derive(Debug, Clone)]
pub struct DilithiumPartialSig {
    /// Pubkey ML-DSA-44 del firmante (1,312 B).
    pub pubkey: Vec<u8>,
    /// Firma con byte de sighash: 2,420 B sig + 1 B `SIGHASH_ALL` = 2,421 B.
    pub signature: Vec<u8>,
}

impl DilithiumPartialSig {
    /// Bytes de firma crudos (sin el byte de sighash).
    pub fn sig_raw(&self) -> &[u8] {
        &self.signature[..DILITHIUM_SIG_RAW_SIZE]
    }

    /// Byte de sighash (último byte).
    pub fn sighash_type(&self) -> u8 {
        self.signature[DILITHIUM_SIG_RAW_SIZE]
    }
}

/// Firma un input P2MR multisig con una clave, produciendo una firma parcial.
///
/// El sighash es BIP-342 (TapScript) con la hoja acumuladora, epoch `0x00`,
/// `SIGHASH_ALL`. Cada co-firmante llama a esta función con su propia clave;
/// las firmas parciales se combinan luego en [`finalize_witness`].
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
///
/// Comprueba: pubkey autorizada, longitud 2,421, sighash `0x01`, y validez
/// criptográfica ML-DSA-44. Fail-closed (rechaza ante cualquier anomalía).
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
///
/// Verifica cada firma parcial (fail-closed), exige al menos `m` firmas válidas
/// de claves distintas, y ensambla el witness en orden reverso de claves con
/// slots vacíos para las claves no firmantes:
///
/// ```text
/// [sig[n-1], …, sig[1], sig[0], leaf_script, control_block]
/// ```
pub fn finalize_witness(
    tx: &BtqTransaction,
    input_index: usize,
    policy: &BtqMultisigPolicy,
    partial_sigs: &[DilithiumPartialSig],
) -> Result<Vec<Vec<u8>>, String> {
    // Verificar y deduplicar por pubkey (una firma por clave).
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

    // Slots en orden reverso de claves (clave 0 arriba de la pila).
    let mut witness = Vec::new();
    for slot in by_key.iter().rev() {
        match slot {
            Some(partial) => witness.push(partial.signature.clone()),
            None => witness.push(Vec::new()), // slot vacío (clave no firmante)
        }
    }
    witness.push(policy.leaf_script());
    witness.push(policy.control_block());
    Ok(witness)
}

/// Empuja un dato al script con la codificación pushdata mínima correcta.
fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 0x4c {
        script.push(len as u8);
    } else if len <= 0xff {
        script.push(0x4c); // OP_PUSHDATA1
        script.push(len as u8);
    } else if len <= 0xffff {
        script.push(0x4d); // OP_PUSHDATA2
        script.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        script.push(0x4e); // OP_PUSHDATA4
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
            let mut s = vec![0x52, 0x20]; // OP_2 <32-byte root>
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
        // threshold 0 inválido
        assert!(BtqMultisigPolicy::new(0, pubkeys.clone(), BtqNetwork::Testnet).is_err());
        // threshold > n inválido
        assert!(BtqMultisigPolicy::new(4, pubkeys.clone(), BtqNetwork::Testnet).is_err());
        // pubkey de tamaño incorrecto
        let bad = vec![vec![0u8; 33]];
        assert!(BtqMultisigPolicy::new(1, bad, BtqNetwork::Testnet).is_err());
    }

    #[test]
    fn test_leaf_script_structure() {
        let (policy, _) = policy_2of3();
        let script = policy.leaf_script();
        // OP_0 al inicio
        assert_eq!(script[0], 0x00);
        // OP_m OP_GREATERTHANOREQUAL al final (m=2 → OP_2=0x52)
        assert_eq!(script[script.len() - 2], 0x52);
        assert_eq!(script[script.len() - 1], OP_GREATERTHANOREQUAL);
        // 3 pubkeys de 1312 B → script ~ 3*(1+2+1312+1+1+1) + 3 = ~3960
        assert!(script.len() > 3900);
        assert!(script.len() < 4100);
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
        // Mismo conjunto de claves, distinto orden → distinta dirección.
        assert_ne!(p1.merkle_root(), p2.merkle_root());
    }

    #[test]
    fn test_address_bech32m_roundtrip() {
        let (policy, _) = policy_2of3();
        let addr = policy.address();
        let encoded = addr.to_bech32m().unwrap();
        assert!(encoded.starts_with("tbtq1z")); // testnet HRP + witness v2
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
        assert_eq!(partial.signature.len(), 2421);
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
        // Firmantes A (key 0) y B (key 1); C (key 2) no firma.
        let sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        let sig_b = sign_input(&tx, 0, &policy, &kps[1]).unwrap();
        let witness = finalize_witness(&tx, 0, &policy, &[sig_a, sig_b]).unwrap();

        // n=3 slots + leaf_script + control_block = 5 elementos
        assert_eq!(witness.len(), 5);
        // Orden reverso: stack[0]=key2 (vacío), stack[1]=sig_B, stack[2]=sig_A
        assert!(witness[0].is_empty()); // key 2 unsigned
        assert_eq!(witness[1].len(), 2421); // sig_B (key 1)
        assert_eq!(witness[2].len(), 2421); // sig_A (key 0)
        assert_eq!(witness[3], policy.leaf_script());
        assert_eq!(witness[4], vec![0xc1]);
    }

    #[test]
    fn test_finalize_insufficient_sigs() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        // Solo 1 firma para umbral 2 → debe fallar.
        assert!(finalize_witness(&tx, 0, &policy, &[sig_a]).is_err());
    }

    #[test]
    fn test_finalize_rejects_tampered_sig() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let mut sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        let sig_b = sign_input(&tx, 0, &policy, &kps[1]).unwrap();
        sig_a.signature[0] ^= 0xff; // corromper firma
        assert!(finalize_witness(&tx, 0, &policy, &[sig_a, sig_b]).is_err());
    }

    #[test]
    fn test_finalize_rejects_wrong_sighash_type() {
        let (policy, kps) = policy_2of3();
        let tx = sample_tx(&policy);
        let mut sig_a = sign_input(&tx, 0, &policy, &kps[0]).unwrap();
        let sig_b = sign_input(&tx, 0, &policy, &kps[1]).unwrap();
        let last = sig_a.signature.len() - 1;
        sig_a.signature[last] = 0x02; // SIGHASH_NONE → rechazado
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
        // Las 3 primeras posiciones son firmas (ninguna vacía).
        assert!(witness[0].len() == 2421);
        assert!(witness[1].len() == 2421);
        assert!(witness[2].len() == 2421);
    }
}
