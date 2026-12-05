//! BTQ (Bitcoin Quantum) integration module.
//!
//! P2MR (BIP 360, witness v2) — compatible con BTQ Core v0.6.0-testnet:
//! - Firmas **ML-DSA-87 (Dilithium5, NIST Level 5)**: pubkey 2,592 B, sig 4,627 B.
//! - Leaf version **`0xc0`** (TapScript v0).
//! - Control block = `(LEAF_VERSION & 0xfe) | 0x01` = **`0xc1`** (paridad 1).
//! - Leaf hash = `tagged_hash("TapLeaf", leaf_version || compact_size || script)`.
//! - **Sighash = BIP-342 (TapScript) con epoch byte `0x00`**.
//!   `P2MR_SIGHASH_EPOCH = 0x00` es el valor de consenso; `0x02` producía
//!   `NULLFAIL` en cualquier nodo de la red.

use crate::dilithium::BtqDilithiumKeyPair;
use bech32::{segwit, Fe32, Hrp};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

pub const BTQ_MAINNET_HRP: &str = "qbtc";
pub const BTQ_TESTNET_HRP: &str = "tbtq";
pub const BTQ_SIGNET_HRP: &str = "qtb";
pub const BTQ_REGTEST_HRP: &str = "qcrt";

pub const BTQ_MAINNET_PORT: u16 = 9333;
pub const BTQ_TESTNET_PORT: u16 = 19333;
pub const BTQ_TESTNET_RPC_PORT: u16 = 18332;
pub const BTQ_MAX_BLOCK_SIZE: u64 = 64 * 1024 * 1024;
pub const BTQ_WITNESS_SCALE_FACTOR: u64 = 32;
pub const BTQ_LEGACY_ECDSA_PREFIX: u8 = 0x19;
pub const BTQ_LEGACY_DILITHIUM_PREFIX: u8 = 0x1E;

pub const SIGHASH_ALL: u8 = 0x01;
pub const OP_CHECKSIGDILITHIUM: u8 = 0xbb;

// Opcodes Dilithium adicionales (btq-core src/script/script.h, verificados).
pub const OP_CHECKSIGDILITHIUMVERIFY: u8 = 0xbc;
pub const OP_CHECKMULTISIGDILITHIUM: u8 = 0xbd;
pub const OP_CHECKMULTISIGDILITHIUMVERIFY: u8 = 0xbe;
pub const OP_DILITHIUM_PUBKEY: u8 = 0xbf;

// Opcodes clásicos usados por la hoja acumuladora multisig (BIP342 semantics).
pub const OP_TOALTSTACK: u8 = 0x6b;
pub const OP_FROMALTSTACK: u8 = 0x6c;
pub const OP_ADD: u8 = 0x93;
pub const OP_GREATERTHANOREQUAL: u8 = 0xa2;

/// Máximo de pubkeys por multisig (btq-core MAX_PUBKEYS_PER_MULTISIG).
pub const MAX_PUBKEYS_PER_MULTISIG: usize = 20;
/// Costo sigop por firma Dilithium (btq-core DILITHIUM_SIGOP_COST).
pub const DILITHIUM_SIGOP_COST: u32 = 50;
/// Tamaño máximo de un elemento de script (btq-core MAX_SCRIPT_ELEMENT_SIZE).
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 15000;

pub const LEAF_VERSION: u8 = 0xc0;
pub const CONTROL_BLOCK: u8 = (LEAF_VERSION & 0xfe) | 0x01; // 0xc1

/// Epoch de consenso BIP-342 (TapScript). **`0x00`**.
pub const P2MR_SIGHASH_EPOCH: u8 = 0x00;

/// Spend type script path sin annex: `ext_flag=1`, `annex=0` → `0x02`.
pub const P2MR_SPEND_TYPE: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtqNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl BtqNetwork {
    pub fn hrp(&self) -> &'static str {
        match self {
            BtqNetwork::Mainnet => BTQ_MAINNET_HRP,
            BtqNetwork::Testnet => BTQ_TESTNET_HRP,
            BtqNetwork::Signet => BTQ_SIGNET_HRP,
            BtqNetwork::Regtest => BTQ_REGTEST_HRP,
        }
    }
    pub fn is_testnet(&self) -> bool {
        matches!(
            self,
            BtqNetwork::Testnet | BtqNetwork::Signet | BtqNetwork::Regtest
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DilithiumLevel {
    Level2,
    Level3,
    Level5,
}

impl DilithiumLevel {
    pub fn signature_size(&self) -> usize {
        match self {
            DilithiumLevel::Level2 => 2420,
            DilithiumLevel::Level3 => 3309,
            DilithiumLevel::Level5 => 4627,
        }
    }
    pub fn public_key_size(&self) -> usize {
        match self {
            DilithiumLevel::Level2 => 1312,
            DilithiumLevel::Level3 => 1952,
            DilithiumLevel::Level5 => 2592,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtqDilithiumAddress {
    pub merkle_root: [u8; 32],
    pub network: BtqNetwork,
}

impl BtqDilithiumAddress {
    pub fn from_dilithium_pubkey(public_key_bytes: &[u8], network: BtqNetwork) -> Self {
        let leaf_script = build_leaf_script(public_key_bytes);
        let mut leaf_data = Vec::new();
        leaf_data.push(LEAF_VERSION); // 0xc0
        leaf_data.extend_from_slice(&compact_size(leaf_script.len() as u64));
        leaf_data.extend_from_slice(&leaf_script);
        let merkle_root = tagged_hash(b"TapLeaf", &[&leaf_data]);
        BtqDilithiumAddress {
            merkle_root,
            network,
        }
    }

    pub fn witness_program(&self) -> (u8, Vec<u8>) {
        (2, self.merkle_root.to_vec())
    }

    pub fn to_bech32m(&self) -> Result<String, String> {
        let hrp = Hrp::parse(self.network.hrp()).map_err(|e| e.to_string())?;
        segwit::encode(hrp, Fe32::Z, &self.merkle_root).map_err(|e| e.to_string())
    }

    pub fn from_bech32m(s: &str) -> Result<Self, String> {
        let (hrp, version, program) = segwit::decode(s).map_err(|e| e.to_string())?;
        let network = match hrp.as_str() {
            BTQ_MAINNET_HRP => BtqNetwork::Mainnet,
            BTQ_TESTNET_HRP => BtqNetwork::Testnet,
            BTQ_SIGNET_HRP => BtqNetwork::Signet,
            BTQ_REGTEST_HRP => BtqNetwork::Regtest,
            _ => return Err(format!("Unknown BTQ HRP: {}", hrp)),
        };
        if version != Fe32::Z {
            return Err(format!("Expected witness v2, got {}", version.to_u8()));
        }
        if program.len() != 32 {
            return Err(format!("Expected 32-byte root, got {}", program.len()));
        }
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&program);
        Ok(BtqDilithiumAddress {
            merkle_root,
            network,
        })
    }

    /// Codificación legacy Base58 (P2DPKH). **Obsoleta desde btq-core v0.4.2.**
    #[deprecated(
        since = "0.5.0",
        note = "btq-core v0.4.2+ rejects legacy Dilithium addresses (P2MR-only). Use to_bech32m()."
    )]
    pub fn to_legacy_base58(&self) -> String {
        let sha = Sha256::digest(self.merkle_root);
        let ripemd = Ripemd160::digest(sha);
        let mut payload = Vec::with_capacity(21);
        payload.push(BTQ_LEGACY_DILITHIUM_PREFIX);
        payload.extend_from_slice(&ripemd);
        base58check_encode(&payload)
    }

    /// Verifica que la dirección es P2MR (witness v2).
    pub fn is_p2mr_compliant(&self) -> bool {
        let (version, program) = self.witness_program();
        version == 2 && program.len() == 32
    }
}

#[derive(Debug, Clone)]
pub struct BtqInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub sequence: u32,
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct BtqOutput {
    pub value: u64,
    pub witness_program: (u8, Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct BtqTransaction {
    pub version: u32,
    pub inputs: Vec<BtqInput>,
    pub outputs: Vec<BtqOutput>,
    pub locktime: u32,
}

impl BtqTransaction {
    pub fn new() -> Self {
        BtqTransaction {
            version: 2,
            inputs: Vec::new(),
            outputs: Vec::new(),
            locktime: 0,
        }
    }

    pub fn add_input(&mut self, txid: [u8; 32], vout: u32, amount: u64, script_pubkey: Vec<u8>) {
        self.inputs.push(BtqInput {
            txid,
            vout,
            sequence: 0xffffffff,
            amount,
            script_pubkey,
            witness: Vec::new(),
        });
    }

    pub fn add_output(&mut self, value: u64, witness_program: (u8, Vec<u8>)) {
        self.outputs.push(BtqOutput {
            value,
            witness_program,
        });
    }

    /// Sighash BIP-342 (TapScript) con epoch `0x00` para P2MR.
    pub fn sighash(&self, input_index: usize, leaf_script: &[u8], sighash_type: u8) -> [u8; 32] {
        let _input = &self.inputs[input_index];

        let mut prevouts = Vec::new();
        for inp in &self.inputs {
            prevouts.extend_from_slice(&inp.txid.iter().rev().cloned().collect::<Vec<_>>());
            prevouts.extend_from_slice(&inp.vout.to_le_bytes());
        }
        let sha_prevouts = sha256(&prevouts);

        let mut amounts = Vec::new();
        for inp in &self.inputs {
            amounts.extend_from_slice(&inp.amount.to_le_bytes());
        }
        let sha_amounts = sha256(&amounts);

        let mut spks = Vec::new();
        for inp in &self.inputs {
            spks.extend_from_slice(&compact_size(inp.script_pubkey.len() as u64));
            spks.extend_from_slice(&inp.script_pubkey);
        }
        let sha_scriptpubkeys = sha256(&spks);

        let mut sequences = Vec::new();
        for inp in &self.inputs {
            sequences.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        let sha_sequences = sha256(&sequences);

        let mut outputs = Vec::new();
        for out in &self.outputs {
            outputs.extend_from_slice(&out.value.to_le_bytes());
            let script = segwit_script_pubkey(&out.witness_program);
            outputs.extend_from_slice(&compact_size(script.len() as u64));
            outputs.extend_from_slice(&script);
        }
        let sha_outputs = sha256(&outputs);

        let mut leaf_data = vec![LEAF_VERSION];
        leaf_data.extend_from_slice(&compact_size(leaf_script.len() as u64));
        leaf_data.extend_from_slice(leaf_script);
        let tapleaf_hash = tagged_hash(b"TapLeaf", &[&leaf_data]);

        let mut data = Vec::new();
        data.push(P2MR_SIGHASH_EPOCH); // 0x00 (BIP-342 consenso)
        data.push(sighash_type); // 0x01 (SIGHASH_ALL)
        data.extend_from_slice(&self.version.to_le_bytes());
        data.extend_from_slice(&self.locktime.to_le_bytes());
        data.extend_from_slice(&sha_prevouts);
        data.extend_from_slice(&sha_amounts);
        data.extend_from_slice(&sha_scriptpubkeys);
        data.extend_from_slice(&sha_sequences);
        data.extend_from_slice(&sha_outputs);
        data.push(P2MR_SPEND_TYPE); // 0x02 (script path, no annex)
        data.extend_from_slice(&(input_index as u32).to_le_bytes());
        data.extend_from_slice(&tapleaf_hash);
        data.push(0x00); // key_version
        data.extend_from_slice(&0xffffffffu32.to_le_bytes()); // codesep_pos

        tagged_hash(b"TapSighash", &[&data])
    }

    pub fn sign(&self, keypair: &BtqDilithiumKeyPair) -> Self {
        let mut signed = self.clone();
        let pk_bytes = keypair.public_key_bytes();
        let leaf_script = build_leaf_script(&pk_bytes);
        let control_block = vec![CONTROL_BLOCK]; // 0xc1

        for i in 0..signed.inputs.len() {
            let sighash = signed.sighash(i, &leaf_script, SIGHASH_ALL);
            let mut signature = keypair.sign(&sighash);
            signature.push(SIGHASH_ALL); // 4,627 + 1 = 4,628 bytes (ML-DSA-87)

            signed.inputs[i].witness = vec![signature, leaf_script.clone(), control_block.clone()];
        }
        signed
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.version.to_le_bytes());
        data.push(0x00);
        data.push(0x01); // segwit marker + flag

        data.extend_from_slice(&compact_size(self.inputs.len() as u64));
        for input in &self.inputs {
            data.extend_from_slice(&input.txid.iter().rev().cloned().collect::<Vec<_>>());
            data.extend_from_slice(&input.vout.to_le_bytes());
            data.push(0);
            data.extend_from_slice(&input.sequence.to_le_bytes());
        }

        data.extend_from_slice(&compact_size(self.outputs.len() as u64));
        for output in &self.outputs {
            data.extend_from_slice(&output.value.to_le_bytes());
            let script = segwit_script_pubkey(&output.witness_program);
            data.extend_from_slice(&compact_size(script.len() as u64));
            data.extend_from_slice(&script);
        }

        for input in &self.inputs {
            data.extend_from_slice(&compact_size(input.witness.len() as u64));
            for item in &input.witness {
                data.extend_from_slice(&compact_size(item.len() as u64));
                data.extend_from_slice(item);
            }
        }

        data.extend_from_slice(&self.locktime.to_le_bytes());
        data
    }

    pub fn serialize_without_witness(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.version.to_le_bytes());
        data.extend_from_slice(&compact_size(self.inputs.len() as u64));
        for input in &self.inputs {
            data.extend_from_slice(&input.txid.iter().rev().cloned().collect::<Vec<_>>());
            data.extend_from_slice(&input.vout.to_le_bytes());
            data.push(0);
            data.extend_from_slice(&input.sequence.to_le_bytes());
        }
        data.extend_from_slice(&compact_size(self.outputs.len() as u64));
        for output in &self.outputs {
            data.extend_from_slice(&output.value.to_le_bytes());
            let script = segwit_script_pubkey(&output.witness_program);
            data.extend_from_slice(&compact_size(script.len() as u64));
            data.extend_from_slice(&script);
        }
        data.extend_from_slice(&self.locktime.to_le_bytes());
        data
    }

    pub fn txid(&self) -> [u8; 32] {
        double_sha256(&self.serialize_without_witness())
    }
}

impl Default for BtqTransaction {
    fn default() -> Self {
        Self::new()
    }
}

fn build_leaf_script(public_key_bytes: &[u8]) -> Vec<u8> {
    let mut script = Vec::with_capacity(public_key_bytes.len() + 4);
    if public_key_bytes.len() < 0x4c {
        script.push(public_key_bytes.len() as u8);
    } else if public_key_bytes.len() <= 0xff {
        script.push(0x4c);
        script.push(public_key_bytes.len() as u8);
    } else if public_key_bytes.len() <= 0xffff {
        script.push(0x4d);
        script.extend_from_slice(&(public_key_bytes.len() as u16).to_le_bytes());
    } else {
        script.push(0x4e);
        script.extend_from_slice(&(public_key_bytes.len() as u32).to_le_bytes());
    }
    script.extend_from_slice(public_key_bytes);
    script.push(OP_CHECKSIGDILITHIUM);
    script
}

fn segwit_script_pubkey(program: &(u8, Vec<u8>)) -> Vec<u8> {
    let version_opcode = if program.0 == 0 {
        0x00
    } else {
        0x50 + program.0
    };
    let mut script = Vec::with_capacity(2 + program.1.len());
    script.push(version_opcode);
    script.push(program.1.len() as u8);
    script.extend_from_slice(&program.1);
    script
}

pub(crate) fn compact_size(n: u64) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n <= 0xffff_ffff {
        let mut v = vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xff];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

pub(crate) fn tagged_hash(tag: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    for d in data {
        hasher.update(d);
    }
    hasher.finalize().into()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let hash = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

fn base58check_encode(payload: &[u8]) -> String {
    let checksum = {
        let first = Sha256::digest(payload);
        let second = Sha256::digest(first);
        second[..4].to_vec()
    };
    let mut data = payload.to_vec();
    data.extend_from_slice(&checksum);
    bs58::encode(&data).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constants() {
        assert_eq!(LEAF_VERSION, 0xc0);
        assert_eq!(CONTROL_BLOCK, 0xc1);
        assert_eq!(P2MR_SIGHASH_EPOCH, 0x00); // BIP-342
        assert_eq!(P2MR_SPEND_TYPE, 0x02);
    }

    #[test]
    fn test_sighash_deterministic() {
        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; 48]);
        let pk = kp.public_key_bytes();
        let leaf_script = build_leaf_script(&pk);
        let addr = BtqDilithiumAddress::from_dilithium_pubkey(&pk, BtqNetwork::Testnet);

        let mut tx = BtqTransaction::new();
        let spk = {
            let mut s = vec![0x52, 0x20];
            s.extend_from_slice(&addr.merkle_root);
            s
        };
        tx.add_input([0x11u8; 32], 0, 100_000, spk);
        tx.add_output(100_000, addr.witness_program());

        let h1 = tx.sighash(0, &leaf_script, SIGHASH_ALL);
        let h2 = tx.sighash(0, &leaf_script, SIGHASH_ALL);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_sign_witness_control_block_is_0xc1() {
        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; 48]);
        let pk = kp.public_key_bytes();
        let addr = BtqDilithiumAddress::from_dilithium_pubkey(&pk, BtqNetwork::Testnet);

        let mut tx = BtqTransaction::new();
        let spk = {
            let mut s = vec![0x52, 0x20];
            s.extend_from_slice(&addr.merkle_root);
            s
        };
        tx.add_input([0x11u8; 32], 0, 100_000, spk);
        tx.add_output(100_000, addr.witness_program());

        let signed = tx.sign(&kp);
        assert_eq!(signed.inputs[0].witness.len(), 3);
        // ML-DSA-87: sig cruda 4,627 + 1 sighash = 4,628
        assert_eq!(signed.inputs[0].witness[0].len(), 4628);
        // Leaf single-key ML-DSA-87: PUSHDATA2(1) + len_LE(2) + pubkey(2592) + OP_CHECKSIG(1)
        assert_eq!(signed.inputs[0].witness[1].len(), 2596);
        assert_eq!(signed.inputs[0].witness[2], vec![0xc1]);
    }
}
