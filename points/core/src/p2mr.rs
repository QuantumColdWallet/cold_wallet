//! Derivación de direcciones BTQ P2MR (BIP-360, witness v2) desde una pubkey
//! ML-DSA-87.
//!
//! Réplica exacta de `quantum_wallet::btq::BtqDilithiumAddress`:
//!
//! ```text
//! leaf_script  = <push(pubkey)> OP_CHECKSIGDILITHIUM (0xbb)
//! leaf_data    = 0xc0 || compact_size(len) || leaf_script
//! merkle_root  = TaggedHash("TapLeaf", leaf_data)
//! address      = bech32m(hrp, witness_version=2, merkle_root)
//! ```
//!
//! No se comparte código con la cartera a propósito: el programa on-chain no
//! puede enlazar `quantum-wallet` (std + dependencias pesadas), y la cartera no
//! debe cambiar su derivación. El test `wallet_compat` del crate `points-backend`
//! compara ambas implementaciones contra las pubkeys de las carteras reales del
//! repositorio, de forma que cualquier divergencia rompe CI.

use alloc::string::String;
use alloc::vec::Vec;
use bech32::{segwit, Fe32, Hrp};
use sha2::{Digest, Sha256};

/// Opcode de firma Dilithium en BTQ Core.
pub const OP_CHECKSIGDILITHIUM: u8 = 0xbb;
/// Versión de leaf (Taproot).
pub const LEAF_VERSION: u8 = 0xc0;
/// HRP de testnet BTQ.
pub const HRP_TESTNET: &str = "tbtq";
/// HRP de mainnet BTQ.
pub const HRP_MAINNET: &str = "qbtc";
/// Pubkey ML-DSA-87 (Dilithium5) en BTQ Core v0.6.0.
pub const ML_DSA_87_PUBKEY_LEN: usize = 2592;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2mrError {
    /// La pubkey no mide 2592 B (ML-DSA-87).
    WrongPubkeyLen { got: usize },
    /// HRP inválido.
    BadHrp,
    /// Fallo del encoder bech32m.
    Encoding,
}

/// Dirección P2MR de testnet (`tbtq1z…`).
pub fn derive_testnet_address(pubkey: &[u8]) -> Result<String, P2mrError> {
    derive_address(pubkey, HRP_TESTNET)
}

/// Dirección P2MR de mainnet (`qbtc1z…`).
pub fn derive_mainnet_address(pubkey: &[u8]) -> Result<String, P2mrError> {
    derive_address(pubkey, HRP_MAINNET)
}

/// Dirección P2MR para el HRP indicado.
pub fn derive_address(pubkey: &[u8], hrp: &str) -> Result<String, P2mrError> {
    if pubkey.len() != ML_DSA_87_PUBKEY_LEN {
        return Err(P2mrError::WrongPubkeyLen { got: pubkey.len() });
    }

    let leaf_script = build_leaf_script(pubkey);

    let mut leaf_data = Vec::with_capacity(1 + 3 + leaf_script.len());
    leaf_data.push(LEAF_VERSION);
    leaf_data.extend_from_slice(&compact_size(leaf_script.len() as u64));
    leaf_data.extend_from_slice(&leaf_script);

    let merkle_root = tagged_hash(b"TapLeaf", &leaf_data);

    let parsed_hrp = Hrp::parse(hrp).map_err(|_| P2mrError::BadHrp)?;
    segwit::encode(parsed_hrp, Fe32::Z, &merkle_root).map_err(|_| P2mrError::Encoding)
}

/// `true` si la cadena parece una dirección P2MR de BTQ (`tbtq1z…`/`qbtc1z…`)
/// y cabe en los 64 B reservados en las cuentas.
pub fn is_plausible_address(address: &str) -> bool {
    let len = address.len();
    (12..=64).contains(&len)
        && (address.starts_with("tbtq1z") || address.starts_with("qbtc1z"))
        && address
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_whitespace())
}

/// `<pushdata(pubkey)> OP_CHECKSIGDILITHIUM`, 2596 B para ML-DSA-87.
pub fn build_leaf_script(pubkey: &[u8]) -> Vec<u8> {
    let mut script = Vec::with_capacity(pubkey.len() + 4);
    let len = pubkey.len();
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
    script.extend_from_slice(pubkey);
    script.push(OP_CHECKSIGDILITHIUM);
    script
}

fn compact_size(n: u64) -> Vec<u8> {
    if n < 0xfd {
        alloc::vec![n as u8]
    } else if n <= 0xffff {
        let mut v = alloc::vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n <= 0xffff_ffff {
        let mut v = alloc::vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = alloc::vec![0xff];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}
