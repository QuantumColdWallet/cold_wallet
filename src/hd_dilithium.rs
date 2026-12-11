//! HD Dilithium — Deterministic post-quantum key derivation (Phase 1.2).
//!
//! BIP-32 adapted for ML-DSA/Dilithium using **SHAKE-256** as the KDF
//! instead of HMAC-SHA512. All derivations are **hardened** (mandatory
//! for PQ keys per Slip-0010 — no public-key derivation is possible
//! for lattice-based schemes).
//!
//! # Usage
//!
//! ```ignore
//! use quantum_wallet::hd_dilithium::{master_seed_from_bip39, derive_path};
//!
//! let bip39_seed = [0x42u8; 64]; // from BIP-39 mnemonic
//! let root = master_seed_from_bip39(&bip39_seed);
//! let child = derive_path(&root, "m/44'/0'/0'").unwrap();
//! // child is a 48-byte seed suitable for DilithiumKeyPair::from_seed
//! ```

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Master seed length for ML-DSA-87 (48 bytes).
pub const MASTER_SEED_LEN: usize = 48;

/// Hardened offset (BIP32 / Slip-0010).
const HARDENED_OFFSET: u32 = 0x8000_0000;

/// Domain separation tag for master seed derivation.
const MASTER_TAG: &[u8] = b"Dilithium-HD-Master-v1";

/// Domain separation tag for child derivation.
const CHILD_TAG: &[u8] = b"Dilithium-HD-Child-v1";

/// Derive a deterministic master seed from a BIP-39 seed using SHAKE-256.
///
/// The BIP-39 seed (typically 64 bytes from PBKDF2-HMAC-SHA512) is
/// hashed with a domain-separated SHAKE-256 to produce a 48-byte
/// master seed suitable for ML-DSA-87 key generation.
pub fn master_seed_from_bip39(bip39_seed: &[u8]) -> [u8; MASTER_SEED_LEN] {
    let mut hasher = Shake256::default();
    hasher.update(MASTER_TAG);
    hasher.update(bip39_seed);
    let mut reader = hasher.finalize_xof();
    let mut seed = [0u8; MASTER_SEED_LEN];
    reader.read(&mut seed);
    seed
}

/// Derive a child seed using SHAKE-256 KDF (hardened only).
///
/// All PQ derivations are hardened: the index is OR'd with
/// `HARDENED_OFFSET` before hashing. This prevents any possibility
/// of public-key derivation, which is undefined for lattice schemes.
pub fn derive_child_hardened(parent: &[u8; MASTER_SEED_LEN], index: u32) -> [u8; MASTER_SEED_LEN] {
    let mut hasher = Shake256::default();
    hasher.update(CHILD_TAG);
    hasher.update(parent);
    hasher.update(&(index | HARDENED_OFFSET).to_be_bytes());
    let mut reader = hasher.finalize_xof();
    let mut seed = [0u8; MASTER_SEED_LEN];
    reader.read(&mut seed);
    seed
}

/// Derive a seed following a BIP32-style path (all levels hardened).
///
/// Accepts paths like `"m/44'/0'/0'"` or `"m/0h/1h/2h"`.
/// The `m` prefix is optional. Every level is automatically hardened.
///
/// # Errors
///
/// Returns `Err` if any path component is not a valid u32 index.
pub fn derive_path(
    root: &[u8; MASTER_SEED_LEN],
    path: &str,
) -> Result<[u8; MASTER_SEED_LEN], String> {
    let mut seed = *root;
    for part in path.split('/').filter(|s| *s != "m" && !s.is_empty()) {
        let idx_str = part.trim_end_matches('\'').trim_end_matches('h');
        let idx: u32 = idx_str
            .parse()
            .map_err(|e| format!("Invalid index '{}': {}", part, e))?;
        seed = derive_child_hardened(&seed, idx);
    }
    Ok(seed)
}

/// Zeroizing wrapper for a derived Dilithium seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DilithiumSeed(pub [u8; MASTER_SEED_LEN]);

impl DilithiumSeed {
    /// Create from a BIP-39 seed.
    pub fn from_bip39(bip39_seed: &[u8]) -> Self {
        DilithiumSeed(master_seed_from_bip39(bip39_seed))
    }

    /// Derive a child seed at the given path.
    pub fn derive(&self, path: &str) -> Result<Self, String> {
        derive_path(&self.0, path).map(DilithiumSeed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Determinism ----

    #[test]
    fn test_master_seed_deterministic() {
        let bip39_seed = [0x42u8; 64];
        let s1 = master_seed_from_bip39(&bip39_seed);
        let s2 = master_seed_from_bip39(&bip39_seed);
        assert_eq!(s1, s2);
    }

    #[test]
    fn test_master_seed_different_inputs() {
        let s1 = master_seed_from_bip39(&[0x42u8; 64]);
        let s2 = master_seed_from_bip39(&[0x43u8; 64]);
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_child_deterministic() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let c1 = derive_child_hardened(&root, 0);
        let c2 = derive_child_hardened(&root, 0);
        assert_eq!(c1, c2);
    }

    #[test]
    fn test_child_different_indices() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let c0 = derive_child_hardened(&root, 0);
        let c1 = derive_child_hardened(&root, 1);
        assert_ne!(c0, c1);
    }

    #[test]
    fn test_child_differs_from_parent() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_child_hardened(&root, 0);
        assert_ne!(child, root);
    }

    // ---- Path derivation ----

    #[test]
    fn test_derive_path_m0h() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m/0'").unwrap();
        let expected = derive_child_hardened(&root, 0);
        assert_eq!(child, expected);
    }

    #[test]
    fn test_derive_path_m1h() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m/1'").unwrap();
        let expected = derive_child_hardened(&root, 1);
        assert_eq!(child, expected);
    }

    #[test]
    fn test_derive_path_bip44() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m/44'/0'/0'").unwrap();
        // Manually chain: root -> 44' -> 0' -> 0'
        let l1 = derive_child_hardened(&root, 44);
        let l2 = derive_child_hardened(&l1, 0);
        let l3 = derive_child_hardened(&l2, 0);
        assert_eq!(child, l3);
    }

    #[test]
    fn test_derive_path_h_suffix() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let c1 = derive_path(&root, "m/44h/0h/0h").unwrap();
        let c2 = derive_path(&root, "m/44'/0'/0'").unwrap();
        assert_eq!(c1, c2);
    }

    #[test]
    fn test_derive_path_invalid() {
        let root = [0x42u8; MASTER_SEED_LEN];
        assert!(derive_path(&root, "m/abc'").is_err());
    }

    #[test]
    fn test_derive_path_empty() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m").unwrap();
        assert_eq!(child, root);
    }

    // ---- DilithiumSeed wrapper ----

    #[test]
    fn test_dilithium_seed_wrapper() {
        let seed = DilithiumSeed::from_bip39(&[0x42u8; 64]);
        let child = seed.derive("m/0'").unwrap();
        assert_ne!(child.0, seed.0);
    }

    // ---- Test vectors (hex) ----
    // Computed from SHAKE-256 with domain tags above.
    // Root seed: 48 bytes of 0x42.
    // Verified against independent Python hashlib.shake_256 implementation.

    #[test]
    fn test_vector_m0h() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m/0'").unwrap();
        assert_eq!(
            hex::encode(child),
            "7fa399314e71ce148e8b533806318493213b6b7c6146a935bf3403e62f927295dc6457a79ab6d7459fda1cd135dde329"
        );
    }

    #[test]
    fn test_vector_m1h() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m/1'").unwrap();
        assert_eq!(
            hex::encode(child),
            "57ed34b8ab4d6f7ae98bb9ed508a5b34d052c342d558a97de86abd31f2eb91aa6d7ed722ad0cbcfc882bf041e91c547b"
        );
    }

    #[test]
    fn test_vector_bip44() {
        let root = [0x42u8; MASTER_SEED_LEN];
        let child = derive_path(&root, "m/44'/0'/0'").unwrap();
        assert_eq!(
            hex::encode(child),
            "197d6b741b7c9060e2e1390bb1bfdd3086be4d448e813ed73201d91a6b4f06ef047024ec4265ad21c02f75d3dc54d755"
        );
    }

    #[test]
    fn test_vector_master_from_bip39() {
        let bip39_seed = [0x42u8; 64];
        let master = master_seed_from_bip39(&bip39_seed);
        assert_eq!(
            hex::encode(master),
            "3f7f87170092c58ec354f48f5f93a9eeab16b7db52ed1b39265f567db469eb5739344d828619e0c511f537c922ee46e9"
        );
    }
}
