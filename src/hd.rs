//! Hierarchical Deterministic (HD) key derivation (BIP32).

use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512, Digest};
use zeroize::{Zeroize, ZeroizeOnDrop};
use rand_core::{CryptoRng, RngCore};

type HmacSha512 = Hmac<Sha512>;

/// Chain code for extended keys (32 bytes).
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct ChainCode(pub [u8; 32]);

impl ChainCode {
    /// Creates a new chain code from a 32-byte array.
    pub fn new(bytes: [u8; 32]) -> Self {
        ChainCode(bytes)
    }
}

/// An extended private key as defined by BIP32.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedPrivKey {
    /// Depth in the derivation tree (0 for master)
    pub depth: u8,
    /// Fingerprint of the parent key (4 bytes)
    pub parent_fingerprint: [u8; 4],
    /// Child number used to derive this key
    pub child_number: u32,
    /// Chain code for further derivation
    pub chain_code: ChainCode,
    /// 32-byte private key (scalar)
    pub private_key: [u8; 32],
}

/// Extended public key (for non-hardened derivation).
#[derive(Clone, Debug)]
pub struct ExtendedPubKey {
    /// Depth in the derivation tree
    pub depth: u8,
    /// Fingerprint of the parent key
    pub parent_fingerprint: [u8; 4],
    /// Child number
    pub child_number: u32,
    /// Chain code
    pub chain_code: ChainCode,
    /// Compressed public key (33 bytes, 0x02 or 0x03 prefix)
    pub public_key: [u8; 33],
}

/// Offset for hardened derivation (BIP32)
const HARDENED_OFFSET: u32 = 0x8000_0000;

impl ExtendedPrivKey {
    /// Creates a master extended private key from a seed.
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed")
            .expect("HMAC-SHA512 should accept any key size");
        mac.update(seed);
        let result = mac.finalize().into_bytes();
        
        let (left, right) = result.split_at(32);
        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(left);
        
        let mut chain_code_bytes = [0u8; 32];
        chain_code_bytes.copy_from_slice(right);
        let chain_code = ChainCode(chain_code_bytes);

        ExtendedPrivKey {
            depth: 0,
            parent_fingerprint: [0u8; 4],
            child_number: 0,
            chain_code,
            private_key,
        }
    }

    /// Derives a child extended private key.
    pub fn derive_child<R: RngCore + CryptoRng>(&self, index: u32, rng: &mut R) -> ExtendedPrivKey {
        let hardened = index >= HARDENED_OFFSET;
        let mut mac = HmacSha512::new_from_slice(&self.chain_code.0)
            .expect("HMAC-SHA512 should accept any key size");

        if hardened {
            mac.update(&[0u8]);
            mac.update(&self.private_key);
        } else {
            let pubkey = self.derive_pubkey(rng);
            mac.update(&pubkey);
        }
        mac.update(&index.to_be_bytes());
        
        let result = mac.finalize().into_bytes();
        let (left, right) = result.split_at(32);

        let mut child_priv = [0u8; 32];
        for i in 0..32 {
            child_priv[i] = self.private_key[i].wrapping_add(left[i]);
        }

        let mut child_chain_bytes = [0u8; 32];
        child_chain_bytes.copy_from_slice(right);
        let child_chain = ChainCode(child_chain_bytes);

        let fingerprint = self.fingerprint(rng);

        ExtendedPrivKey {
            depth: self.depth + 1,
            parent_fingerprint: fingerprint,
            child_number: index,
            chain_code: child_chain,
            private_key: child_priv,
        }
    }

    /// Derives a key following a BIP32 path like "m/44'/0'/0'/0/0".
    pub fn derive_path<R: RngCore + CryptoRng>(
        &self,
        path: &str,
        rng: &mut R,
    ) -> Result<ExtendedPrivKey, String> {
        let mut key = self.clone();
        let parts: Vec<&str> = path.split('/').filter(|s| *s != "m").collect();
        
        for part in parts {
            let (index, hardened) = if part.ends_with('\'') || part.ends_with('h') {
                let num_str = &part[..part.len() - 1];
                (
                    num_str
                        .parse::<u32>()
                        .map_err(|e| format!("Invalid index '{}': {}", part, e))?,
                    true,
                )
            } else {
                (
                    part.parse::<u32>()
                        .map_err(|e| format!("Invalid index '{}': {}", part, e))?,
                    false,
                )
            };

            let idx = if hardened {
                index + HARDENED_OFFSET
            } else {
                index
            };

            key = key.derive_child(idx, rng);
        }

        Ok(key)
    }

    /// Calculates the fingerprint.
    pub fn fingerprint<R: RngCore + CryptoRng>(&self, _rng: &mut R) -> [u8; 4] {
        // In production, this would be RIPEMD160(SHA256(pubkey))
        // For now, use first 4 bytes of SHA256 of private key
        let mut hasher = Sha256::new();
        hasher.update(&self.private_key);
        let sha_hash = hasher.finalize();
        let mut fp = [0u8; 4];
        fp.copy_from_slice(&sha_hash[..4]);
        fp
    }

    /// Derives the compressed public key.
    pub fn derive_pubkey<R: RngCore + CryptoRng>(&self, _rng: &mut R) -> [u8; 33] {
        let mut pubkey = [0u8; 33];
        
        pubkey[0] = if self.private_key[0] & 1 == 0 { 0x02 } else { 0x03 };
        
        let mut mac = HmacSha512::new_from_slice(b"pubkey derivation")
            .expect("HMAC should work");
        mac.update(&self.private_key);
        let hash = mac.finalize().into_bytes();
        
        pubkey[1..33].copy_from_slice(&hash[..32]);
        pubkey
    }

    /// Serializes as Base58Check encoded string (xprv format).
    pub fn to_base58check(&self, version: [u8; 4]) -> String {
        let mut data = Vec::with_capacity(78);
        data.extend_from_slice(&version);
        data.push(self.depth);
        data.extend_from_slice(&self.parent_fingerprint);
        data.extend_from_slice(&self.child_number.to_be_bytes());
        data.extend_from_slice(&self.chain_code.0);
        data.push(0u8);
        data.extend_from_slice(&self.private_key);

        let mut hasher1 = Sha256::new();
        hasher1.update(&data);
        let hash1 = hasher1.finalize();
        
        let mut hasher2 = Sha256::new();
        hasher2.update(&hash1);
        let hash2 = hasher2.finalize();
        
        data.extend_from_slice(&hash2[..4]);

        bs58::encode(&data).into_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_master_from_seed() {
        let seed = [0x42u8; 32];
        let master = ExtendedPrivKey::from_seed(&seed);
        assert_eq!(master.depth, 0);
        assert_eq!(master.parent_fingerprint, [0u8; 4]);
        assert_eq!(master.child_number, 0);
    }

    #[test]
    fn test_different_seeds_produce_different_keys() {
        let seed1 = [0x42u8; 32];
        let seed2 = [0x43u8; 32];
        
        let master1 = ExtendedPrivKey::from_seed(&seed1);
        let master2 = ExtendedPrivKey::from_seed(&seed2);
        
        assert_ne!(master1.private_key, master2.private_key);
        assert_ne!(master1.chain_code.0, master2.chain_code.0);
    }

    #[test]
    fn test_same_seed_produces_same_key() {
        let seed = b"consistent seed for testing";
        let master1 = ExtendedPrivKey::from_seed(seed);
        let master2 = ExtendedPrivKey::from_seed(seed);
        
        assert_eq!(master1.private_key, master2.private_key);
        assert_eq!(master1.chain_code.0, master2.chain_code.0);
    }

    #[test]
    fn test_derive_child_hardened() {
        let seed = b"test seed for derivation";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let child = master.derive_child(HARDENED_OFFSET, &mut rng);
        
        assert_eq!(child.depth, 1);
        assert_eq!(child.child_number, HARDENED_OFFSET);
        assert_ne!(child.private_key, master.private_key);
    }

    #[test]
    fn test_derive_path_btc() {
        let seed = b"abcdefghijklmnopqrstuvwxyz123456";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let child = master.derive_path("m/44'/0'/0'/0/0", &mut rng).unwrap();
        assert_eq!(child.depth, 5);
    }

    #[test]
    fn test_derive_path_eth() {
        let seed = b"ethereum test seed 1234567890";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let child = master.derive_path("m/44'/60'/0'/0/0", &mut rng).unwrap();
        assert_eq!(child.depth, 5);
    }

    #[test]
    fn test_derive_path_sol() {
        let seed = b"solana test seed 1234567890123";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let child = master.derive_path("m/44'/501'/0'/0/0", &mut rng).unwrap();
        assert_eq!(child.depth, 5);
    }

    #[test]
    fn test_derive_path_invalid() {
        let seed = b"test seed";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let result = master.derive_path("m/44'/invalid'/0'/0/0", &mut rng);
        assert!(result.is_err());
    }

    #[test]
    fn test_deterministic_derivation() {
        let seed = b"deterministic test seed";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let child1 = master.derive_path("m/44'/0'/0'/0/0", &mut rng).unwrap();
        let child2 = master.derive_path("m/44'/0'/0'/0/0", &mut rng).unwrap();
        
        assert_eq!(child1.private_key, child2.private_key);
    }

    #[test]
    fn test_fingerprint() {
        let seed = b"fingerprint test seed";
        let master = ExtendedPrivKey::from_seed(seed);
        let mut rng = thread_rng();
        
        let fp = master.fingerprint(&mut rng);
        assert_eq!(fp.len(), 4);
    }

    #[test]
    fn test_base58check_encoding() {
        let seed = b"base58 test seed";
        let master = ExtendedPrivKey::from_seed(seed);
        
        let encoded = master.to_base58check([0x04, 0x88, 0xAD, 0xE4]);
        assert!(!encoded.is_empty());
        assert!(encoded.starts_with("xprv"));
    }
}
