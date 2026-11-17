//! Secure communication channel using HMAC-SHA256 + keystream.
//!
//! This is a self-contained secure channel that doesn't depend on
//! external Noise protocol crates. It uses HMAC-SHA256 for key derivation
//! and message authentication, with a simple XOR keystream for encryption.
//!
//! **Note:** For production deployment, replace the XOR keystream with
//! ChaCha20-Poly1305 (AEAD) via the `chacha20poly1305` crate.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

/// Simple secure channel for cold wallet ↔ companion app communication.
pub struct SecureChannel {
    key: [u8; 32],
}

impl SecureChannel {
    /// Creates a new channel from a 32-byte symmetric key.
    pub fn new(key: [u8; 32]) -> Self {
        SecureChannel { key }
    }

    /// Derives a session key from a master key and context string.
    pub fn derive_key(master: &[u8; 32], context: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(master)
            .expect("HMAC-SHA256 should accept any key size");
        mac.update(b"TetraQ session key");
        mac.update(context);
        let result = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&result);
        key
    }

    /// Generates a keystream block from the key and a counter.
    fn keystream_block(&self, counter: u64) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.key)
            .expect("HMAC-SHA256 should accept any key size");
        mac.update(b"TetraQ keystream");
        mac.update(&counter.to_le_bytes());
        let result = mac.finalize().into_bytes();
        let mut block = [0u8; 32];
        block.copy_from_slice(&result);
        block
    }

    /// Encrypts plaintext using a keystream derived from HMAC-SHA256.
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut ciphertext = Vec::with_capacity(plaintext.len());
        let mut counter = 0u64;
        for chunk in plaintext.chunks(32) {
            let ks = self.keystream_block(counter);
            for (i, byte) in chunk.iter().enumerate() {
                ciphertext.push(byte ^ ks[i]);
            }
            counter += 1;
        }
        ciphertext
    }

    /// Decrypts ciphertext (symmetric to encrypt).
    pub fn decrypt(&self, ciphertext: &[u8]) -> Vec<u8> {
        self.encrypt(ciphertext)
    }

    /// Computes an HMAC-SHA256 authentication tag.
    pub fn authenticate(&self, data: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.key)
            .expect("HMAC-SHA256 should accept any key size");
        mac.update(b"TetraQ authentication");
        mac.update(data);
        let result = mac.finalize().into_bytes();
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&result);
        tag
    }

    /// Verifies an HMAC-SHA256 tag.
    pub fn verify_tag(&self, data: &[u8], tag: &[u8; 32]) -> bool {
        let expected = self.authenticate(data);
        // Constant-time comparison
        expected
            .iter()
            .zip(tag.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

impl Drop for SecureChannel {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_channel_roundtrip() {
        let key = [0x42u8; 32];
        let channel = SecureChannel::new(key);
        let msg = b"Hello, TetraQ cold wallet!";
        let enc = channel.encrypt(msg);
        let dec = channel.decrypt(&enc);
        assert_eq!(&dec[..], &msg[..]);
    }

    #[test]
    fn test_derive_key_deterministic() {
        let master = [0x42u8; 32];
        let k1 = SecureChannel::derive_key(&master, b"context");
        let k2 = SecureChannel::derive_key(&master, b"context");
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_derive_key_different_context() {
        let master = [0x42u8; 32];
        let k1 = SecureChannel::derive_key(&master, b"context1");
        let k2 = SecureChannel::derive_key(&master, b"context2");
        assert_ne!(k1, k2);
    }

    #[test]
    fn test_authentication_tag() {
        let key = [0x42u8; 32];
        let channel = SecureChannel::new(key);
        let data = b"important message";
        let tag = channel.authenticate(data);
        assert!(channel.verify_tag(data, &tag));
    }

    #[test]
    fn test_authentication_wrong_data() {
        let key = [0x42u8; 32];
        let channel = SecureChannel::new(key);
        let data = b"important message";
        let tag = channel.authenticate(data);
        assert!(!channel.verify_tag(b"tampered message", &tag));
    }
}
