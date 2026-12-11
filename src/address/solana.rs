//! Solana ed25519 address encoder (Base58).

use ed25519_dalek::SigningKey;

pub fn address(privkey: &[u8; 32]) -> String {
    let signing_key = SigningKey::from_bytes(privkey);
    bs58::encode(signing_key.verifying_key().as_bytes()).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_deterministic() {
        let key = [0x42u8; 32];
        assert_eq!(address(&key), address(&key));
    }

    #[test]
    fn test_address_not_empty() {
        let key = [0x42u8; 32];
        assert!(!address(&key).is_empty());
    }
}
