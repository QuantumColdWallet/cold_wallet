//! Ethereum EIP-55 checksummed address encoder.

use secp256k1::{Secp256k1, SecretKey};
use sha3::{Digest, Keccak256};

pub fn address(privkey: &[u8; 32]) -> Result<String, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(privkey).map_err(|e| e.to_string())?;
    let pk = secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let uncompressed = pk.serialize_uncompressed(); // 0x04 || X(32) || Y(32)
    let hash = Keccak256::digest(&uncompressed[1..]);
    Ok(format!("0x{}", eip55(&hash[12..])))
}

fn eip55(addr: &[u8]) -> String {
    let hex = hex::encode(addr);
    let hash = Keccak256::digest(hex.as_bytes());
    hex.chars()
        .enumerate()
        .map(|(i, c)| {
            if c.is_ascii_digit() {
                c
            } else {
                let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0F;
                if nibble >= 8 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_format() {
        let key = [0x42u8; 32];
        let addr = address(&key).unwrap();
        assert!(addr.starts_with("0x"));
        assert_eq!(addr.len(), 42);
    }

    #[test]
    fn test_deterministic() {
        let key = [0x42u8; 32];
        assert_eq!(address(&key).unwrap(), address(&key).unwrap());
    }
}
