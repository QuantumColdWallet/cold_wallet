//! Bitcoin P2WPKH (bech32 witness v0) address encoder.

use bech32::{segwit, Fe32, Hrp};
use ripemd::Ripemd160;
use secp256k1::{Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

pub fn p2wpkh_address(privkey: &[u8; 32], testnet: bool) -> Result<String, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(privkey).map_err(|e| e.to_string())?;
    let pk = secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let compressed = pk.serialize(); // 33 bytes

    let sha = Sha256::digest(&compressed);
    let hash160 = Ripemd160::digest(&sha); // 20 bytes

    let hrp_str = if testnet { "tb" } else { "bc" };
    let hrp = Hrp::parse(hrp_str).map_err(|e| e.to_string())?;

    // Witness v0 = Fe32::Q (índice 0 del charset)
    segwit::encode(hrp, Fe32::Q, hash160.as_slice()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p2wpkh_testnet() {
        let key = [0x01u8; 32];
        let addr = p2wpkh_address(&key, true).unwrap();
        assert!(addr.starts_with("tb1q"));
    }

    #[test]
    fn test_p2wpkh_mainnet() {
        let key = [0x01u8; 32];
        let addr = p2wpkh_address(&key, false).unwrap();
        assert!(addr.starts_with("bc1q"));
    }

    #[test]
    fn test_deterministic() {
        let key = [0x42u8; 32];
        assert_eq!(
            p2wpkh_address(&key, true).unwrap(),
            p2wpkh_address(&key, true).unwrap()
        );
    }
}
