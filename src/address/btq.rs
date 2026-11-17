//! BTQ address encoders.
//!
//! Soporta dos tipos de dirección en BTQ:
//! - **P2MR** (`tbtq1z...`): Dilithium ML-DSA-44, resistente a cuántica.
//! - **P2WPKH** (`tbtq1q...`): ECDSA secp256k1, compatible con faucets/wallets BTQ.

use crate::btq::{BtqDilithiumAddress, BtqNetwork};
use crate::network::Network;
use bech32::{segwit, Fe32, Hrp};
use ripemd::Ripemd160;
use secp256k1::{Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

/// Dirección P2MR (Dilithium) — `tbtq1z...` / `qbtc1z...`
pub fn address(pq_pubkey: &[u8], network: &Network) -> Result<String, String> {
    let btq_net = if network.is_testnet() {
        BtqNetwork::Testnet
    } else {
        BtqNetwork::Mainnet
    };
    BtqDilithiumAddress::from_dilithium_pubkey(pq_pubkey, btq_net).to_bech32m()
}

/// Dirección P2WPKH (ECDSA secp256k1) — `tbtq1q...` / `qbtc1q...`
///
/// Usa la misma clave clásica secp256k1 que Bitcoin. El HRP es `tbtq`
/// (testnet) o `qbtc` (mainnet), witness version 0 (`Fe32::Q`).
pub fn p2wpkh_address(privkey: &[u8; 32], testnet: bool) -> Result<String, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(privkey).map_err(|e| e.to_string())?;
    let pk = secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let compressed = pk.serialize(); // 33 bytes

    let sha = Sha256::digest(&compressed);
    let hash160 = Ripemd160::digest(&sha); // 20 bytes

    let hrp_str = if testnet { "tbtq" } else { "qbtc" };
    let hrp = Hrp::parse(hrp_str).map_err(|e| e.to_string())?;

    // Witness v0 = Fe32::Q (índice 0 del charset Bech32)
    segwit::encode(hrp, Fe32::Q, hash160.as_slice()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p2wpkh_testnet() {
        let key = [0x42u8; 32];
        let addr = p2wpkh_address(&key, true).unwrap();
        assert!(addr.starts_with("tbtq1q"), "got: {}", addr);
    }

    #[test]
    fn test_p2wpkh_mainnet() {
        let key = [0x42u8; 32];
        let addr = p2wpkh_address(&key, false).unwrap();
        assert!(addr.starts_with("qbtc1q"), "got: {}", addr);
    }

    #[test]
    fn test_p2wpkh_deterministic() {
        let key = [0x42u8; 32];
        assert_eq!(
            p2wpkh_address(&key, true).unwrap(),
            p2wpkh_address(&key, true).unwrap()
        );
    }
}
