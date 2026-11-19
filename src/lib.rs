//! Quantum Wallet — Post-Quantum Cold Wallet Core Library

#![cfg_attr(not(feature = "std"), no_std)]

pub mod btq;
pub mod btq_multisig;
pub mod btq_psbt;
pub mod chains;
pub mod dilithium;
mod gf256;
pub mod hd;
pub mod quantum_threat;
pub mod se;
pub mod shamir;

pub mod nfc;
pub mod qr;

pub mod monitoring;
pub mod network;
pub mod reporting;
pub mod telemetry;

// Sprint 1 + Sprint 2 (v0.5)
pub mod address;
pub mod rpc;
pub mod tx;
pub mod wallet;

#[cfg(target_os = "android")]
pub mod android;

#[cfg(feature = "pbit")]
pub mod entropy;

#[cfg(feature = "migration")]
pub mod bip39_migration;

#[cfg(feature = "tock")]
pub mod tock;

#[cfg(feature = "hd-dilithium")]
pub mod hd_dilithium;

#[cfg(feature = "noise")]
pub mod comms;

#[cfg(feature = "qkd")]
pub mod qkd;

use crate::dilithium::DilithiumKeyPair;
use crate::hd::ExtendedPrivKey;
use crate::network::Network;
use rand_core::{CryptoRng, RngCore};

pub struct QuantumKeys {
    pub pq: DilithiumKeyPair,
    pub classical_master: ExtendedPrivKey,
}

impl QuantumKeys {
    /// Derives the per-network classical key from the master.
    ///
    /// Uses BIP-44/84 paths to ensure each network has an independent key.
    /// A compromise in one network (e.g. BTC) does not affect the others
    /// (e.g. ETH, SOL, BTQ P2WPKH). This is required for mainnet deployment.
    ///
    /// Paths:
    /// - BTC mainnet:    m/84'/0'/0'/0/0
    /// - BTC testnet:    m/84'/1'/0'/0/0
    /// - ETH (all):      m/44'/60'/0'/0/0
    /// - SOL (all):      m/44'/501'/0'/0/0
    /// - BTQ mainnet:    m/44'/0'/1'/0/0   (account=1 to isolate from BTC)
    /// - BTQ testnet:    m/44'/1'/1'/0/0   (account=1 to isolate from BTC testnet)
    ///
    /// Note: BTQ P2MR (Dilithium ML-DSA-44) uses a separate derivation via
    /// `BtqDilithiumKeyPair::from_seed` and is NOT affected by this method.
    /// Only the ECDSA/ed25519 P2WPKH path of BTQ uses it.
    ///
    /// ⚠️ BREAKING CHANGE: calls to `classical_for` produce different keys
    /// than the previous `classical_master.private_key` approach. Existing
    /// wallets will derive different addresses after this change. For testnet
    /// this is acceptable; for mainnet, this is the correct fix.
    pub fn classical_for<R: RngCore + CryptoRng>(
        &self,
        network: &Network,
        rng: &mut R,
    ) -> Result<ExtendedPrivKey, String> {
        let path = match network {
            Network::BitcoinMainnet => "m/84'/0'/0'/0/0",
            Network::BitcoinTestnet3 | Network::BitcoinTestnet4 | Network::BitcoinRegtest => {
                "m/84'/1'/0'/0/0"
            }
            Network::EthereumMainnet | Network::EthereumSepolia | Network::EthereumHolesky => {
                "m/44'/60'/0'/0/0"
            }
            Network::SolanaMainnet | Network::SolanaDevnet | Network::SolanaTestnet => {
                "m/44'/501'/0'/0/0"
            }
            Network::BitcoinQuantumMainnet => "m/44'/0'/1'/0/0",
            Network::BitcoinQuantumTestnet => "m/44'/1'/1'/0/0",
        };
        self.classical_master.derive_path(path, rng)
    }
}

pub fn generate_master_keys<R: RngCore + CryptoRng>(
    pq_seed: &[u8; 48],
    _rng: &mut R,
) -> QuantumKeys {
    let pq = DilithiumKeyPair::from_seed(pq_seed);
    let classical_seed = hkdf_sha512(pq_seed, b"classical master seed");
    let classical_master = ExtendedPrivKey::from_seed(&classical_seed);
    QuantumKeys {
        pq,
        classical_master,
    }
}

fn hkdf_sha512(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let salt = [];
    let prk = {
        let mut mac = hmac::Hmac::<sha2::Sha512>::new_from_slice(&salt)
            .expect("HMAC-SHA512 should accept empty salt");
        mac.update(ikm);
        mac.finalize().into_bytes()
    };
    let mut okm = [0u8; 32];
    let t = [0u8; 0];
    let mut mac =
        hmac::Hmac::<sha2::Sha512>::new_from_slice(&prk).expect("HMAC-SHA512 should accept PRK");
    mac.update(&t);
    mac.update(info);
    mac.update(&[1u8]);
    let result = mac.finalize().into_bytes();
    okm.copy_from_slice(&result[..32]);
    okm
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_generate_master_keys() {
        let seed = [0x42u8; 48];
        let mut rng = thread_rng();
        let keys = generate_master_keys(&seed, &mut rng);
        let sig = keys.pq.sign(b"test");
        assert!(keys.pq.verify(b"test", &sig));
        assert_eq!(keys.classical_master.depth, 0);
    }

    #[test]
    fn test_deterministic_pq_key_generation() {
        let seed = [0x42u8; 48];
        let mut rng = thread_rng();
        let keys1 = generate_master_keys(&seed, &mut rng);
        let keys2 = generate_master_keys(&seed, &mut rng);
        assert_eq!(keys1.pq.public_key_bytes(), keys2.pq.public_key_bytes());
    }

    #[test]
    fn test_hkdf_sha512_deterministic() {
        let ikm = b"test key material";
        let info = b"test context";
        assert_eq!(hkdf_sha512(ikm, info), hkdf_sha512(ikm, info));
    }

    // ---- Phase 1.1: per-network key isolation ----

    #[test]
    fn test_classical_for_is_deterministic() {
        let seed = [0x42u8; 48];
        let mut rng = thread_rng();
        let keys = generate_master_keys(&seed, &mut rng);

        let k1 = keys
            .classical_for(&Network::BitcoinTestnet4, &mut rng)
            .unwrap();
        let k2 = keys
            .classical_for(&Network::BitcoinTestnet4, &mut rng)
            .unwrap();
        assert_eq!(k1.private_key, k2.private_key, "same network → same key");
    }

    #[test]
    fn test_classical_for_isolates_networks() {
        let seed = [0x42u8; 48];
        let mut rng = thread_rng();
        let keys = generate_master_keys(&seed, &mut rng);

        let btc = keys
            .classical_for(&Network::BitcoinTestnet4, &mut rng)
            .unwrap();
        let eth = keys
            .classical_for(&Network::EthereumSepolia, &mut rng)
            .unwrap();
        let sol = keys
            .classical_for(&Network::SolanaDevnet, &mut rng)
            .unwrap();
        let btq = keys
            .classical_for(&Network::BitcoinQuantumTestnet, &mut rng)
            .unwrap();

        assert_ne!(btc.private_key, eth.private_key, "BTC ≠ ETH");
        assert_ne!(btc.private_key, sol.private_key, "BTC ≠ SOL");
        assert_ne!(btc.private_key, btq.private_key, "BTC ≠ BTQ");
        assert_ne!(eth.private_key, sol.private_key, "ETH ≠ SOL");
        assert_ne!(eth.private_key, btq.private_key, "ETH ≠ BTQ");
        assert_ne!(sol.private_key, btq.private_key, "SOL ≠ BTQ");
    }

    #[test]
    fn test_classical_for_isolates_mainnet_from_testnet() {
        let seed = [0x42u8; 48];
        let mut rng = thread_rng();
        let keys = generate_master_keys(&seed, &mut rng);

        let btc_main = keys
            .classical_for(&Network::BitcoinMainnet, &mut rng)
            .unwrap();
        let btc_test = keys
            .classical_for(&Network::BitcoinTestnet4, &mut rng)
            .unwrap();
        assert_ne!(
            btc_main.private_key, btc_test.private_key,
            "BTC mainnet ≠ testnet"
        );

        let btq_main = keys
            .classical_for(&Network::BitcoinQuantumMainnet, &mut rng)
            .unwrap();
        let btq_test = keys
            .classical_for(&Network::BitcoinQuantumTestnet, &mut rng)
            .unwrap();
        assert_ne!(
            btq_main.private_key, btq_test.private_key,
            "BTQ mainnet ≠ testnet"
        );
    }

    #[test]
    fn test_classical_for_isolates_btq_from_btc() {
        // BTQ mainnet uses coin type 0 (same as BTC) but account 1 (BTC uses 0).
        // This must produce distinct keys despite the shared coin type.
        let seed = [0x42u8; 48];
        let mut rng = thread_rng();
        let keys = generate_master_keys(&seed, &mut rng);

        let btc_main = keys
            .classical_for(&Network::BitcoinMainnet, &mut rng)
            .unwrap();
        let btq_main = keys
            .classical_for(&Network::BitcoinQuantumMainnet, &mut rng)
            .unwrap();
        assert_ne!(
            btc_main.private_key, btq_main.private_key,
            "BTC mainnet ≠ BTQ mainnet (account index isolates them)"
        );

        let btc_test = keys
            .classical_for(&Network::BitcoinTestnet4, &mut rng)
            .unwrap();
        let btq_test = keys
            .classical_for(&Network::BitcoinQuantumTestnet, &mut rng)
            .unwrap();
        assert_ne!(
            btc_test.private_key, btq_test.private_key,
            "BTC testnet ≠ BTQ testnet (account index isolates them)"
        );
    }
}
