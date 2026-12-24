//! Fase 1 del plan 22-12-26: capa HD post-cuántica en G10.
//!
//! Una semilla maestra BIP-39 deriva claves ML-DSA-87 con
//! `qp-rusty-crystals-hdwallet` (BIP-32/39/44, solo derivación endurecida) para
//! BTC, ETH y SOL. Cada firma se comprueba con:
//! 1. el verificador de la propia crate (`Keypair::verify`), y
//! 2. un verificador FIPS 204 independiente (fips204 0.5.2).
//!
//! La derivación se repite desde la misma semilla/ruta para acreditar
//! determinismo. No se usan semillas reales en bin/tests: la mnemónica es el
//! vector público estándar de BIP-39.

use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier};
use qp_rusty_crystals_hdwallet::derive_key_from_mnemonic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;

/// Vector público BIP-39 (inglés, 12 palabras, entropía conocida). Solo para
/// pruebas y benchmarking; nunca usar en una wallet real.
pub const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// Mensaje fijo del observable "derivación determinista y verificable".
pub const TEST_MESSAGE: &[u8] = b"G10 Fase 1: una semilla BIP-39, tres cadenas, ML-DSA-87";

/// Cadena soportada y su coin type BIP-44.
pub const CHAINS: [(&str, u32); 3] = [("BTC", 0), ("ETH", 60), ("SOL", 501)];

/// Resultado de derivar y verificar una cadena.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HdChainKey {
    pub chain: String,
    pub coin_type: u32,
    pub path: String,
    pub pk_len: usize,
    pub pk_prefix_hex: String,
    pub pk_sha256: String,
    pub sig_len: usize,
    pub verify_qp: bool,
    pub verify_independent: bool,
    pub wrong_message_rejected: bool,
    pub deterministic: bool,
    pub derive_ms: f64,
}

/// Informe de la ronda HD completa (una semilla → BTC/ETH/SOL).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HdRoundReport {
    pub scheme: String,
    pub hd_backend: String,
    pub mnemonic: String,
    pub message: String,
    pub chains: Vec<HdChainKey>,
    pub all_ok: bool,
}

/// Ruta BIP-44 endurecida para el coin type dado (`m/44'/coin'/0'/0'/0'`).
pub fn chain_path(coin_type: u32) -> String {
    format!("m/44'/{coin_type}'/0'/0'/0'")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn verify_independent_fips204(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    // Implementación FIPS 204 independiente (integritychain/fips204 0.5.2),
    // sin código de qp-rusty-crystals ni de quantum-wallet.
    let Ok(pk_arr): Result<[u8; ml_dsa_87::PK_LEN], _> = pk.try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_87::SIG_LEN], _> = sig.try_into() else {
        return false;
    };
    pk.verify(msg, &sig_arr, b"")
}

/// Deriva, firma y verifica la clave ML-DSA-87 de una cadena.
pub fn derive_chain_key(mnemonic: &str, chain: &str) -> Result<HdChainKey, String> {
    let (_, coin_type) = CHAINS
        .iter()
        .copied()
        .find(|(name, _)| *name == chain)
        .ok_or_else(|| format!("cadena desconocida: {chain} (use BTC, ETH o SOL)"))?;
    let path = chain_path(coin_type);
    let started = Instant::now();
    let kp = derive_key_from_mnemonic(mnemonic, None, &path)
        .map_err(|e| format!("derivación {chain} {path}: {e:?}"))?;
    let pk = kp.public().to_bytes();
    let sig = kp
        .sign(TEST_MESSAGE, None, None)
        .map_err(|e| format!("firma {chain}: {e:?}"))?;
    let sig_slice: &[u8] = &sig;
    let verify_qp = kp.verify(TEST_MESSAGE, sig_slice, None);
    let verify_independent = verify_independent_fips204(&pk, TEST_MESSAGE, sig_slice);
    let mut wrong_msg = TEST_MESSAGE.to_vec();
    wrong_msg[0] ^= 0x01;
    let wrong_message_rejected = !verify_independent_fips204(&pk, &wrong_msg, sig_slice);

    // Segunda derivación independiente: misma semilla y ruta => misma pk.
    let kp2 = derive_key_from_mnemonic(mnemonic, None, &path)
        .map_err(|e| format!("segunda derivación {chain} {path}: {e:?}"))?;
    let deterministic = pk == kp2.public().to_bytes();
    let derive_ms = started.elapsed().as_secs_f64() * 1e3;

    let digest = Sha256::digest(pk);
    Ok(HdChainKey {
        chain: chain.to_string(),
        coin_type,
        path,
        pk_len: pk.len(),
        pk_prefix_hex: hex(&pk[..16]),
        pk_sha256: hex(&digest),
        sig_len: sig.len(),
        verify_qp,
        verify_independent,
        wrong_message_rejected,
        deterministic,
        derive_ms,
    })
}

/// Ejecuta la ronda HD para las tres cadenas con una mnemónica dada.
pub fn run_hd_round(mnemonic: &str) -> Result<HdRoundReport, String> {
    let chains: Vec<HdChainKey> = CHAINS
        .iter()
        .map(|(name, _)| derive_chain_key(mnemonic, name))
        .collect::<Result<Vec<_>, String>>()?;
    let all_ok = chains.iter().all(|c| {
        c.pk_len == 2592
            && c.sig_len == 4627
            && c.verify_qp
            && c.verify_independent
            && c.wrong_message_rejected
            && c.deterministic
    });
    Ok(HdRoundReport {
        scheme: "ML-DSA-87 (FIPS 204)".to_string(),
        hd_backend: "qp-rusty-crystals-hdwallet 4.1.1 (BIP-32/39/44, endurecida)".to_string(),
        mnemonic: mnemonic.to_string(),
        message: String::from_utf8_lossy(TEST_MESSAGE).to_string(),
        chains,
        all_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_chains_derive_verify_and_are_deterministic() {
        let report = run_hd_round(TEST_MNEMONIC).expect("ronda HD");
        assert_eq!(report.chains.len(), 3);
        assert!(report.all_ok, "informe HD no cumple: {report:?}");
        let pre: Vec<&str> = report
            .chains
            .iter()
            .map(|c| c.pk_prefix_hex.as_str())
            .collect();
        assert_eq!(
            pre,
            [
                "4b77be99018676763123cc121fac84ee",
                "900c1204c1331b289ce2b7421353ac3a",
                "5ae090d1dea985883025a69a8a46fca1"
            ]
        );
        assert!(report.chains.iter().all(|c| c.pk_sha256.len() == 64));
    }

    #[test]
    fn chain_paths_follow_bip44_coin_types() {
        assert_eq!(chain_path(0), "m/44'/0'/0'/0'/0'");
        assert_eq!(chain_path(60), "m/44'/60'/0'/0'/0'");
        assert_eq!(chain_path(501), "m/44'/501'/0'/0'/0'");
        assert!(derive_chain_key(TEST_MNEMONIC, "DOGE").is_err());
    }

    #[test]
    fn derivation_path_bounds_reject_deep_and_long_paths() {
        let deep = format!(
            "m/{}",
            (0..17)
                .map(|i| format!("{i}'"))
                .collect::<Vec<_>>()
                .join("/")
        );
        assert!(
            derive_key_from_mnemonic(TEST_MNEMONIC, None, &deep).is_err(),
            "17 segmentos deben rechazarse (MAX_DERIVATION_DEPTH=16)"
        );
        let long = format!("m/{}", vec!["1234567890"; 30].join("/"));
        assert!(
            derive_key_from_mnemonic(TEST_MNEMONIC, None, &long).is_err(),
            "ruta >256 bytes debe rechazarse (MAX_DERIVATION_PATH_BYTES=256)"
        );
        assert!(derive_key_from_mnemonic(TEST_MNEMONIC, None, &chain_path(0)).is_ok());
    }

    #[test]
    fn independent_verifier_rejects_corrupted_signature() {
        let kp = derive_key_from_mnemonic(TEST_MNEMONIC, None, &chain_path(0)).unwrap();
        let pk = kp.public().to_bytes();
        let mut sig = kp.sign(TEST_MESSAGE, None, None).unwrap();
        sig[0] ^= 0x01;
        let sig_slice: &[u8] = &sig;
        assert!(!verify_independent_fips204(&pk, TEST_MESSAGE, sig_slice));
    }
}
