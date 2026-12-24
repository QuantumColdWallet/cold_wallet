//! G10 prioridad 3: motor de firma único.
//!
//! Una semilla BIP-39 se deriva con `qp-rusty-crystals-hdwallet` a claves
//! ML-DSA-87 para BTC/ETH/SOL (BIP-32/39/44 endurecido) y la firma individual
//! se ejecuta con `fast-ml-dsa` importando la clave expandida FIPS 204 del
//! keypair derivado por qp. Cada firma se verifica con dos verificadores
//! FIPS 204 independientes (`ml-dsa 0.1.3` y `fips204 0.5.2`).
//!
//! No se exponen bytes secretos en el informe; la mnemónica es el vector
//! público de BIP-39.

use fast_ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa87 as FastMlDsa87};
use fips204::ml_dsa_87 as Fips204;
use fips204::traits::{SerDes as FipsSerDes, Verifier as FipsVerifier};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey as RefVerifyingKey,
};
use qp_rusty_crystals_hdwallet::derive_key_from_mnemonic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;

pub const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub const TEST_MESSAGE: &[u8] = b"G10 signing engine: una semilla BIP-39, tres cadenas, ML-DSA-87";
pub const TEST_CTX: &[u8] = b"G10-ENGINE";
pub const CHAINS: [(&str, u32); 3] = [("BTC", 0), ("ETH", 60), ("SOL", 501)];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainSignature {
    pub chain: String,
    pub coin_type: u32,
    pub path: String,
    pub pk_len: usize,
    pub pk_prefix_hex: String,
    pub pk_sha256: String,
    pub sig_len: usize,
    pub qp_pk_matches_fast: bool,
    pub derive_ms: f64,
    pub import_ms: f64,
    pub sign_warm_n: usize,
    pub sign_warm_mean_us: f64,
    pub sign_warm_p95_us: f64,
    pub sign_warm_max_us: f64,
    pub sign_cold_ms: f64,
    pub verify_ml_dsa_0_1_3: bool,
    pub verify_fips204_0_5_2: bool,
    pub wrong_message_rejected: bool,
    pub deterministic: bool,
    pub threshold_sign_le_1ms: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineReport {
    pub engine: String,
    pub hd_backend: String,
    pub sign_backend: String,
    pub mnemonic: String,
    pub message: String,
    pub ctx: String,
    pub chains: Vec<ChainSignature>,
    pub all_ok: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn chain_path(coin_type: u32) -> String {
    format!("m/44'/{coin_type}'/0'/0'/0'")
}

fn verify_ml_dsa(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_enc) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
        return false;
    };
    let vk = RefVerifyingKey::<MlDsa87>::decode(&pk_enc);
    let Ok(sig_enc) = EncodedSignature::<MlDsa87>::try_from(sig) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &signature)
}

fn verify_fips204(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; Fips204::PK_LEN], _> = pk.try_into() else {
        return false;
    };
    let Ok(pk_key) = Fips204::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; Fips204::SIG_LEN], _> = sig.try_into() else {
        return false;
    };
    pk_key.verify(msg, &sig_arr, ctx)
}

pub fn run_chain(mnemonic: &str, chain: &str) -> Result<ChainSignature, String> {
    let (_, coin_type) = CHAINS
        .iter()
        .copied()
        .find(|(name, _)| *name == chain)
        .ok_or_else(|| format!("cadena desconocida: {chain}"))?;
    let path = chain_path(coin_type);
    let t0 = Instant::now();
    let kp = derive_key_from_mnemonic(mnemonic, None, &path)
        .map_err(|e| format!("derivación {chain}: {e:?}"))?;
    let derive_ms = t0.elapsed().as_secs_f64() * 1e3;
    let pk_qp = kp.public().to_bytes();
    let secret = kp.secret().to_bytes();

    let t1 = Instant::now();
    let expanded_bytes = ExpandedSigningKeyBytes::<FastMlDsa87>::try_from(&secret[..])
        .map_err(|_| "longitud de clave expandida inesperada".to_string())?;
    let expanded = ExpandedSigningKey::<FastMlDsa87>::try_from_expanded(&expanded_bytes)
        .map_err(|_| "fast-ml-dsa rechazó la clave expandida FIPS 204 de qp".to_string())?;
    let import_ms = t1.elapsed().as_secs_f64() * 1e3;
    let pk_fast = expanded.verifying_key().encode();
    let qp_pk_matches_fast = pk_fast.as_slice() == pk_qp.as_slice();

    let t2 = Instant::now();
    let sig = expanded
        .sign_deterministic(TEST_MESSAGE, TEST_CTX)
        .map_err(|e| format!("firma {chain}: {e:?}"))?;
    let sign_cold_ms = t2.elapsed().as_secs_f64() * 1e3;
    let sig_bytes = sig.encode();
    let sig2 = expanded
        .sign_deterministic(TEST_MESSAGE, TEST_CTX)
        .map_err(|e| format!("firma determinista {chain}: {e:?}"))?;
    let deterministic = sig_bytes.as_slice() == sig2.encode().as_slice();

    let n = 1000usize;
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        let s = expanded
            .sign_deterministic(TEST_MESSAGE, TEST_CTX)
            .map_err(|e| format!("firma {chain}: {e:?}"))?;
        times.push(t.elapsed().as_secs_f64() * 1e6);
        std::hint::black_box(&s);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = times.iter().sum::<f64>() / n as f64;
    let p95 = times[(n * 95) / 100];
    let max = times[n - 1];

    let v_ml = verify_ml_dsa(&pk_qp, TEST_MESSAGE, TEST_CTX, &sig_bytes);
    let v_fips = verify_fips204(&pk_qp, TEST_MESSAGE, TEST_CTX, &sig_bytes);
    let wrong = verify_ml_dsa(&pk_qp, b"otro", TEST_CTX, &sig_bytes)
        || verify_fips204(&pk_qp, b"otro", TEST_CTX, &sig_bytes);
    let digest = Sha256::digest(pk_qp);
    let threshold_sign_le_1ms = mean <= 1000.0 && sign_cold_ms <= 1.0;

    Ok(ChainSignature {
        chain: chain.to_string(),
        coin_type,
        path,
        pk_len: pk_qp.len(),
        pk_prefix_hex: hex(&pk_qp[..16]),
        pk_sha256: hex(&digest),
        sig_len: sig_bytes.len(),
        qp_pk_matches_fast,
        derive_ms,
        import_ms,
        sign_warm_n: n,
        sign_warm_mean_us: mean,
        sign_warm_p95_us: p95,
        sign_warm_max_us: max,
        sign_cold_ms,
        verify_ml_dsa_0_1_3: v_ml,
        verify_fips204_0_5_2: v_fips,
        wrong_message_rejected: !wrong,
        deterministic,
        threshold_sign_le_1ms,
    })
}

pub fn run_engine(mnemonic: &str) -> Result<EngineReport, String> {
    let chains: Vec<ChainSignature> = CHAINS
        .iter()
        .map(|(name, _)| run_chain(mnemonic, name))
        .collect::<Result<Vec<_>, String>>()?;
    let all_ok = chains.iter().all(|c| {
        c.pk_len == 2592
            && c.sig_len == 4627
            && c.qp_pk_matches_fast
            && c.verify_ml_dsa_0_1_3
            && c.verify_fips204_0_5_2
            && c.wrong_message_rejected
            && c.deterministic
            && c.threshold_sign_le_1ms
    });
    Ok(EngineReport {
        engine: "g10_signing_engine 0.1.0".to_string(),
        hd_backend: "qp-rusty-crystals-hdwallet 4.1.1 (BIP-32/39/44 endurecida)".to_string(),
        sign_backend: format!("fast-ml-dsa 0.1.1 (clave expandida FIPS 204; {})", "AVX2"),
        mnemonic: mnemonic.to_string(),
        message: String::from_utf8_lossy(TEST_MESSAGE).to_string(),
        ctx: String::from_utf8_lossy(TEST_CTX).to_string(),
        chains,
        all_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_seed_three_chains_signed_by_fast_ml_dsa_and_verified() {
        let report = run_engine(TEST_MNEMONIC).expect("motor");
        assert_eq!(report.chains.len(), 3);
        for c in &report.chains {
            assert!(c.qp_pk_matches_fast, "{c:?}");
            assert!(c.verify_ml_dsa_0_1_3, "{c:?}");
            assert!(c.verify_fips204_0_5_2, "{c:?}");
            assert!(c.wrong_message_rejected, "{c:?}");
            assert!(c.deterministic, "{c:?}");
            assert_eq!(c.pk_len, 2592);
            assert_eq!(c.sig_len, 4627);
        }
        // El umbral ≤1 ms se mide en release (g10_signing_engine); en debug el
        // perfil sin optimizar de fast-ml-dsa es ~6–12 ms por firma.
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
        assert!(report.chains.iter().all(|c| c.qp_pk_matches_fast));
    }

    #[test]
    fn engine_rejects_unknown_chain() {
        assert!(run_chain(TEST_MNEMONIC, "DOGE").is_err());
    }
}
