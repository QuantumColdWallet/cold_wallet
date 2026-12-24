//! `g10_sign_individual` — Fase 4 (prioridad 4) del plan 22-12-26:
//! firma individual ML-DSA-87 con `fast-ml-dsa` (AVX2/AVX-512 por despacho en
//! tiempo de ejecución) y verificación independiente con RustCrypto
//! `ml-dsa 0.1.3` (FIPS 204). Mide keygen, firma en caliente, firma fría desde
//! semilla y verificación; escribe un fixture firmado para auditar.
//!
//! Uso: g10_sign_individual [--json <ruta>] [--fixture <ruta>]

use fast_ml_dsa::{MlDsa87 as FastMlDsa87, Seed, SigningKey, VerifyingKey};
use fips204::ml_dsa_87 as Fips204;
use fips204::traits::{SerDes as FipsSerDes, Verifier as FipsVerifier};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey as RefVerifyingKey,
};
use std::hint::black_box;
use std::time::Instant;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn independent_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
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

fn main() {
    let mut json_path: Option<String> = None;
    let mut fixture_path = "/tmp/g10_sign_individual.txt".to_string();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--json" => json_path = it.next(),
            "--fixture" => fixture_path = it.next().unwrap_or(fixture_path),
            "-h" | "--help" => {
                println!("Uso: g10_sign_individual [--json <ruta>] [--fixture <ruta>]");
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let seed = Seed::from([0x42u8; 32]);
    let msg = b"G10 fast-ml-dsa ML-DSA-87 en 2 vCPU";
    let ctx = b"G10-FAST";

    let n_kg = 1000usize;
    let t0 = Instant::now();
    for i in 0..n_kg {
        let s = Seed::from([(i & 0xff) as u8; 32]);
        black_box(SigningKey::<FastMlDsa87>::from_seed(&s));
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / n_kg as f64;

    let sk = SigningKey::<FastMlDsa87>::from_seed(&seed);
    let pk = sk.verifying_key_encoded();

    let n_sig = 1000usize;
    let t1 = Instant::now();
    let mut last = None;
    for _ in 0..n_sig {
        let s = sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .expect("firma");
        black_box(&s);
        last = Some(s);
    }
    let sign_warm_us = t1.elapsed().as_secs_f64() * 1e6 / n_sig as f64;
    let signature = last.unwrap();
    let sig_bytes = signature.encode();

    let n_cold = 200usize;
    let t2 = Instant::now();
    for _ in 0..n_cold {
        black_box(
            SigningKey::<FastMlDsa87>::sign_from_seed(
                &seed,
                msg,
                ctx,
                &fast_ml_dsa::B32::default(),
            )
            .expect("sign_from_seed"),
        );
    }
    let sign_cold_us = t2.elapsed().as_secs_f64() * 1e6 / n_cold as f64;

    let n_ver = 1000usize;
    let t3 = Instant::now();
    for _ in 0..n_ver {
        black_box(VerifyingKey::<FastMlDsa87>::verify_encoded(
            &pk, msg, ctx, &sig_bytes,
        ));
    }
    let verify_us = t3.elapsed().as_secs_f64() * 1e6 / n_ver as f64;
    let verify_fast = VerifyingKey::<FastMlDsa87>::verify_encoded(&pk, msg, ctx, &sig_bytes);
    let verify_indep = independent_verify(&pk[..], msg, ctx, &sig_bytes[..]);
    let verify_fips = verify_fips204(&pk[..], msg, ctx, &sig_bytes[..]);
    let wrong_msg = independent_verify(&pk[..], b"otro", ctx, &sig_bytes[..]);
    let wrong_ctx = independent_verify(&pk[..], msg, b"otro", &sig_bytes[..]);
    let wrong_fips = verify_fips204(&pk[..], b"otro", ctx, &sig_bytes[..]);
    let sig_len = sig_bytes.len();
    let pk_len = pk.len();
    assert!(verify_fast && verify_indep && verify_fips && !wrong_msg && !wrong_ctx && !wrong_fips);

    let fixture = format!(
        "level=ML-DSA-87\npk_len={pk_len}\nsig_len={sig_len}\nmsg_hex={}\nctx_hex={}\npk_hex={}\nsig_hex={}\n",
        hex(msg),
        hex(ctx),
        hex(&pk[..]),
        hex(&sig_bytes[..])
    );
    std::fs::write(&fixture_path, fixture).expect("escribir fixture");
    // El fixture debe pasar el verificador independiente al releerlo.
    let text = std::fs::read_to_string(&fixture_path).unwrap();
    let kv: std::collections::HashMap<_, _> =
        text.lines().filter_map(|l| l.split_once('=')).collect();
    let reread_ok = independent_verify(
        &hex_decode(kv["pk_hex"]),
        &hex_decode(kv["msg_hex"]),
        &hex_decode(kv["ctx_hex"]),
        &hex_decode(kv["sig_hex"]),
    );
    assert!(reread_ok);

    let report = serde_json::json!({
        "scheme": "fast-ml-dsa",
        "version": "0.1.1",
        "level": "ML-DSA-87 (FIPS 204)",
        "simd_runtime": "AVX2 (CPU local sin AVX-512)",
        "keygen_us": keygen_us,
        "sign_warm_us": sign_warm_us,
        "sign_cold_from_seed_us": sign_cold_us,
        "verify_us": verify_us,
        "pk_len": pk_len,
        "sig_len": sig_len,
        "verify_fast": verify_fast,
        "verify_independent_ml_dsa_0_1_3": verify_indep,
        "verify_independent_fips204_0_5_2": verify_fips,
        "wrong_msg_rejected": !wrong_msg,
        "wrong_ctx_rejected": !wrong_ctx,
        "wrong_msg_rejected_fips204": !wrong_fips,
        "threshold_sign_le_1ms": sign_warm_us <= 1000.0 && sign_cold_us <= 1000.0,
        "fixture_path": fixture_path,
        "fixture_reread_verified": reread_ok,
        "json_path": json_path
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
    if !report["threshold_sign_le_1ms"].as_bool().unwrap_or(false) {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_sign_verifies_independently_and_wrong_contexts_fail() {
        let seed = Seed::from([0x24u8; 32]);
        let sk = SigningKey::<FastMlDsa87>::from_seed(&seed);
        let pk = sk.verifying_key_encoded();
        let sig = sk
            .expanded_key()
            .sign_deterministic(b"m", b"ctx")
            .unwrap()
            .encode();
        assert!(independent_verify(&pk[..], b"m", b"ctx", &sig[..]));
        assert!(verify_fips204(&pk[..], b"m", b"ctx", &sig[..]));
        assert!(!independent_verify(&pk[..], b"m", b"otra", &sig[..]));
        assert!(!verify_fips204(&pk[..], b"m", b"otra", &sig[..]));
        assert!(!independent_verify(&pk[..], b"otra", b"ctx", &sig[..]));
        assert!(!verify_fips204(&pk[..], b"otra", b"ctx", &sig[..]));
        assert_eq!(pk.len(), 2592);
        assert_eq!(sig.len(), 4627);
    }
}
