//! `g10_threshold_fallback` — Prioridad 4 (plan 22-12-26 v4): evalúa
//! bwang729/ml-dsa-threshold (2-de-3 ML-DSA-87, no_std) como respaldo de
//! umbral de baja latencia y verifica la firma con dos verificadores FIPS 204
//! independientes (RustCrypto ml-dsa 0.1.3 y fips204 0.5.2).
//!
//! Uso: g10_threshold_fallback [--runs N] [--json <ruta>] [--fixture <ruta>]

use fips204::traits::{SerDes, Verifier};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use ml_dsa_threshold::fips204::ml_dsa_87 as base;
use ml_dsa_threshold::th_ml_dsa_87 as th;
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

fn verify_ml_dsa(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_enc) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa87>::decode(&pk_enc);
    let Ok(sig_enc) = EncodedSignature::<MlDsa87>::try_from(sig) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &signature)
}

fn verify_fips204(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; fips204::ml_dsa_87::PK_LEN], _> = pk.try_into() else {
        return false;
    };
    let Ok(pk_key) = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; fips204::ml_dsa_87::SIG_LEN], _> = sig.try_into() else {
        return false;
    };
    pk_key.verify(msg, &sig_arr, ctx)
}

fn rnd_pair(n: u64, party: u8) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[..8].copy_from_slice(&n.to_le_bytes());
    r[8] = party;
    r[31] = 0x5a;
    r
}

fn attempt(
    pk: &th::PublicKey,
    shares: &[th::KeyShare; 3],
    msg: &[u8],
    ctx: &[u8],
    n: u64,
) -> (bool, Option<th::Signature>, f64, f64, f64, f64) {
    let t0 = Instant::now();
    let (ca, wa, sa) = th::round1(&shares[0], &rnd_pair(n, 0), n);
    let (cb, wb, sb) = th::round1(&shares[1], &rnd_pair(n, 1), n);
    let t1 = Instant::now();
    let cmts = [ca, cb];
    let sa = th::round2(sa, &shares[0], 0b011, msg, ctx, &cmts).unwrap();
    let sb = th::round2(sb, &shares[1], 0b011, msg, ctx, &cmts).unwrap();
    let t2 = Instant::now();
    let ws = [&wa, &wb];
    let ra = th::round3(sa, &shares[0], &ws).unwrap();
    let rb = th::round3(sb, &shares[1], &ws).unwrap();
    let t3 = Instant::now();
    let sig = th::combine(pk, msg, ctx, &ws, &[&ra, &rb]);
    let t4 = Instant::now();
    let ok = match &sig {
        Some(s) => base::verify(pk, msg, ctx, s),
        None => false,
    };
    (
        ok,
        sig,
        t1.duration_since(t0).as_secs_f64() * 1e3,
        t2.duration_since(t1).as_secs_f64() * 1e3,
        t3.duration_since(t2).as_secs_f64() * 1e3,
        t4.duration_since(t3).as_secs_f64() * 1e3,
    )
}

fn main() {
    let mut runs = 100usize;
    let mut json_path: Option<String> = None;
    let mut fixture_path = "/tmp/g10_threshold_fallback.txt".to_string();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--runs" => {
                runs = it.next().and_then(|v| v.parse().ok()).unwrap_or(100).max(1);
            }
            "--json" => json_path = it.next(),
            "--fixture" => fixture_path = it.next().unwrap_or(fixture_path),
            "-h" | "--help" => {
                println!(
                    "Uso: g10_threshold_fallback [--runs N] [--json <ruta>] [--fixture <ruta>]"
                );
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let msg = b"G10 threshold fallback ML-DSA-87 2-de-3";
    let ctx = b"G10-THR";
    let (pk, shares) = th::dealer_keygen(&[7u8; 32]);
    let mut r1_times = Vec::new();
    let mut r2_times = Vec::new();
    let mut r3_times = Vec::new();
    let mut cb_times = Vec::new();
    let mut total_times = Vec::new();
    let mut ok = 0usize;
    let mut fixture_sig: Option<th::Signature> = None;
    for i in 0..runs as u64 {
        let (success, sig, r1, r2, r3, cb) = attempt(&pk, &shares, msg, ctx, i);
        r1_times.push(r1);
        r2_times.push(r2);
        r3_times.push(r3);
        cb_times.push(cb);
        total_times.push(r1 + r2 + r3);
        if success {
            ok += 1;
            if fixture_sig.is_none() {
                fixture_sig = sig;
            }
        }
    }
    let median = |v: &mut Vec<f64>| -> f64 {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    let r1m = median(&mut r1_times);
    let r2m = median(&mut r2_times);
    let r3m = median(&mut r3_times);
    let cbm = median(&mut cb_times);
    let total_m = median(&mut total_times);
    let rate = ok as f64 / runs as f64;
    let expected_ms = total_m / rate.max(0.01);
    let sig = fixture_sig.expect("ninguna firma exitosa");
    let pk_bytes: &[u8] = &pk;
    let sig_bytes: &[u8] = &sig;
    let verify_base = base::verify(&pk, msg, ctx, &sig);
    let verify_ref = verify_ml_dsa(pk_bytes, msg, ctx, sig_bytes);
    let verify_fips = verify_fips204(pk_bytes, msg, ctx, sig_bytes);
    let wrong_base = base::verify(&pk, b"otro", ctx, &sig);
    let wrong_ref = verify_ml_dsa(pk_bytes, b"otro", ctx, sig_bytes);
    let wrong_fips = verify_fips204(pk_bytes, b"otro", ctx, sig_bytes);
    let fixture = format!(
        "level=ML-DSA-87\npk_len={}\nsig_len={}\nmsg_hex={}\nctx_hex={}\npk_hex={}\nsig_hex={}\n",
        pk_bytes.len(),
        sig_bytes.len(),
        hex(msg),
        hex(ctx),
        hex(pk_bytes),
        hex(sig_bytes)
    );
    std::fs::write(&fixture_path, fixture).expect("fixture");
    let text = std::fs::read_to_string(&fixture_path).unwrap();
    let kv: std::collections::HashMap<_, _> =
        text.lines().filter_map(|l| l.split_once('=')).collect();
    let reread = verify_fips204(
        &hex_decode(kv["pk_hex"]),
        &hex_decode(kv["msg_hex"]),
        &hex_decode(kv["ctx_hex"]),
        &hex_decode(kv["sig_hex"]),
    );
    let report = serde_json::json!({
        "scheme": "ml-dsa-threshold (bwang729) 2-de-3",
        "repo": "https://github.com/bwang729/ml-dsa-threshold",
        "commit": "222f52464afed2e9aa6ad6b79504a8bc2eb8cc81",
        "license": "MIT OR Apache-2.0",
        "level": "ML-DSA-87",
        "runs": runs,
        "successes": ok,
        "success_rate": rate,
        "median_round1_ms": r1m,
        "median_round2_ms": r2m,
        "median_round3_ms": r3m,
        "median_combine_ms": cbm,
        "median_attempt_party_compute_ms": total_m,
        "expected_compute_per_signature_ms_one_party": expected_ms,
        "falsifier_100ms_pass": expected_ms <= 100.0,
        "pk_len": pk_bytes.len(),
        "sig_len": sig_bytes.len(),
        "bytes_sent_per_party_per_attempt": 32 + th::W_LEN + th::RESP_LEN,
        "verify_base_fips204_crate": verify_base,
        "verify_independent_ml_dsa_0_1_3": verify_ref,
        "verify_independent_fips204_0_5_2": verify_fips,
        "wrong_msg_rejected_base": !wrong_base,
        "wrong_msg_rejected_ml_dsa": !wrong_ref,
        "wrong_msg_rejected_fips204": !wrong_fips,
        "fixture_reread_verified": reread,
        "fixture_path": fixture_path,
        "note": "ML-DSA-87 2-de-3, una fiesta; la latencia total añade 2 rondas de red y combine (medido ~1 ms local); software de investigacion sin auditar"
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
    if !(verify_base
        && verify_ref
        && verify_fips
        && !wrong_base
        && !wrong_ref
        && !wrong_fips
        && reread)
    {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_verifies_with_both_independent_verifiers() {
        let msg = b"m";
        let ctx = b"ctx";
        let (pk, shares) = th::dealer_keygen(&[9u8; 32]);
        let mut sig = None;
        for i in 0..64u64 {
            let (ok, s, ..) = attempt(&pk, &shares, msg, ctx, i);
            if ok && s.is_some() {
                sig = s;
                break;
            }
        }
        let sig = sig.expect("sin firma en 64 intentos");
        assert!(verify_ml_dsa(&pk, msg, ctx, &sig));
        assert!(verify_fips204(&pk, msg, ctx, &sig));
        assert!(!verify_fips204(&pk, b"otro", ctx, &sig));
        assert_eq!(pk.len(), 2592);
        assert_eq!(sig.len(), 4627);
    }
}
