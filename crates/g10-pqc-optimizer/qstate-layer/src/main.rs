//! `g10_qstate_eval` — Prioridad 3 (plan 22-12-26 v6): evalúa qstate 0.1.1
//! (MIT, crates.io): híbrido ML-DSA-87 + SLH-DSA-SHAKE-256f, autorización
//! t-de-n (3-de-5) y puertas de digest application-level para BTC/ETH/SOL.
//!
//! Notas:
//!  - `qstate-adapters` (los adaptadores oficiales) no está publicado en
//!    crates.io y el repo GitHub no está disponible; aquí se evalúa la
//!    puerta de digest equivalente con el núcleo qstate y se etiqueta como
//!    simulación application-level, no como adaptador oficial.
//!  - No hay firma threshold: t-de-n son t firmas híbridas completas.
//!
//! Uso: g10_qstate_eval [--runs N] [--json <ruta>]

use qstate::hash::to_hex;
use qstate::parallel;
use qstate::policy::{self, KeySet};
use qstate::{HybridSecretKey, SignatureSuite, hybrid};
use sha2::{Digest, Sha256};
use std::time::Instant;

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn stats(mut v: Vec<f64>) -> serde_json::Value {
    let n = v.len();
    let mean = v.iter().sum::<f64>() / n as f64;
    let max = v.iter().cloned().fold(0.0, f64::max);
    let p50 = median(&mut v);
    serde_json::json!({"runs": n, "median_ms": p50, "mean_ms": mean, "max_ms": max})
}

fn chain_gate(
    keyset: &KeySet,
    sks: &[HybridSecretKey],
    chain: &str,
    digest: &[u8],
) -> Result<(f64, f64, usize, bool), qstate::Error> {
    let mut msg = format!("qstate-adapter/v1/{chain}/").into_bytes();
    msg.extend_from_slice(digest);
    let ctx = format!("qstate/{chain}").into_bytes();
    let signers = [0u8, 2, 4];
    let t0 = Instant::now();
    let auths = signers
        .iter()
        .map(|&i| keyset.authorize(i, &sks[usize::from(i)], &msg, &ctx))
        .collect::<qstate::Result<Vec<_>>>()?;
    let sign_ms = t0.elapsed().as_secs_f64() * 1e3;
    let bytes = auths.iter().map(|a| a.to_bytes().len()).sum();
    let t1 = Instant::now();
    let ok = policy::verify_threshold(keyset, &msg, &ctx, &auths).is_ok();
    let bad = policy::verify_threshold(keyset, &msg, &ctx, &auths[..2]).is_err();
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    Ok((sign_ms, verify_ms, bytes, ok && bad))
}

fn main() {
    let mut runs = 5usize;
    let mut json_path: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--runs" => {
                runs = it.next().and_then(|v| v.parse().ok()).unwrap_or(5).max(1);
            }
            "--json" => json_path = it.next(),
            "-h" | "--help" => {
                println!("Uso: g10_qstate_eval [--runs N] [--json <ruta>]");
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let suite = SignatureSuite::DEFAULT;
    let ctx = b"g10/qstate/eval";
    let msg = b"G10 qstate hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f";

    let t0 = Instant::now();
    let sks: Vec<HybridSecretKey> = (0..5)
        .map(|_| HybridSecretKey::generate(suite))
        .collect::<qstate::Result<_>>()
        .expect("keygen");
    let keygen_ms = t0.elapsed().as_secs_f64() * 1e3;
    let keyset =
        KeySet::new(0, 3, sks.iter().map(|k| k.public_key().clone()).collect()).expect("keyset");
    let pk_len = sks[0].public_key().to_bytes().len();
    let keyset_len = keyset.to_bytes().len();

    // Firma híbrida individual.
    let mut sign_times = Vec::new();
    let mut verify_times = Vec::new();
    let mut last_sig = None;
    let mut report = None;
    for _ in 0..runs {
        let t = Instant::now();
        let sig = hybrid::sign(&sks[0], msg, ctx).expect("sign");
        sign_times.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        let r = qstate::hybrid::verify_report(sks[0].public_key(), msg, ctx, &sig);
        verify_times.push(t.elapsed().as_secs_f64() * 1e3);
        report = Some(r);
        last_sig = Some(sig);
    }
    let sig = last_sig.expect("sig");
    let rep = report.expect("report");
    let sig_len = sig.to_bytes().len();
    let wrong_rejected = !qstate::verify(sks[0].public_key(), b"otro", ctx, &sig);

    // 3-de-5: autorizaciones serial y en paralelo (rayon, 2 vCPU).
    let signers = [(0u8, &sks[0]), (2u8, &sks[2]), (4u8, &sks[4])];
    let t = Instant::now();
    let auths_serial = signers
        .iter()
        .map(|(i, sk)| keyset.authorize(*i, sk, msg, ctx))
        .collect::<qstate::Result<Vec<_>>>()
        .expect("serial auth");
    let threshold_serial_sign_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let auths_par = parallel::sign_threshold(&keyset, &signers, msg, ctx).expect("par auth");
    let threshold_parallel_sign_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let ok_seq = policy::verify_threshold(&keyset, msg, ctx, &auths_serial).is_ok();
    let threshold_verify_seq_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let ok_par = parallel::verify_threshold(&keyset, msg, ctx, &auths_par).is_ok();
    let threshold_verify_par_ms = t.elapsed().as_secs_f64() * 1e3;
    let auth_len: usize = auths_serial.iter().map(|a| a.to_bytes().len()).sum();
    let t_minus_one_rejected =
        policy::verify_threshold(&keyset, msg, ctx, &auths_serial[..2]).is_err();
    let wrong_msg_threshold_rejected =
        policy::verify_threshold(&keyset, b"otro", ctx, &auths_serial).is_err();

    // Puertas de digest application-level BTC/ETH/SOL (equivalentes, no el
    // crate oficial qstate-adapters que no está disponible).
    let sample_btc = b"bitcoin-testnet4-sample-unsigned-tx-bytes";
    let sample_eth = b"ethereum-sepolia-sample-eip712-typed-data";
    let sample_sol = b"solana-devnet-sample-legacy-message-bytes";
    let d_btc = Sha256::digest(sample_btc);
    let d_eth = Sha256::digest(sample_eth);
    let d_sol = Sha256::digest(sample_sol);
    let (btc_s, btc_v, btc_b, btc_ok) =
        chain_gate(&keyset, &sks, "bitcoin", &d_btc).expect("btc gate");
    let (eth_s, eth_v, eth_b, eth_ok) =
        chain_gate(&keyset, &sks, "ethereum", &d_eth).expect("eth gate");
    let (sol_s, sol_v, sol_b, sol_ok) =
        chain_gate(&keyset, &sks, "solana", &d_sol).expect("sol gate");

    let sign_stats = stats(sign_times);
    let verify_stats = stats(verify_times);
    let sign_median = sign_stats["median_ms"].as_f64().unwrap();
    let out = serde_json::json!({
        "crate": "qstate 0.1.1 (MIT, crates.io; repo github.com/Mattbusel/qstate no disponible: 404)",
        "suite": "ML-DSA-87 + SLH-DSA-SHAKE-256f (default)",
        "cpu": "2 vCPU",
        "keygen_5_keys_ms": keygen_ms,
        "pk_len": pk_len,
        "keyset_len": keyset_len,
        "hybrid_signature_len": sig_len,
        "hybrid_sign": sign_stats,
        "hybrid_verify": verify_stats,
        "verify_report_ml_dsa": rep.ml_dsa,
        "verify_report_slh_dsa": rep.slh_dsa,
        "verify_report_valid": rep.valid(),
        "wrong_msg_rejected": wrong_rejected,
        "threshold": {
            "policy": "3-de-5 (t firmas híbridas independientes; NO es firma threshold)",
            "auth_len_each": auth_len / 3,
            "auth_total_len": auth_len,
            "serial_sign_ms": threshold_serial_sign_ms,
            "parallel_sign_2vcpu_ms": threshold_parallel_sign_ms,
            "verify_seq_ms": threshold_verify_seq_ms,
            "verify_parallel_ms": threshold_verify_par_ms,
            "verify_seq_ok": ok_seq,
            "verify_parallel_ok": ok_par,
            "t_minus_one_rejected": t_minus_one_rejected,
            "wrong_msg_rejected": wrong_msg_threshold_rejected
        },
        "adapters": {
            "official_qstate_adapters_available": false,
            "motivo": "qstate-adapters no está en crates.io y el repo GitHub devuelve 404; se evaluó una puerta de digest application-level equivalente con el núcleo qstate (no es el adaptador oficial)",
            "integration_level": "application-level: el gasto on-chain sigue siendo ECDSA/Schnorr/Ed25519; se requiere cambio de consenso para verificación PQ nativa",
            "bitcoin": {"sign_ms": btc_s, "verify_ms": btc_v, "auth_bytes": btc_b, "ok": btc_ok, "digest_hex": to_hex(&d_btc)},
            "ethereum": {"sign_ms": eth_s, "verify_ms": eth_v, "auth_bytes": eth_b, "ok": eth_ok, "digest_hex": to_hex(&d_eth)},
            "solana": {"sign_ms": sol_s, "verify_ms": sol_v, "auth_bytes": sol_b, "ok": sol_ok, "digest_hex": to_hex(&d_sol)}
        },
        "falsifier_hybrid_gt_500ms": sign_median > 500.0,
        "falsifier_min_hybrid_under_500ms": sign_median <= 500.0,
        "falsifier_threshold_parallel_gt_500ms": threshold_parallel_sign_ms > 500.0,
        "notes": [
            "t-de-n = t firmas híbridas completas; no reduce tamaño ni cómputo frente a una firma threshold real",
            "firma híbrida 54 485 B; 3-de-5 = 3 autorizaciones de 54 486 B",
            "SLH-DSA-SHAKE-256f es el coste dominante; en 2 vCPU se mide aquí",
            "qstate no auditado; ml-dsa 0.1.2 no zeroiza intermedios de firma"
        ]
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&out).unwrap()).expect("json");
    }
}
