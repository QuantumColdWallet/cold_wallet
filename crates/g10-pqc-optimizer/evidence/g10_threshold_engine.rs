//! `g10_threshold_engine` — Prioridad 1 (plan 22-12-26 v6): consolida el
//! módulo `talus` one-round de confium-tc-ml-dsa 0.10.19 como motor threshold
//! del prototipo, con 2-de-3 y 3-de-5 ML-DSA-87.
//!
//! Cada firma incluye preprocesamiento BCC fresco (preprocess_batch de 16
//! candidatos) + ronda online única (sign_one_round), y se verifica con
//! ml-dsa 0.1.3 y fips204 0.5.2 independientes. Falsador: firma total
//! ≤ 100 ms en 2 vCPU.
//!
//! Uso: g10_threshold_engine [--runs N] [--json <ruta>] [--fixture <ruta>]

use confium_tc_ml_dsa::inprocess;
use confium_tc_ml_dsa::talus::{preprocess_batch, sign_one_round, TalusKeyShare};
use fips204::traits::{SerDes, Verifier};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa87, Signature, SigningKey, VerifyingKey,
};
use std::time::Instant;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx]
}

fn main() {
    let mut runs = 10usize;
    let mut json_path: Option<String> = None;
    let mut fixture_path = "/tmp/g10_threshold_engine.txt".to_string();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--runs" => {
                runs = it.next().and_then(|v| v.parse().ok()).unwrap_or(10).max(1);
            }
            "--json" => json_path = it.next(),
            "--fixture" => fixture_path = it.next().unwrap_or(fixture_path),
            "-h" | "--help" => {
                println!("Uso: g10_threshold_engine [--runs N] [--json <ruta>] [--fixture <ruta>]");
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let ssk = SigningKey::<MlDsa87>::from_seed(&[7u8; 32].into());
    #[allow(deprecated)]
    let mut expanded = ssk.expanded_key().to_expanded().to_vec();
    let expected_pk = ssk.verifying_key().encode();
    let ctx: &[u8] = b"G10-THR";
    let mut results = Vec::new();
    let mut fixture_saved = false;
    let mut all_ok = true;

    for (t, n) in [(2u32, 3u32), (3u32, 5u32)] {
        let t0 = Instant::now();
        let out = inprocess::dealer_keygen::<MlDsa87>(&expanded, t, n).expect("dealer");
        let dealer_ms = t0.elapsed().as_secs_f64() * 1e3;
        let keys: Vec<TalusKeyShare> = (0..t as usize)
            .map(|i| TalusKeyShare::from_share_blob::<MlDsa87>(&out.shares[i]).expect("share"))
            .collect();
        let mut total_times = Vec::new();
        let mut pre_times = Vec::new();
        let mut online_times = Vec::new();
        let mut attempts = Vec::new();
        let mut sig_len = 0usize;
        let mut last_sig = Vec::new();
        let mut last_msg = Vec::new();
        let mut verifies = true;
        let mut wrong_rejected = true;
        for r in 0..runs {
            let msg = [
                b"G10 threshold engine ".as_slice(),
                format!("{t}/{n} #{r}").as_bytes(),
            ]
            .concat();
            let t_pre = Instant::now();
            let batch = preprocess_batch::<MlDsa87>(&out.public_key, t, n, 16).expect("preprocess");
            let pre_ms = t_pre.elapsed().as_secs_f64() * 1e3;
            let att = batch.stats.attempts;
            let presigs: Vec<Vec<_>> = batch.per_party.into_iter().take(t as usize).collect();
            let t_on = Instant::now();
            let sig = sign_one_round::<MlDsa87>(&keys, presigs, &out.public_key, t, &msg, ctx)
                .expect("sign_one_round");
            let on_ms = t_on.elapsed().as_secs_f64() * 1e3;
            let v1 = verify_ml_dsa(&out.public_key, &msg, ctx, &sig);
            let v2 = verify_fips204(&out.public_key, &msg, ctx, &sig);
            let wrong = verify_ml_dsa(&out.public_key, b"otro", ctx, &sig)
                || verify_fips204(&out.public_key, b"otro", ctx, &sig);
            verifies &= v1 && v2;
            wrong_rejected &= !wrong;
            pre_times.push(pre_ms);
            online_times.push(on_ms);
            total_times.push(pre_ms + on_ms);
            attempts.push(att);
            sig_len = sig.len();
            last_sig = sig;
            last_msg = msg;
        }
        let total_sorted = {
            let mut v = total_times.clone();
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v
        };
        let p50 = percentile(&total_sorted, 0.5);
        let p95 = percentile(&total_sorted, 0.95);
        let max = *total_sorted.last().unwrap();
        let mean = total_times.iter().sum::<f64>() / total_times.len() as f64;
        let pre_mean = pre_times.iter().sum::<f64>() / pre_times.len() as f64;
        let on_mean = online_times.iter().sum::<f64>() / online_times.len() as f64;
        let ok = verifies
            && wrong_rejected
            && p50 <= 100.0
            && p95 <= 100.0
            && out.public_key == expected_pk.as_slice();
        all_ok &= ok;
        if !fixture_saved {
            let f = format!(
                "level=ML-DSA-87\npk_len={}\nsig_len={}\nmsg_hex={}\nctx_hex={}\npk_hex={}\nsig_hex={}\n",
                out.public_key.len(),
                last_sig.len(),
                hex(&last_msg),
                hex(ctx),
                hex(&out.public_key),
                hex(&last_sig)
            );
            std::fs::write(&fixture_path, f).expect("fixture");
            fixture_saved = true;
        }
        results.push(serde_json::json!({
            "threshold": t,
            "parties": n,
            "dealer_ms": dealer_ms,
            "runs": runs,
            "preprocess_batch16_mean_ms": pre_mean,
            "online_sign_mean_ms": on_mean,
            "total_median_ms": p50,
            "total_p95_ms": p95,
            "total_mean_ms": mean,
            "total_max_ms": max,
            "preprocess_attempts_min": attempts.iter().min().unwrap(),
            "preprocess_attempts_max": attempts.iter().max().unwrap(),
            "pk_len": out.public_key.len(),
            "sig_len": sig_len,
            "verify_ml_dsa_0_1_3_and_fips204_0_5_2": verifies,
            "wrong_msg_rejected": wrong_rejected,
            "pk_matches_original": out.public_key == expected_pk.as_slice(),
            "falsifier_total_le_100ms_pass": p50 <= 100.0 && p95 <= 100.0,
            "ok": ok
        }));
    }
    expanded.iter_mut().for_each(|b| *b = 0);
    let report = serde_json::json!({
        "engine": "g10_threshold_engine 0.1.0",
        "backend": "confium-tc-ml-dsa 0.10.19 modulo talus one-round (software enclave model; no auditado)",
        "level": "ML-DSA-87",
        "cpu": "2 vCPU",
        "falsifier": "firma total <= 100 ms en 2 vCPU",
        "results": results,
        "fixture": fixture_path,
        "all_ok": all_ok,
        "caveats": [
            "preprocesador modelado como enclave en software (no TEE real); produccion requiere TEE atestiguado o MPC distribuido de nonces",
            "no hay limite de firmas por clave ni rotacion documentado en SECURITY.md",
            "el esquema principal de 5 rondas del mismo crate filtra s1/s2/t0 con una firma; aqui solo se usa el modulo talus one-round",
            "crate de investigacion sin auditoria"
        ]
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
    if !all_ok {
        std::process::exit(1);
    }
}
