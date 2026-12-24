//! `g10_confium_threshold` — Prioridad 1 (plan 22-12-26 v5): compila y mide
//! `confium-tc-ml-dsa 0.10.19` para ML-DSA-87 en 2-de-3 y 3-de-5:
//!  - esquema principal de 5 rondas (dealer + threshold_sign),
//!  - módulo `talus` one-round-online (preprocess_batch + sign_one_round).
//!
//! Cada firma se verifica con ml-dsa 0.1.3 y fips204 0.5.2 (sin modificar).
//!
//! Uso: g10_confium_threshold [--runs N] [--json <ruta>] [--fixture <ruta>]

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

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let mut runs = 40usize;
    let mut json_path: Option<String> = None;
    let mut fixture_path = "/tmp/g10_confium_threshold.txt".to_string();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--runs" => {
                runs = it.next().and_then(|v| v.parse().ok()).unwrap_or(40).max(1);
            }
            "--json" => json_path = it.next(),
            "--fixture" => fixture_path = it.next().unwrap_or(fixture_path),
            "-h" | "--help" => {
                println!(
                    "Uso: g10_confium_threshold [--runs N] [--json <ruta>] [--fixture <ruta>]"
                );
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let msg = b"G10 confium threshold ML-DSA-87";
    let ctx: &[u8] = b"";
    let ssk = SigningKey::<MlDsa87>::from_seed(&[7u8; 32].into());
    #[allow(deprecated)]
    let mut expanded = ssk.expanded_key().to_expanded().to_vec();
    let expected_pk = ssk.verifying_key().encode();

    let mut main_results = Vec::new();
    type Fixture = (Vec<u8>, Vec<u8>, Vec<u8>, u8, u32);
    let mut fixture: Option<Fixture> = None;
    let mut fixture_msg = msg.to_vec();
    for (t, n) in [(2u32, 3u32), (3u32, 5u32)] {
        let t0 = Instant::now();
        let out = inprocess::dealer_keygen::<MlDsa87>(&expanded, t, n).expect("dealer");
        let dealer_ms = t0.elapsed().as_secs_f64() * 1e3;
        assert_eq!(out.public_key, expected_pk.as_slice());
        let shares: Vec<Vec<u8>> = out.shares.iter().take(t as usize).cloned().collect();
        let mut times = Vec::with_capacity(runs);
        let mut sig_ok = true;
        let mut sig_bytes = Vec::new();
        for i in 0..runs {
            let m = [msg.as_slice(), format!(" #{i}").as_bytes()].concat();
            let ts = Instant::now();
            let sig = inprocess::threshold_sign::<MlDsa87>(&shares, t, &m).expect("sign");
            times.push(ts.elapsed().as_secs_f64() * 1e3);
            let v1 = verify_ml_dsa(&out.public_key, &m, ctx, &sig);
            let v2 = verify_fips204(&out.public_key, &m, ctx, &sig);
            sig_ok &= v1 && v2;
            if i == 0 {
                sig_bytes = sig;
                fixture_msg = m.clone();
            }
        }
        let p50 = median(&mut times);
        let mean = times.iter().sum::<f64>() / times.len() as f64;
        let max = times.iter().cloned().fold(0.0, f64::max);
        if fixture.is_none() {
            fixture = Some((
                out.public_key.clone(),
                sig_bytes.clone(),
                fixture_msg.clone(),
                t as u8,
                n,
            ));
        }
        main_results.push(serde_json::json!({
            "scheme": "confium-tc-ml-dsa main 5-round dealer threshold",
            "threshold": t,
            "parties": n,
            "dealer_ms": dealer_ms,
            "runs": runs,
            "sign_median_ms": p50,
            "sign_mean_ms": mean,
            "sign_max_ms": max,
            "verify_ml_dsa_and_fips204": sig_ok,
            "pk_len": out.public_key.len(),
            "sig_len": sig_bytes.len()
        }));
    }

    let mut talus_results = Vec::new();
    for (t, n) in [(2u32, 3u32), (3u32, 5u32)] {
        let out = inprocess::dealer_keygen::<MlDsa87>(&expanded, t, n).expect("dealer talus");
        let keys: Vec<TalusKeyShare> = (0..t as usize)
            .map(|i| TalusKeyShare::from_share_blob::<MlDsa87>(&out.shares[i]).expect("share"))
            .collect();
        let tp = Instant::now();
        let batch = preprocess_batch::<MlDsa87>(&out.public_key, t, n, 16).expect("preprocess");
        let preprocess_ms = tp.elapsed().as_secs_f64() * 1e3;
        let attempts = batch.stats.attempts;
        let presigs: Vec<Vec<_>> = batch.per_party.into_iter().take(t as usize).collect();
        let ts = Instant::now();
        let sig = sign_one_round::<MlDsa87>(&keys, presigs, &out.public_key, t, msg, ctx)
            .expect("talus sign");
        let online_ms = ts.elapsed().as_secs_f64() * 1e3;
        let v1 = verify_ml_dsa(&out.public_key, msg, ctx, &sig);
        let v2 = verify_fips204(&out.public_key, msg, ctx, &sig);
        talus_results.push(serde_json::json!({
            "scheme": "confium talus one-round module (preprocessing in software)",
            "threshold": t,
            "parties": n,
            "preprocess_batch16_ms": preprocess_ms,
            "preprocess_attempts": attempts,
            "online_sign_one_round_ms": online_ms,
            "verify_ml_dsa_and_fips204": v1 && v2,
            "pk_len": out.public_key.len(),
            "sig_len": sig.len()
        }));
    }
    expanded.iter_mut().for_each(|b| *b = 0);
    let (pk, sig, fmsg, ft, _fn) = fixture.expect("fixture");
    let f = format!(
        "level=ML-DSA-87\npk_len={}\nsig_len={}\nmsg_hex={}\nctx_hex=\npk_hex={}\nsig_hex={}\n",
        pk.len(),
        sig.len(),
        hex(&fmsg),
        hex(&pk),
        hex(&sig)
    );
    std::fs::write(&fixture_path, f).expect("fixture");
    let report = serde_json::json!({
        "crate": "confium-tc-ml-dsa 0.10.19 (crates.io; repo confium/confium @ 640fb9b)",
        "license": "BSD-2-Clause",
        "level": "ML-DSA-87",
        "cpu": "2 vCPU",
        "main_threshold_5_round": main_results,
        "talus_one_round_module": talus_results,
        "fixture_threshold": ft,
        "fixture_path": fixture_path,
        "security_note": "SECURITY.md del crate: el esquema principal de 5 rondas revela c·s1, c·s2 y c·t0 a los participantes; una sola firma permite recuperar s1, s2 y t0 a un participante. El módulo talus modela el preprocesador como enclave en software (no es un TEE real) y su frontera de confianza está documentada."
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
}
