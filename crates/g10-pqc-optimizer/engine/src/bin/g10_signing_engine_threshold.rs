//! `g10_signing_engine_threshold` — Prioridad 4 (plan 22-12-26 v5): integra el
//! motor de firma único (qp HD + fast-ml-dsa para BTC/ETH/SOL) con la capa
//! threshold elegida (confium `talus` one-round, 2-de-3 ML-DSA-87).
//!
//! La misma semilla BIP-39 deriva las claves de las tres cadenas; para BTC se
//! comparte la clave expandida FIPS 204 con confium (dealer 2-de-3) y se firma
//! un mensaje con el módulo `talus` (preprocess_batch + sign_one_round). Cada
//! firma se verifica con ml-dsa 0.1.3 y fips204 0.5.2.
//!
//! Uso: g10_signing_engine_threshold [--mnemonic <frase>] [--json <ruta>]

use confium_tc_ml_dsa::inprocess;
use confium_tc_ml_dsa::talus::{preprocess_batch, sign_one_round, TalusKeyShare};
use fips204::traits::{SerDes, Verifier};
use g10_signing_engine::{chain_path, run_engine, TEST_MNEMONIC};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use qp_rusty_crystals_hdwallet::derive_key_from_mnemonic;
use std::time::Instant;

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

fn main() {
    let mut mnemonic = TEST_MNEMONIC.to_string();
    let mut json_path: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--mnemonic" => mnemonic = it.next().unwrap_or(mnemonic),
            "--json" => json_path = it.next(),
            "-h" | "--help" => {
                println!("Uso: g10_signing_engine_threshold [--mnemonic <frase>] [--json <ruta>]");
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let individual = run_engine(&mnemonic).expect("motor individual");

    // Misma semilla, BTC: derivar keypair qp y compartir con confium 2-de-3.
    let path = chain_path(0);
    let t_derive = Instant::now();
    let kp = derive_key_from_mnemonic(&mnemonic, None, &path).expect("derive btc");
    let derive_ms = t_derive.elapsed().as_secs_f64() * 1e3;
    let pk = kp.public().to_bytes();
    let secret = kp.secret().to_bytes();
    let mut expanded = secret.to_vec();
    drop(secret);
    let t_dealer = Instant::now();
    let out = inprocess::dealer_keygen::<MlDsa87>(&expanded, 2, 3).expect("dealer");
    let dealer_ms = t_dealer.elapsed().as_secs_f64() * 1e3;
    inprocess::zeroize_expanded_key(&mut expanded);
    let pk_matches = out.public_key == pk;
    let keys: Vec<TalusKeyShare> = (0..2)
        .map(|i| TalusKeyShare::from_share_blob::<MlDsa87>(&out.shares[i]).expect("share"))
        .collect();
    let msg = b"G10 engine threshold: misma semilla, BTC 2-de-3 ML-DSA-87";
    let ctx: &[u8] = b"G10-THR";
    let t_pre = Instant::now();
    let batch = preprocess_batch::<MlDsa87>(&out.public_key, 2, 3, 16).expect("preprocess");
    let preprocess_ms = t_pre.elapsed().as_secs_f64() * 1e3;
    let attempts = batch.stats.attempts;
    let presigs: Vec<Vec<_>> = batch.per_party.into_iter().take(2).collect();
    let t_on = Instant::now();
    let sig = sign_one_round::<MlDsa87>(&keys, presigs, &out.public_key, 2, msg, ctx)
        .expect("talus sign");
    let online_ms = t_on.elapsed().as_secs_f64() * 1e3;
    let total_threshold_ms = preprocess_ms + online_ms;
    let v_ml = verify_ml_dsa(&pk, msg, ctx, &sig);
    let v_fips = verify_fips204(&pk, msg, ctx, &sig);
    let wrong = verify_ml_dsa(&pk, b"otro", ctx, &sig) || verify_fips204(&pk, b"otro", ctx, &sig);
    let threshold_ok = pk_matches && v_ml && v_fips && !wrong && total_threshold_ms <= 500.0;

    let report = serde_json::json!({
        "engine": "g10_signing_engine_threshold 0.1.0",
        "mnemonic": mnemonic,
        "individual": individual,
        "threshold": {
            "backend": "confium-tc-ml-dsa 0.10.19 modulo talus one-round (2-de-3, ML-DSA-87)",
            "chain": "BTC",
            "path": path,
            "derive_ms": derive_ms,
            "dealer_ms": dealer_ms,
            "preprocess_batch16_ms": preprocess_ms,
            "preprocess_attempts": attempts,
            "online_sign_one_round_ms": online_ms,
            "total_threshold_ms": total_threshold_ms,
            "threshold_le_500ms": total_threshold_ms <= 500.0,
            "pk_matches": pk_matches,
            "verify_ml_dsa_0_1_3": v_ml,
            "verify_fips204_0_5_2": v_fips,
            "wrong_msg_rejected": !wrong,
            "pk_len": pk.len(),
            "sig_len": sig.len(),
            "ok": threshold_ok
        },
        "all_ok": individual.all_ok && threshold_ok
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
    if !report["all_ok"].as_bool().unwrap_or(false) {
        std::process::exit(1);
    }
}
