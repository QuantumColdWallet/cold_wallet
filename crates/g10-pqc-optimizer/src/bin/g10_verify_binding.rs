//! Verificación de vinculación de metadatos de la atestación G10PQC1.
//!
//! Construye una atestación ML-DSA-87 válida y ejecuta una batería de
//! manipulaciones del recibo (chain, from, to, amount, fee, timestamp, nonce,
//! red, unidad, digest, payload, firma, flag): todas deben ser rechazadas por
//! `verify_attestation`. Sale con código 1 si alguna manipulación verifica.
//!
//! Uso: `g10_verify_binding [--json <ruta>]`

use g10_pqc_optimizer::attest::{build_attestation, verify_attestation, Attestation};
use quantum_wallet::dilithium::DilithiumKeyPair;
use serde_json::json;
use std::fs;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut json_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--json" && i + 1 < args.len() {
            json_path = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("Uso: g10_verify_binding [--json <ruta>]");
            std::process::exit(2);
        }
    }

    let pq = DilithiumKeyPair::from_seed(&[7_u8; 48]);
    let good = build_attestation(
        &pq,
        "bitcoin",
        "bitcoin-testnet4",
        "tb1qfrom",
        "tb1qto",
        99_839,
        161,
        "sat",
        1_797_991_000,
        &[1, 2, 3, 4, 5, 6, 7, 8],
        false,
    );
    let valid_result = verify_attestation(&good);
    let valid_ok = valid_result.is_ok();
    let valid_err = valid_result.err();
    let mut cases: Vec<(&str, Attestation)> = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut Attestation)| {
        let mut a = good.clone();
        f(&mut a);
        cases.push((name, a));
    };
    add("chain", &|a| a.chain = "ethereum".into());
    add("from", &|a| a.from = "tb1qother".into());
    add("to", &|a| a.to = "tb1qother".into());
    add("amount", &|a| a.amount += 1);
    add("fee", &|a| a.fee += 1);
    add("timestamp_unix", &|a| a.timestamp_unix += 1);
    add("network", &|a| a.network = "ethereum-sepolia".into());
    add("fee_unit", &|a| a.fee_unit = "wei".into());
    add("digest_hex", &|a| a.digest_hex.replace_range(..2, "ff"));
    add("payload_hex", &|a| {
        a.payload_hex.replace_range(14..16, "ff")
    });
    add("nonce_en_mensaje", &|a| {
        let last = a.message.pop().unwrap();
        a.message.push(if last == '0' { '1' } else { '0' });
    });
    add("mensaje_alterado", &|a| a.message.push(' '));
    add("ml_dsa87_verified", &|a| a.ml_dsa87_verified = false);
    add("firma", &|a| {
        let mut sig = hex::decode(&a.ml_dsa87_signature_hex).unwrap();
        sig[0] ^= 0x01;
        a.ml_dsa87_signature_hex = hex::encode(sig);
    });
    add("pubkey", &|a| {
        let mut pk = hex::decode(&a.ml_dsa87_pubkey_hex).unwrap();
        pk[0] ^= 0x01;
        a.ml_dsa87_pubkey_hex = hex::encode(pk);
    });

    let results: Vec<serde_json::Value> = cases
        .iter()
        .map(|(name, att)| {
            let res = verify_attestation(att);
            json!({
                "caso": name,
                "rechazado": res.is_err(),
                "error": res.err(),
            })
        })
        .collect();
    let all_rejected = results
        .iter()
        .all(|r| r["rechazado"].as_bool().unwrap_or(false));
    let report = json!({
        "generador": "g10_verify_binding",
        "valida_original": valid_ok,
        "error_original": valid_err,
        "casos": results,
        "total_casos": cases.len(),
        "all_rejected": all_rejected,
        "all_ok": valid_ok && all_rejected,
    });
    let text = serde_json::to_string_pretty(&report).unwrap();
    if let Some(p) = json_path {
        fs::write(&p, &text).unwrap_or_else(|e| {
            eprintln!("no se pudo escribir {}: {}", p, e);
            std::process::exit(2);
        });
        println!("JSON escrito en {}", p);
    } else {
        println!("{}", text);
    }
    if !(valid_ok && all_rejected) {
        std::process::exit(1);
    }
}
