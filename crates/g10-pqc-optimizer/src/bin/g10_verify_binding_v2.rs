//! Verificación G10PQC2: comprueba el vector normativo `7e58bb7c…eb05` byte a
//! byte y ejecuta la batería de manipulación de todos los campos del recibo
//! v2. Sale con código 1 si el vector no coincide o alguna manipulación pasa.
//!
//! Uso: `g10_verify_binding_v2 [--json ruta]`

#![deny(clippy::unwrap_used, clippy::expect_used)]

use g10_pqc_optimizer::attest_v2::{
    build_attestation_v2, encode_payload, fee_unit_name, network_name, verify_attestation_v2,
    AttestationV2, DisplayV2, MessageV2, CHAIN_BITCOIN, CHAIN_ETHEREUM, CHAIN_SOLANA, NONCE_BYTES,
    PK_BYTES, SIG_BYTES, UNIT_LAMPORTS, UNIT_SAT, UNIT_WEI,
};
use quantum_wallet::dilithium::DilithiumKeyPair;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;

fn p2wpkh(byte: u8) -> Vec<u8> {
    let mut v = vec![0x00, 0x14];
    v.extend(std::iter::repeat_n(byte, 20));
    v
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut json_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--json" && i + 1 < args.len() {
            json_path = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("Uso: g10_verify_binding_v2 [--json <ruta>]");
            std::process::exit(2);
        }
    }

    // 1) Vector normativo §7 de docs/G10PQC2.md.
    let norm_msg = MessageV2 {
        chain_id: CHAIN_BITCOIN,
        network_id: 0,
        fee_unit_code: UNIT_SAT,
        amount: 100_000,
        fee: 200,
        timestamp_unix: 1_800_000_000,
        from: p2wpkh(0x11),
        to: p2wpkh(0x22),
        nonce: std::array::from_fn(|i| i as u8),
    };
    let expected_msg_hex = "473130505143320101000000000000000000000000000000000186a0000000000000000000000000000000c8000000006b49d200001600141111111111111111111111111111111111111111001600142222222222222222222222222222222222222222000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let expected_digest = "7e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05";
    let expected_payload =
        "473130505143327e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05";
    let msg_bytes = match norm_msg.encode() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("vector encode error: {e}");
            std::process::exit(1);
        }
    };
    let msg_hex = hex::encode(&msg_bytes);
    let mut h = Sha256::new();
    h.update(b"G10PQC2-attestation-v1");
    h.update((PK_BYTES as u16).to_be_bytes());
    h.update([0u8; PK_BYTES]);
    h.update((SIG_BYTES as u16).to_be_bytes());
    h.update([0u8; SIG_BYTES]);
    h.update((msg_bytes.len() as u32).to_be_bytes());
    h.update(&msg_bytes);
    let digest_arr: [u8; 32] = h.finalize().into();
    let digest_hex = hex::encode(digest_arr);
    let payload_hex = hex::encode(encode_payload(&digest_arr));
    let vector_ok = msg_hex == expected_msg_hex
        && digest_hex == expected_digest
        && payload_hex == expected_payload
        && MessageV2::decode(&msg_bytes)
            .map(|m| m == norm_msg)
            .unwrap_or(false);

    // 2) Recibo v2 válido y batería de manipulación.
    let pq = DilithiumKeyPair::from_seed(&[7u8; 48]);
    let good = match build_attestation_v2(
        &pq,
        CHAIN_BITCOIN,
        0,
        UNIT_SAT,
        &p2wpkh(0x11),
        &p2wpkh(0x22),
        100_000,
        200,
        1_800_000_000,
        std::array::from_fn(|i| i as u8),
        false,
    ) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("build error: {e}");
            std::process::exit(1);
        }
    };
    let valid_result = verify_attestation_v2(&good);
    let valid_ok = valid_result.is_ok();
    let (valid_code, valid_err) = match &valid_result {
        Ok(_) => (0u32, None),
        Err(e) => (e.code(), Some(e.to_string())),
    };
    // G3: campos extra o faltantes en el JSON del recibo deben fallar al deserializar.
    let extra_field_rejected = match serde_json::to_value(&good) {
        Ok(mut value) => {
            value["verified"] = json!(true);
            serde_json::from_value::<AttestationV2>(value).is_err()
        }
        Err(_) => false,
    };
    let missing_field_rejected = match serde_json::to_value(&good) {
        Ok(mut value) => {
            if let Some(obj) = value.as_object_mut() {
                obj.remove("fee");
            }
            serde_json::from_value::<AttestationV2>(value).is_err()
        }
        Err(_) => false,
    };

    let mut cases: Vec<(&str, AttestationV2)> = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut AttestationV2)| {
        let mut a = good.clone();
        f(&mut a);
        cases.push((name, a));
    };
    add("schema", &|a| a.schema = "G10PQC1".into());
    add("format_version", &|a| a.format_version = 2);
    add("chain_id", &|a| a.chain_id = CHAIN_ETHEREUM);
    add("network_id", &|a| a.network_id = 2);
    add("fee_unit_code", &|a| a.fee_unit_code = UNIT_WEI);
    add("from_bytes_hex", &|a| {
        a.from_bytes_hex = hex::encode(p2wpkh(0x33))
    });
    add("to_bytes_hex", &|a| {
        a.to_bytes_hex = hex::encode(p2wpkh(0x44))
    });
    add("amount", &|a| a.amount = "100001".into());
    add("fee", &|a| a.fee = "201".into());
    add("timestamp_unix", &|a| a.timestamp_unix += 1);
    add("nonce_hex", &|a| a.nonce_hex = "00".repeat(NONCE_BYTES));
    add("message_hex", &|a| a.message_hex.replace_range(0..2, "00"));
    add("payload_hex", &|a| {
        a.payload_hex.replace_range(14..16, "00")
    });
    add("digest_hex", &|a| a.digest_hex.replace_range(0..2, "00"));
    add("pubkey", &|a| {
        a.ml_dsa87_pubkey_hex.replace_range(0..2, "00")
    });
    add("signature", &|a| {
        a.ml_dsa87_signature_hex.replace_range(0..2, "00")
    });
    add("display_chain", &|a| {
        a.display = Some(DisplayV2 {
            chain: Some("ethereum".into()),
            ..Default::default()
        })
    });
    add("display_network", &|a| {
        a.display = Some(DisplayV2 {
            network: Some("bitcoin-testnet4".into()),
            ..Default::default()
        })
    });
    add("display_fee_unit", &|a| {
        a.display = Some(DisplayV2 {
            fee_unit: Some("wei".into()),
            ..Default::default()
        })
    });
    add("uppercase_payload_hex", &|a| {
        a.payload_hex = a.payload_hex.to_uppercase()
    });
    add("payload_g10pqc1", &|a| {
        a.payload_hex.replace_range(12..14, "31")
    });

    let results: Vec<serde_json::Value> = cases
        .iter()
        .map(|(name, att)| {
            let res = verify_attestation_v2(att);
            let (code, error) = match &res {
                Ok(_) => (0u32, None),
                Err(e) => (e.code(), Some(e.to_string())),
            };
            json!({
                "caso": name,
                "rechazado": res.is_err(),
                "error_code": code,
                "error": error,
            })
        })
        .collect();
    let all_rejected = results
        .iter()
        .all(|r| r["rechazado"].as_bool().unwrap_or(false));

    // 3) Comprobaciones de registro y payload ASCII.
    let ascii = build_attestation_v2(
        &pq,
        CHAIN_SOLANA,
        1,
        UNIT_LAMPORTS,
        &[0x33u8; 32],
        &[0x44u8; 32],
        0,
        5_000,
        1_800_000_001,
        [0x55u8; 32],
        true,
    );
    let ascii_ok = ascii
        .as_ref()
        .map(|a| verify_attestation_v2(a).is_ok() && a.payload_hex.len() == 144)
        .unwrap_or(false);
    let registry_ok = g10_pqc_optimizer::attest_v2::validate_registry(1, 0, 0).is_ok()
        && g10_pqc_optimizer::attest_v2::validate_registry(2, 1, 1).is_ok()
        && g10_pqc_optimizer::attest_v2::validate_registry(3, 3, 2).is_ok()
        && g10_pqc_optimizer::attest_v2::validate_registry(1, 0, 1).is_err();

    let report = json!({
        "generador": "g10_verify_binding_v2",
        "vector": {
            "mensaje_hex": msg_hex,
            "mensaje_bytes": msg_bytes.len(),
            "digest_hex": digest_hex,
            "payload_hex": payload_hex,
            "esperado_digest": expected_digest,
            "vector_ok": vector_ok,
        },
        "registro_ok": registry_ok,
        "ascii_solana_ok": ascii_ok,
        "valida_original": valid_ok,
        "error_code_original": valid_code,
        "error_original": valid_err,
        "extra_field_rejected": extra_field_rejected,
        "missing_field_rejected": missing_field_rejected,
        "casos": results,
        "total_casos": cases.len(),
        "all_rejected": all_rejected,
        "all_ok": vector_ok
            && registry_ok
            && ascii_ok
            && valid_ok
            && extra_field_rejected
            && missing_field_rejected
            && all_rejected,
        "nombres": {
            "chain_bitcoin": g10_pqc_optimizer::attest_v2::chain_name(CHAIN_BITCOIN),
            "network_bitcoin_mainnet": network_name(CHAIN_BITCOIN, 0),
            "fee_unit_sat": fee_unit_name(UNIT_SAT),
        }
    });
    let text = match serde_json::to_string_pretty(&report) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("no se pudo serializar el informe: {e}");
            std::process::exit(2);
        }
    };
    if let Some(p) = json_path {
        if let Err(e) = fs::write(&p, &text) {
            eprintln!("no se pudo escribir {}: {}", p, e);
            std::process::exit(2);
        }
        println!("JSON escrito en {}", p);
    } else {
        println!("{}", text);
    }
    if !report["all_ok"].as_bool().unwrap_or(false) {
        std::process::exit(1);
    }
}
