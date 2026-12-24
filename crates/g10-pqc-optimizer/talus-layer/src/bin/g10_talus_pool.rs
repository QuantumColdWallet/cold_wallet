//! `g10_talus_pool` — Prioridad A (plan 22-12-26): pool de nonces BCC de
//! TALUS-MPC producido en segundo plano y consumido por firmas online.
//!
//! El hilo productor ejecuta `preprocess_one` (intentos crudos hasta uno que
//! pase BCC) y encola entradas en un `sync_channel` acotado; el consumidor
//! toma cada entrada y firma un mensaje distinto con `mpc_online_sign`.
//! Mide tiempo hasta la primera firma, tiempo online, preprocesamiento por
//! entrada y coste amortizado por firma; extrapola a 8 vCPU con escalado
//! lineal de núcleos (en esta máquina solo hay 2 vCPU, no se puede medir 8).
//!
//! Uso: g10_talus_pool [--sign N] [--pool C] [--json <ruta>] [--fixture <ruta>]

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::collections::HashMap;
use std::sync::mpsc::sync_channel;
use std::time::Instant;
use talus_core::level::{MlDsa87 as TalusMlDsa87, MlDsaLevel};
use talus_core::mldsa::sample_challenge_poly;
use talus_core::sharing::PartyId;
use talus_core::types::compute_challenge_hash;
use talus_mpc::keygen::dealer_free_keygen;
use talus_mpc::preprocess::{preprocess_one, MpcPreprocessedNonce};
use talus_mpc::sign::{compute_partial_response_mpc, mpc_online_sign, MpcSignResult};

struct Entry {
    nonce: MpcPreprocessedNonce<TalusMlDsa87>,
    attempts: u32,
    preprocess_ms: f64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn verify_independent(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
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
    vk.verify_with_context(msg, b"", &signature)
}

fn main() {
    let mut sign_count = 2usize;
    let mut pool_cap = 1usize;
    let mut json_path: Option<String> = None;
    let mut fixture_path = "/tmp/g10_talus_pool.txt".to_string();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--sign" => {
                sign_count = it.next().and_then(|v| v.parse().ok()).unwrap_or(2).max(1);
            }
            "--pool" => {
                pool_cap = it.next().and_then(|v| v.parse().ok()).unwrap_or(1).max(1);
            }
            "--json" => json_path = it.next(),
            "--fixture" => fixture_path = it.next().unwrap_or(fixture_path),
            "-h" | "--help" => {
                println!(
                    "Uso: g10_talus_pool [--sign N] [--pool C] [--json <ruta>] [--fixture <ruta>]"
                );
                return;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                std::process::exit(2);
            }
        }
    }
    let threshold = 3usize;
    let parties = 5usize;
    let mut rng = ChaCha20Rng::seed_from_u64(0x673130);
    let t0 = Instant::now();
    let (coord, signers) = dealer_free_keygen::<TalusMlDsa87>(threshold, parties, &mut rng);
    let keygen_ms = t0.elapsed().as_secs_f64() * 1e3;
    let pk = coord.pk.to_bytes();
    let signing_set: Vec<PartyId> = (1..=threshold as u32).map(|i| i as PartyId).collect();

    let (tx, rx) = sync_channel::<Entry>(pool_cap);
    let producer_coord = coord.clone();
    let producer_set = signing_set.clone();
    let start = Instant::now();
    let producer = std::thread::spawn(move || {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5151);
        for _ in 0..sign_count {
            let t = Instant::now();
            let mut attempts = 0u32;
            loop {
                attempts += 1;
                if let Some(nonce) =
                    preprocess_one::<TalusMlDsa87>(&producer_coord, &producer_set, &mut rng)
                {
                    let entry = Entry {
                        nonce,
                        attempts,
                        preprocess_ms: t.elapsed().as_secs_f64() * 1e3,
                    };
                    if tx.send(entry).is_err() {
                        return;
                    }
                    break;
                }
                assert!(attempts < 4096, "sin entrada BCC tras 4096 intentos");
            }
        }
    });

    let base_msg = b"G10 TALUS pool ML-DSA-87";
    let mut attempts_list = Vec::new();
    let mut preprocess_list = Vec::new();
    let mut online_list = Vec::new();
    let mut wait_list = Vec::new();
    let mut time_to_first_ms = 0.0f64;
    let mut all_verified = true;
    let mut fixture_sig = Vec::new();
    let mut fixture_msg = Vec::new();
    for i in 0..sign_count {
        let wait_start = Instant::now();
        let entry = rx.recv().expect("productor terminó antes de tiempo");
        let wait_ms = wait_start.elapsed().as_secs_f64() * 1e3;
        if i == 0 {
            time_to_first_ms = start.elapsed().as_secs_f64() * 1e3;
        }
        wait_list.push(wait_ms);
        attempts_list.push(entry.attempts);
        preprocess_list.push(entry.preprocess_ms);
        let msg = [base_msg.as_slice(), format!(" #{i}").as_bytes()].concat();
        let t2 = Instant::now();
        let c_tilde = compute_challenge_hash::<TalusMlDsa87>(&entry.nonce.w1, &msg, &coord.pk);
        let c_poly = sample_challenge_poly(c_tilde.as_ref(), <TalusMlDsa87 as MlDsaLevel>::TAU);
        let mut z_shares: HashMap<PartyId, _> = HashMap::new();
        for &pid in signing_set.iter() {
            let signer = signers.iter().find(|s| s.party_id == pid).unwrap();
            let y_i = entry.nonce.y_shares.get(&pid).unwrap();
            z_shares.insert(
                pid,
                compute_partial_response_mpc::<TalusMlDsa87>(signer, y_i, &c_poly),
            );
        }
        let result = mpc_online_sign::<TalusMlDsa87>(&entry.nonce, &msg, &z_shares, &coord);
        let online_ms = t2.elapsed().as_secs_f64() * 1e3;
        online_list.push(online_ms);
        match result {
            MpcSignResult::Success(sig) => {
                let ok_int = sig.verify(&coord.pk, &msg);
                let ok_ind = verify_independent(&pk, &msg, &sig.to_bytes());
                all_verified &= ok_int && ok_ind;
                if i == 0 {
                    fixture_sig = sig.to_bytes();
                    fixture_msg = msg.clone();
                }
            }
            _ => all_verified = false,
        }
    }
    producer.join().expect("join productor");
    let wall_total_ms = start.elapsed().as_secs_f64() * 1e3;
    let preprocess_total_ms: f64 = preprocess_list.iter().sum();
    let online_mean_ms = online_list.iter().sum::<f64>() / online_list.len() as f64;
    let online_max_ms = online_list.iter().cloned().fold(0.0, f64::max);
    let wait_total_ms: f64 = wait_list.iter().sum();
    // Coste amortizado por firma en esta máquina (2 vCPU): cada entrada BCC
    // se consume una sola vez.
    let amortized_2vcpu_ms = preprocess_total_ms / sign_count as f64;
    // Extrapolación optimista a 8 vCPU: escalado lineal de núcleos (4x).
    let extrapolated_8vcpu_ms = amortized_2vcpu_ms / 4.0;
    let falsifier_8vcpu_le_50ms = extrapolated_8vcpu_ms <= 50.0;
    let internal_sig_ok = !fixture_sig.is_empty()
        && verify_independent(&pk, &fixture_msg, &fixture_sig)
        && all_verified;
    let fixture = format!(
        "level=ML-DSA-87\npk_len={}\nsig_len={}\nmsg_hex={}\npk_hex={}\nsig_hex={}\n",
        pk.len(),
        fixture_sig.len(),
        hex(&fixture_msg),
        hex(&pk),
        hex(&fixture_sig)
    );
    std::fs::write(&fixture_path, fixture).expect("escribir fixture");

    let report = serde_json::json!({
        "scheme": "TALUS-MPC nonce pool",
        "level": "ML-DSA-87",
        "threshold": threshold,
        "parties": parties,
        "cpu": "2 vCPU (sin 8 vCPU disponibles localmente)",
        "keygen_ms": keygen_ms,
        "pool_capacity": pool_cap,
        "signatures": sign_count,
        "attempts_per_entry": attempts_list,
        "preprocess_ms_per_entry": preprocess_list,
        "preprocess_total_ms": preprocess_total_ms,
        "wait_ms_per_signature": wait_list,
        "time_to_first_signature_ms": time_to_first_ms,
        "online_ms_per_signature": online_list,
        "online_mean_ms": online_mean_ms,
        "online_max_ms": online_max_ms,
        "wall_total_ms": wall_total_ms,
        "consumer_wait_total_ms": wait_total_ms,
        "amortized_preprocess_ms_per_signature_2vcpu": amortized_2vcpu_ms,
        "extrapolated_preprocess_ms_per_signature_8vcpu": extrapolated_8vcpu_ms,
        "falsifier_8vcpu_le_50ms": falsifier_8vcpu_le_50ms,
        "all_signatures_verified_internal_and_ml_dsa_0_1_3": internal_sig_ok,
        "fixture_path": fixture_path
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
    if !internal_sig_ok {
        std::process::exit(1);
    }
}
