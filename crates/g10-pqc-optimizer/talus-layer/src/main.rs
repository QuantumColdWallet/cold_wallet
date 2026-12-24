//! `g10_talus_bench` — Fase 2 del plan 22-12-26: benchmark local de
//! TALUS-MPC ML-DSA-87 (3-de-5) en 2 vCPU y verificación independiente de la
//! firma threshold con RustCrypto `ml-dsa 0.1.3` (FIPS 204).
//!
//! Mide por separado:
//!  - keygen dealer-free,
//!  - preprocesamiento (BCC, dominado por la parte offline),
//!  - firma online (desafío + respuestas parciales + agregación + checks).
//!
//! Uso: g10_talus_bench [--json <ruta>] [--fixture <ruta>] [--iters N]

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::collections::HashMap;
use std::time::Instant;
use talus_core::level::{MlDsa87 as TalusMlDsa87, MlDsaLevel};
use talus_core::mldsa::sample_challenge_poly;
use talus_core::sharing::PartyId;
use talus_core::types::compute_challenge_hash;
use talus_mpc::keygen::dealer_free_keygen;
use talus_mpc::preprocess::preprocess_one;
use talus_mpc::sign::{compute_partial_response_mpc, mpc_online_sign, MpcSignResult};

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
    let mut json_path: Option<String> = None;
    let mut fixture_path = "/tmp/g10_talus_mldsa87.txt".to_string();
    let mut iters = 100usize;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--json" => json_path = it.next(),
            "--fixture" => fixture_path = it.next().unwrap_or(fixture_path),
            "--iters" => iters = it.next().and_then(|v| v.parse().ok()).unwrap_or(100).max(1),
            "-h" | "--help" => {
                println!("Uso: g10_talus_bench [--json <ruta>] [--fixture <ruta>] [--iters N]");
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

    let t1 = Instant::now();
    let mut attempts = 0usize;
    let nonce = loop {
        attempts += 1;
        if let Some(n) = preprocess_one::<TalusMlDsa87>(&coord, &signing_set, &mut rng) {
            break n;
        }
        assert!(attempts < 1024, "sin entrada BCC tras 1024 intentos");
    };
    let preprocess_ms = t1.elapsed().as_secs_f64() * 1e3;

    let base_msg = b"G10 TALUS ML-DSA-87 3-de-5 en 2 vCPU";
    let mut times = Vec::with_capacity(iters);
    let mut fixture_sig = Vec::new();
    let mut fixture_msg = Vec::new();
    let mut internal_verify = false;
    for iter in 0..=iters {
        let msg = [base_msg.as_slice(), format!(" #{iter}").as_bytes()].concat();
        let t2 = Instant::now();
        let c_tilde = compute_challenge_hash::<TalusMlDsa87>(&nonce.w1, &msg, &coord.pk);
        let c_poly = sample_challenge_poly(c_tilde.as_ref(), <TalusMlDsa87 as MlDsaLevel>::TAU);
        let mut z_shares: HashMap<PartyId, _> = HashMap::new();
        for &pid in signing_set.iter() {
            let signer = signers.iter().find(|s| s.party_id == pid).unwrap();
            let y_i = nonce.y_shares.get(&pid).unwrap();
            z_shares.insert(
                pid,
                compute_partial_response_mpc::<TalusMlDsa87>(signer, y_i, &c_poly),
            );
        }
        let result = mpc_online_sign::<TalusMlDsa87>(&nonce, &msg, &z_shares, &coord);
        let elapsed = t2.elapsed().as_secs_f64() * 1e3;
        if iter == 0 {
            match result {
                MpcSignResult::Success(sig) => {
                    internal_verify = sig.verify(&coord.pk, &msg);
                    fixture_sig = sig.to_bytes();
                    fixture_msg = msg.clone();
                }
                _ => panic!("mpc_online_sign falló en la iteración 0"),
            }
        } else {
            times.push(elapsed);
        }
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = times.len();
    let mean = times.iter().sum::<f64>() / n as f64;
    let p50 = times[n / 2];
    let p95 = times[(n * 95) / 100];
    let min = times[0];
    let max = times[n - 1];
    let indep = verify_independent(&pk, &fixture_msg, &fixture_sig);
    let indep_wrong = verify_independent(&pk, b"otro mensaje", &fixture_sig);
    assert!(internal_verify && indep && !indep_wrong);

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
        "scheme": "TALUS-MPC",
        "paper": "arXiv:2603.22109",
        "repo": "https://github.com/codebat-research/talus",
        "commit": "0df74b837465c16ae25c5a63f62dc60bc0c255fb",
        "level": "ML-DSA-87",
        "threshold": threshold,
        "parties": parties,
        "cpu": "2 vCPU (sin AVX-512)",
        "keygen_ms": keygen_ms,
        "preprocess_ms": preprocess_ms,
        "preprocess_attempts": attempts,
        "pk_len": pk.len(),
        "sig_len": fixture_sig.len(),
        "online_n": n,
        "online_mean_ms": mean,
        "online_p50_ms": p50,
        "online_p95_ms": p95,
        "online_min_ms": min,
        "online_max_ms": max,
        "internal_verify": internal_verify,
        "verify_independent_ml_dsa_0_1_3": indep,
        "wrong_msg_rejected": !indep_wrong,
        "falsifier_mpc_gt_50ms": mean > 50.0,
        "falsifier_mpc_pass": mean <= 50.0,
        "talus_tee_available_in_repo": false,
        "fixture_path": fixture_path
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Some(path) = json_path {
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).expect("json");
    }
    if !indep || mean > 50.0 {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_verifier_rejects_corrupted_signature() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (coord, _) = dealer_free_keygen::<TalusMlDsa87>(2, 3, &mut rng);
        let pk = coord.pk.to_bytes();
        assert_eq!(pk.len(), 2592);
        let mut sig = vec![0u8; 4627];
        sig[10] = 1;
        assert!(!verify_independent(&pk, b"m", &sig));
    }
}
