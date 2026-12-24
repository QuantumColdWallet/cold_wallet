//! G10 prioridad 2: medición local de qp-rusty-crystals-threshold
//! (PR #74 de Quantus, ML-DSA-87 2-de-3) con run_local_signing y reintentos.
use qp_rusty_crystals_threshold::{
    generate_with_dealer,
    signing_protocol::run_local_signing,
    verify_signature,
    ThresholdConfig,
    ThresholdSigner,
};
use std::time::Instant;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let config = ThresholdConfig::new(2, 3).expect("config 2-de-3");
    let seed = [7u8; 32];
    let t0 = Instant::now();
    let (public_key, shares) = generate_with_dealer(&seed, config).expect("dealer");
    let keygen_ms = t0.elapsed().as_secs_f64() * 1e3;
    let msg = b"G10 qp threshold ML-DSA-87 2-de-3";
    let ctx: &[u8] = b"";
    let mut times = Vec::new();
    let mut attempts_list = Vec::new();
    let mut fixture_sig = Vec::new();
    for run in 0..runs {
        let start = Instant::now();
        let mut attempts = 0u32;
        let mut got = None;
        for attempt in 0..100u32 {
            attempts = attempt + 1;
            let signers: Vec<ThresholdSigner> = shares
                .iter()
                .take(2)
                .cloned()
                .map(|share| {
                    ThresholdSigner::new(share, public_key.clone(), config)
                        .expect("signer")
                })
                .collect();
            let mut session_seed = seed;
            session_seed[0] ^= (run as u8).wrapping_mul(31) ^ (attempt as u8);
            session_seed[1] ^= run as u8;
            match run_local_signing(signers, msg, ctx, &session_seed) {
                Ok(sig) => {
                    assert!(verify_signature(&public_key, msg, ctx, &sig));
                    got = Some(sig);
                    break;
                }
                Err(_) => continue,
            }
        }
        let elapsed = start.elapsed().as_secs_f64() * 1e3;
        let sig = got.expect("sin firma en 100 intentos");
        times.push(elapsed);
        attempts_list.push(attempts);
        if fixture_sig.is_empty() {
            fixture_sig = sig.as_bytes().to_vec();
        }
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = times[times.len() / 2];
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    let max = times.iter().cloned().fold(0.0, f64::max);
    let fixture = format!(
        "level=ML-DSA-87\npk_len={}\nsig_len={}\nmsg_hex={}\nctx_hex={}\npk_hex={}\nsig_hex={}\n",
        public_key.as_bytes().len(),
        fixture_sig.len(),
        hex(msg),
        hex(ctx),
        hex(public_key.as_bytes()),
        hex(&fixture_sig)
    );
    std::fs::write("/tmp/g10_qp_threshold.txt", fixture).expect("fixture");
    println!(
        "{{\"scheme\":\"qp-rusty-crystals-threshold 1.0.0 (PR #74, commit ff0a8ea)\",\"level\":\"ML-DSA-87\",\"threshold\":2,\"parties\":3,\"keygen_ms\":{keygen_ms:.3},\"runs\":{runs},\"attempts\":{:?},\"sign_total_median_ms\":{median:.3},\"sign_total_mean_ms\":{mean:.3},\"sign_total_max_ms\":{max:.3},\"pk_len\":{},\"sig_len\":{},\"verify_internal\":true,\"fixture\":\"/tmp/g10_qp_threshold.txt\"}}",
        attempts_list,
        public_key.as_bytes().len(),
        fixture_sig.len()
    );
}
