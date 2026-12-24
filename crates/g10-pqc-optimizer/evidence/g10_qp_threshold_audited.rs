//! G10 prioridad 1 (plan v7): evaluación de qp-rusty-crystals-threshold
//! (Quantus PR #74, ML-DSA-87) en 2-de-3 y 3-de-5 con run_local_signing,
//! reintentos y fixture por configuración para verificación externa con
//! ml-dsa 0.1.3 y fips204 0.5.2.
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

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx]
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let seed = [7u8; 32];
    let msg = b"G10 qp threshold audited ML-DSA-87";
    let ctx: &[u8] = b"";
    let mut rendered: Vec<String> = Vec::new();
    for (t, n) in [(2u32, 3u32), (3u32, 5u32)] {
        let config = ThresholdConfig::new(t, n).expect("config");
        let t0 = Instant::now();
        let (public_key, shares) = generate_with_dealer(&seed, config).expect("dealer");
        let keygen_ms = t0.elapsed().as_secs_f64() * 1e3;
        let mut times = Vec::new();
        let mut attempts_list = Vec::new();
        let mut fixture_sig = Vec::new();
        let mut all_internal_verify = true;
        for run in 0..runs {
            let start = Instant::now();
            let mut attempts = 0u32;
            let mut got = None;
            for attempt in 0..100u32 {
                attempts = attempt + 1;
                let signers: Vec<ThresholdSigner> = shares
                    .iter()
                    .take(t as usize)
                    .cloned()
                    .map(|share| {
                        ThresholdSigner::new(share, public_key.clone(), config).expect("signer")
                    })
                    .collect();
                let mut session_seed = seed;
                session_seed[0] ^= (run as u8).wrapping_mul(31) ^ (attempt as u8);
                session_seed[1] ^= (run as u8).wrapping_add(t as u8);
                match run_local_signing(signers, msg, ctx, &session_seed) {
                    Ok(sig) => {
                        all_internal_verify &= verify_signature(&public_key, msg, ctx, &sig);
                        if fixture_sig.is_empty() {
                            fixture_sig = sig.as_bytes().to_vec();
                        }
                        got = Some(sig);
                        break;
                    }
                    Err(_) => continue,
                }
            }
            let elapsed = start.elapsed().as_secs_f64() * 1e3;
            let _sig = got.expect("sin firma en 100 intentos");
            times.push(elapsed);
            attempts_list.push(attempts);
        }
        let mut sorted = times.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let fixture_path = format!("/tmp/g10_qp_threshold_audited_{t}_{n}.txt");
        let fixture = format!(
            "level=ML-DSA-87\npk_len={}\nsig_len={}\nmsg_hex={}\nctx_hex={}\npk_hex={}\nsig_hex={}\n",
            public_key.as_bytes().len(),
            fixture_sig.len(),
            hex(msg),
            hex(ctx),
            hex(public_key.as_bytes()),
            hex(&fixture_sig)
        );
        std::fs::write(&fixture_path, fixture).expect("fixture");
        let attempts_json = attempts_list.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",");
        let obj = format!(
            "{{\"scheme\":\"qp-rusty-crystals-threshold 1.0.0 (PR #74, commit ff0a8ea)\",\"level\":\"ML-DSA-87\",\"threshold\":{t},\"parties\":{n},\"keygen_ms\":{keygen_ms:.3},\"runs\":{runs},\"attempts\":[{attempts_json}],\"sign_total_median_ms\":{:.3},\"sign_total_p95_ms\":{:.3},\"sign_total_mean_ms\":{:.3},\"sign_total_max_ms\":{:.3},\"pk_len\":{},\"sig_len\":{},\"verify_internal\":{all_internal_verify},\"fixture_path\":\"{fixture_path}\",\"falsifier_le_500ms\":{}}}",
            percentile(&sorted, 0.5),
            percentile(&sorted, 0.95),
            times.iter().sum::<f64>() / times.len() as f64,
            sorted.last().unwrap(),
            public_key.as_bytes().len(),
            fixture_sig.len(),
            percentile(&sorted, 0.5) <= 500.0
        );
        rendered.push(obj);
    }
    println!("{{\n  \"deliverable\": \"g10_qp_threshold_audited\",\n  \"license\": \"GPL-3.0 (no vendorizado)\",\n  \"repo\": \"https://github.com/Quantus-Network/qp-rusty-crystals\",\n  \"pr\": \"#74 merged 2026-06-08; merge commit ff0a8ead501fe8b758232790adc5dcb79d21494f; no en master\",\n  \"audit_finding\": \"unico PDF de auditoria en el repo: audits/Neodyme-Audit.pdf (Neodyme AG, 15-dic-2025, alcance Dilithium + HDWallet); no cubre threshold/DKG/resharing; HashCloak publica caso de estudio (30-oct-2026) de auditoria threshold ML-DSA-87+DKG (feb-may-2026), pero su PDF no esta en el PR #74 y docs.quantus.com lista Hashcloak threshold (near-mpc) como in progress; threshold/README.md afirma signing/DKG auditados y resharing no auditado\",\n  \"results\": [\n    {}\n  ]\n}}", rendered.join(",\n    "));
}
