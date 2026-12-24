//! Known-answer tests. Because the sampler is integer-only, a signing
//! transcript is a deterministic function of the inputs on every platform;
//! these vectors pin it. Regenerate with `ML_DSA_THRESHOLD_UPDATE_KAT=1 cargo test`.
//!
//! Also: a larger estimate of the per-attempt success rate (ignored by
//! default; run with `cargo test --release -- --ignored`).

use ml_dsa_threshold_fips204::hazmat::shake256;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn h32(parts: &[&[u8]]) -> String {
    let mut out = [0u8; 32];
    shake256(parts, &mut out);
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn rnd<const B: usize>(label: &str, n: u64) -> [u8; B] {
    let mut out = [0u8; B];
    shake256(&[label.as_bytes(), &n.to_le_bytes()], &mut out);
    out
}

macro_rules! transcript {
    ($th:ident) => {{
        use ml_dsa_threshold::$th as th;
        let mut m = Map::new();

        let (pk, shares) = th::dealer_keygen(&[0x11; 32]);
        m.insert("dealer_pk".into(), json!(h32(&[&pk])));
        for s in shares.iter() {
            m.insert(
                format!("dealer_share_{}", s.id()),
                json!(h32(&[&th::share_to_bytes(s)])),
            );
        }

        // Two-of-three signing by parties 0 and 1 until success.
        let msg = b"kat message";
        let mut attempts = 0u64;
        let mut transcript = Vec::new();
        let sig = loop {
            let (ca, wa, sa) = th::round1(&shares[0], &rnd("kat-a", attempts), attempts);
            let (cb, wb, sb) = th::round1(&shares[1], &rnd("kat-b", attempts), attempts);
            let sa = th::round2(sa, &shares[0], 0b011, msg, b"", &[ca, cb]).unwrap();
            let sb = th::round2(sb, &shares[1], 0b011, msg, b"", &[ca, cb]).unwrap();
            let ra = th::round3(sa, &shares[0], &[&wa, &wb]).unwrap();
            let rb = th::round3(sb, &shares[1], &[&wa, &wb]).unwrap();
            transcript.push(h32(&[&ca, &cb, &wa, &wb, &ra, &rb]));
            attempts += 1;
            if let Some(sig) = th::combine(&pk, msg, b"", &[&wa, &wb], &[&ra, &rb]) {
                break sig;
            }
        };
        m.insert("sign_attempts".into(), json!(attempts));
        m.insert("sign_transcript".into(), json!(transcript));
        m.insert("signature".into(), json!(h32(&[&sig])));
        Value::Object(m)
    }};
}

#[test]
fn known_answers() {
    let got = json!({
        "th_ml_dsa_44": transcript!(th_ml_dsa_44),
        "th_ml_dsa_65": transcript!(th_ml_dsa_65),
        "th_ml_dsa_87": transcript!(th_ml_dsa_87),
    });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/ml-dsa-threshold-kat-v1.json");
    if std::env::var("ML_DSA_THRESHOLD_UPDATE_KAT").is_ok() || !path.exists() {
        std::fs::write(&path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
        eprintln!("wrote {}", path.display());
        return;
    }
    let want: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        got, want,
        "transcript changed; if intended, regenerate with ML_DSA_THRESHOLD_UPDATE_KAT=1"
    );
}

macro_rules! rate {
    ($th:ident, $attempts:expr) => {{
        use ml_dsa_threshold::$th as th;
        let (pk, shares) = th::dealer_keygen(&[0x22; 32]);
        let mut ok = 0u64;
        for n in 0..$attempts {
            let (ca, wa, sa) = th::round1(&shares[0], &rnd("rate-a", n), n);
            let (cb, wb, sb) = th::round1(&shares[2], &rnd("rate-b", n), n);
            let sa = th::round2(sa, &shares[0], 0b101, b"m", b"", &[ca, cb]).unwrap();
            let sb = th::round2(sb, &shares[2], 0b101, b"m", b"", &[ca, cb]).unwrap();
            let ra = th::round3(sa, &shares[0], &[&wa, &wb]).unwrap();
            let rb = th::round3(sb, &shares[2], &[&wa, &wb]).unwrap();
            if th::combine(&pk, b"m", b"", &[&wa, &wb], &[&ra, &rb]).is_some() {
                ok += 1;
            }
        }
        let p = ok as f64 / $attempts as f64;
        let ci = 1.96 * (p * (1.0 - p) / $attempts as f64).sqrt();
        println!(
            "{}: {ok}/{} attempts succeed, rate {p:.3} +- {ci:.3}",
            stringify!($th),
            $attempts
        );
        p
    }};
}

#[test]
#[ignore]
fn success_rate_estimate() {
    // The parameters target at least 1/2 per attempt (Celi et al., 3.5).
    assert!(rate!(th_ml_dsa_44, 1000u64) > 0.42);
    assert!(rate!(th_ml_dsa_65, 400u64) > 0.38);
    assert!(rate!(th_ml_dsa_87, 400u64) > 0.38);
}

macro_rules! timing {
    ($th:ident) => {{
        use ml_dsa_threshold::$th as th;
        use std::time::Instant;
        let (pk, shares) = th::dealer_keygen(&[0x33; 32]);
        let n = 20u64;
        let (mut t1, mut t3, mut tc) = (0f64, 0f64, 0f64);
        for i in 0..n {
            let t = Instant::now();
            let (ca, wa, sa) = th::round1(&shares[0], &rnd("t-a", i), i);
            t1 += t.elapsed().as_secs_f64();
            let (cb, wb, sb) = th::round1(&shares[1], &rnd("t-b", i), i);
            let sa = th::round2(sa, &shares[0], 0b011, b"m", b"", &[ca, cb]).unwrap();
            let sb = th::round2(sb, &shares[1], 0b011, b"m", b"", &[ca, cb]).unwrap();
            let t = Instant::now();
            let ra = th::round3(sa, &shares[0], &[&wa, &wb]).unwrap();
            t3 += t.elapsed().as_secs_f64();
            let rb = th::round3(sb, &shares[1], &[&wa, &wb]).unwrap();
            let t = Instant::now();
            let _ = th::combine(&pk, b"m", b"", &[&wa, &wb], &[&ra, &rb]);
            tc += t.elapsed().as_secs_f64();
        }
        let ms = |x: f64| x * 1000.0 / n as f64;
        println!(
            "{}: round1 {:.2} ms, round3 {:.2} ms, combine {:.2} ms per party per attempt; W {} B, RESP {} B",
            stringify!($th), ms(t1), ms(t3), ms(tc), th::W_LEN, th::RESP_LEN
        );
    }};
}

#[test]
#[ignore]
fn host_timing() {
    timing!(th_ml_dsa_44);
    timing!(th_ml_dsa_65);
    timing!(th_ml_dsa_87);
}
