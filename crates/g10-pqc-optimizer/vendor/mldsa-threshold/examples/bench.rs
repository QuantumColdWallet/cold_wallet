//! Host benchmark: single-party ML-DSA and every step of the 2-of-3
//! threshold protocol, median of repeated runs, one thread.
//!
//!     cargo run --release -p ml-dsa-threshold --example bench

use ml_dsa_threshold_fips204::hazmat::shake256;
use std::time::Instant;

fn rnd<const B: usize>(label: &str, n: u64) -> [u8; B] {
    let mut out = [0u8; B];
    shake256(&[label.as_bytes(), &n.to_le_bytes()], &mut out);
    out
}

/// Median wall time of `f` in microseconds over `n` runs.
fn median_us(n: usize, mut f: impl FnMut(u64)) -> f64 {
    let mut v: Vec<f64> = (0..n as u64)
        .map(|i| {
            let t = Instant::now();
            f(i);
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[n / 2]
}

fn row(name: &str, us: f64) {
    if us >= 1000.0 {
        println!("  {name:<44} {:>9.2} ms", us / 1000.0);
    } else {
        println!("  {name:<44} {:>9.1} us", us);
    }
}

macro_rules! single {
    ($m:ident, $label:expr) => {{
        use ml_dsa_threshold_fips204::$m as m;
        println!("{} (single party)", $label);
        row(
            "keygen",
            median_us(200, |i| {
                std::hint::black_box(m::keygen_internal(&rnd("kg", i)));
            }),
        );
        let (pk, sk) = m::keygen_internal(&[1; 32]);
        row(
            "sign (hedged)",
            median_us(200, |i| {
                std::hint::black_box(m::sign(&sk, b"benchmark", b"", &rnd("s", i)).unwrap());
            }),
        );
        let sig = m::sign(&sk, b"benchmark", b"", &[0; 32]).unwrap();
        row(
            "verify",
            median_us(500, |_| {
                assert!(std::hint::black_box(m::verify(
                    &pk,
                    b"benchmark",
                    b"",
                    &sig
                )));
            }),
        );
    }};
}

macro_rules! threshold {
    ($th:ident, $label:expr) => {{
        use ml_dsa_threshold::$th as th;
        println!("{} 2-of-3 (per party unless noted)", $label);
        row(
            "dealer keygen (all 3 shares)",
            median_us(50, |i| {
                std::hint::black_box(th::dealer_keygen(&rnd("d", i)));
            }),
        );

        // Full DKG, all three parties, every round.
        row(
            "DKG, all 4 rounds, all 3 parties",
            median_us(30, |n| {
                let mut cmts = [[0u8; 32]; 3];
                let mut st1 = Vec::new();
                for id in 0..3u8 {
                    let (c, s) = th::dkg_round1(id, &rnd("dkg", n * 3 + id as u64)).unwrap();
                    cmts[id as usize] = c;
                    st1.push(s);
                }
                let mut r2 = [[0u8; 64]; 3];
                let mut seeds = [[0u8; 64]; 3];
                let mut st2 = Vec::new();
                for (id, s) in st1.into_iter().enumerate() {
                    let (b, seed, s) = s.round2(&cmts).unwrap();
                    r2[id] = b;
                    seeds[ml_dsa_threshold::dkg::seed_recipient(id as u8).unwrap() as usize] = seed;
                    st2.push(s);
                }
                let mut ts = Vec::new();
                let mut st3 = Vec::new();
                for (id, s) in st2.into_iter().enumerate() {
                    let (t, s) = th::dkg_round3(s, &r2, &seeds[id]).unwrap();
                    ts.push(t);
                    st3.push(s);
                }
                let mut confirms = [[0u8; 32]; 3];
                let mut st4 = Vec::new();
                for (id, s) in st3.into_iter().enumerate() {
                    let (_pk, c, s) = th::dkg_round4(s, &[&ts[0], &ts[1], &ts[2]]).unwrap();
                    confirms[id] = c;
                    st4.push(s);
                }
                for s in st4 {
                    std::hint::black_box(s.finish(&confirms).unwrap());
                }
            }),
        );

        let (pk, shares) = th::dealer_keygen(&[7; 32]);
        row(
            "round 1 (commit, R instances)",
            median_us(100, |i| {
                std::hint::black_box(th::round1(&shares[0], &rnd("r1", i), i));
            }),
        );

        // Prepare inputs for round 2 / 3 / combine.
        let prep = |i: u64| {
            let (ca, wa, sa) = th::round1(&shares[0], &rnd("a", i), i);
            let (cb, wb, sb) = th::round1(&shares[1], &rnd("b", i), i);
            (ca, wa, sa, cb, wb, sb)
        };
        let mut r2_total = 0.0;
        let mut r3_total = 0.0;
        let mut cb_total = 0.0;
        let mut ok = 0u64;
        let runs = 100u64;
        let mut r3_times = Vec::new();
        for i in 0..runs {
            let (ca, wa, sa, cb, wb, sb) = prep(i);
            let t = Instant::now();
            let sa = th::round2(sa, &shares[0], 0b011, b"benchmark", b"", &[ca, cb]).unwrap();
            r2_total += t.elapsed().as_secs_f64() * 1e6;
            let sb = th::round2(sb, &shares[1], 0b011, b"benchmark", b"", &[ca, cb]).unwrap();
            let t = Instant::now();
            let ra = th::round3(sa, &shares[0], &[&wa, &wb]).unwrap();
            let d = t.elapsed().as_secs_f64() * 1e6;
            r3_total += d;
            r3_times.push(d);
            let rb = th::round3(sb, &shares[1], &[&wa, &wb]).unwrap();
            let t = Instant::now();
            if th::combine(&pk, b"benchmark", b"", &[&wa, &wb], &[&ra, &rb]).is_some() {
                ok += 1;
            }
            cb_total += t.elapsed().as_secs_f64() * 1e6;
        }
        r3_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        row("round 2 (record, hash message)", r2_total / runs as f64);
        row(
            "round 3 (respond, R instances)",
            r3_times[r3_times.len() / 2],
        );
        row("combine (anyone)", cb_total / runs as f64);
        let p = ok as f64 / runs as f64;
        let attempt = (r3_total / runs as f64)
            + (r2_total / runs as f64)
            + median_us(20, |i| {
                std::hint::black_box(th::round1(&shares[0], &rnd("r1b", i), i));
            });
        row("one attempt, one party (r1 + r2 + r3)", attempt);
        println!(
            "  {:<44} {:>9.2}   ({ok}/{runs} attempts)",
            "success rate per attempt", p
        );
        row(
            "expected compute per signature, one party",
            attempt / p.max(0.01),
        );
        println!(
            "  {:<44} {:>9} B   (commitment {} B + response {} B, per attempt)",
            "bytes sent per party per attempt",
            32 + th::W_LEN + th::RESP_LEN,
            th::W_LEN,
            th::RESP_LEN
        );

        let m1 = th::repair_help(&shares[1], 0).unwrap();
        let m2 = th::repair_help(&shares[2], 0).unwrap();
        row(
            "repair: helper message",
            median_us(50, |_| {
                std::hint::black_box(th::repair_help(&shares[1], 0).unwrap());
            }),
        );
        row(
            "repair: rebuild and check against pk",
            median_us(50, |i| {
                std::hint::black_box(th::repair_finish(&pk, 0, &[&m1, &m2], &rnd("h", i)).unwrap());
            }),
        );
    }};
}

fn main() {
    println!("ml-dsa-threshold host benchmark (release build, one thread, median)\n");
    single!(ml_dsa_44, "ML-DSA-44");
    single!(ml_dsa_65, "ML-DSA-65");
    single!(ml_dsa_87, "ML-DSA-87");
    println!();
    threshold!(th_ml_dsa_44, "ML-DSA-44");
    threshold!(th_ml_dsa_65, "ML-DSA-65");
    threshold!(th_ml_dsa_87, "ML-DSA-87");
}
