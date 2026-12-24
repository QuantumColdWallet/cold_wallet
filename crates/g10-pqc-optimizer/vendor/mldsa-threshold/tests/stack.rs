//! Stack peak of every public operation, measured by painting the stack
//! below the caller, running the operation and finding the deepest word it
//! overwrote. Each operation must stay under a fixed budget: a device runs
//! these on a thread with a small fixed stack, so a regression here is a
//! crash there.
//!
//! Host numbers (aarch64 / x86_64) are close to, but not the same as, those
//! of a 32-bit embedded target; the budgets keep a margin for that.
//! Run with `cargo test --release --test stack -- --nocapture` to see them.

use ml_dsa_threshold::dkg::seed_recipient;
use ml_dsa_threshold_fips204::hazmat::shake256;

const PATTERN: u64 = 0x5AA5_C33C_965A_A569;
const DEPTH: usize = 192 * 1024;
const SKIP: usize = 1024;
/// Stack budget of every threshold operation, at every level.
const THRESHOLD_BUDGET: usize = 20 * 1024;

#[inline(never)]
fn paint() -> usize {
    let marker = 0u8;
    let sp = core::ptr::addr_of!(marker) as usize & !7;
    let mut a = sp - DEPTH;
    while a < sp - SKIP {
        // SAFETY: the address lies inside this thread's stack (which is
        // DEPTH + 1 MB deep), below every live frame.
        unsafe { core::ptr::write_volatile(a as *mut u64, PATTERN) };
        a += 8;
    }
    sp
}

#[inline(never)]
fn scan(sp: usize) -> usize {
    let mut a = sp - DEPTH;
    // SAFETY: same region as `paint`, read back.
    while a < sp - SKIP && unsafe { core::ptr::read_volatile(a as *const u64) } == PATTERN {
        a += 8;
    }
    sp - a
}

/// Stack bytes `f` used, measured on a fresh thread.
fn stack_of(f: impl FnOnce() + Send + 'static) -> usize {
    std::thread::Builder::new()
        .stack_size(DEPTH + 1024 * 1024)
        .spawn(move || {
            let sp = paint();
            f();
            scan(sp)
        })
        .unwrap()
        .join()
        .unwrap()
}

fn rnd<const B: usize>(label: &str, n: u64) -> [u8; B] {
    let mut out = [0u8; B];
    shake256(&[label.as_bytes(), &n.to_le_bytes()], &mut out);
    out
}

macro_rules! measure_level {
    ($name:expr, $th:ident, $base:ident, $budget:expr) => {{
        use ml_dsa_threshold::$th as th;
        use ml_dsa_threshold_fips204::$base as base;
        use std::sync::Arc;

        let mut rows: Vec<(&str, usize)> = Vec::new();

        // Single-party ML-DSA.
        let (bpk, bsk) = base::keygen_internal(&[1; 32]);
        let (bpk, bsk) = (Arc::new(bpk), Arc::new(bsk));
        rows.push((
            "ml-dsa keygen (keygen_internal_into)",
            stack_of(|| {
                let mut pk = Box::new([0u8; base::PK_LEN]);
                let mut sk = Box::new([0u8; base::SK_LEN]);
                base::keygen_internal_into(&[2; 32], &mut pk, &mut sk);
                std::hint::black_box((pk, sk));
            }),
        ));
        {
            let sk = bsk.clone();
            rows.push((
                "ml-dsa sign (sign_into)",
                stack_of(move || {
                    let mut sig = Box::new([0u8; base::SIG_LEN]);
                    base::sign_into(&sk, b"m", b"", &[3; 32], &mut sig).unwrap();
                    std::hint::black_box(sig);
                }),
            ));
        }
        let bsig = Arc::new(base::sign(&bsk, b"m", b"", &[3; 32]).unwrap());
        {
            let (pk, sig) = (bpk.clone(), bsig.clone());
            rows.push((
                "ml-dsa verify",
                stack_of(move || {
                    assert!(base::verify(&pk, b"m", b"", &sig));
                }),
            ));
        }

        // Key generation.
        rows.push((
            "dealer keygen",
            stack_of(|| {
                std::hint::black_box(th::dealer_keygen(&[4; 32]));
            }),
        ));

        // DKG: run it here, measuring party 0's steps.
        let mut cmts = [[0u8; 32]; 3];
        let mut st1 = Vec::new();
        for id in 0..3u8 {
            let (c, s) = th::dkg_round1(id, &rnd("d", id as u64)).unwrap();
            cmts[id as usize] = c;
            st1.push(Some(s));
        }
        rows.push((
            "dkg round 1",
            stack_of(|| {
                std::hint::black_box(th::dkg_round1(0, &[9; 64]).unwrap());
            }),
        ));
        let mut r2 = [[0u8; 64]; 3];
        let mut seeds = [[0u8; 64]; 3];
        let mut st2 = Vec::new();
        for id in 0..3usize {
            let s = st1[id].take().unwrap();
            let (b, seed, s) = s.round2(&cmts).unwrap();
            r2[id] = b;
            seeds[seed_recipient(id as u8).unwrap() as usize] = seed;
            st2.push(Some(s));
        }
        let mut ts: Vec<Box<[u8; th::DKG_T_LEN]>> = Vec::new();
        let mut st3 = Vec::new();
        for id in 0..3usize {
            let s = st2[id].take().unwrap();
            if id == 0 {
                let (r2c, seed0) = (r2, seeds[0]);
                let (used, out) = {
                    let cell = Arc::new(std::sync::Mutex::new(None));
                    let c2 = cell.clone();
                    let used = stack_of(move || {
                        let mut t = Box::new([0u8; th::DKG_T_LEN]);
                        let st = th::dkg_round3_into(s, &r2c, &seed0, &mut t).unwrap();
                        *c2.lock().unwrap() = Some((t, st));
                    });
                    let out = cell.lock().unwrap().take().unwrap();
                    (used, out)
                };
                rows.push(("dkg round 3 (dkg_round3_into)", used));
                ts.push(out.0);
                st3.push(Some(out.1));
            } else {
                let (t, s) = th::dkg_round3(s, &r2, &seeds[id]).unwrap();
                ts.push(Box::new(t));
                st3.push(Some(s));
            }
        }
        let t_all: [Box<[u8; th::DKG_T_LEN]>; 3] = [ts[0].clone(), ts[1].clone(), ts[2].clone()];
        let mut confirms = [[0u8; 32]; 3];
        let mut st4 = Vec::new();
        let mut pk = None;
        for id in 0..3usize {
            let s = st3[id].take().unwrap();
            let refs = [&*t_all[0], &*t_all[1], &*t_all[2]];
            if id == 0 {
                let tcopy = t_all.clone();
                let cell = Arc::new(std::sync::Mutex::new(None));
                let c2 = cell.clone();
                rows.push((
                    "dkg round 4",
                    stack_of(move || {
                        let refs = [&*tcopy[0], &*tcopy[1], &*tcopy[2]];
                        *c2.lock().unwrap() = Some(th::dkg_round4(s, &refs).unwrap());
                    }),
                ));
                let (p, c, s) = cell.lock().unwrap().take().unwrap();
                pk = Some(p);
                confirms[id] = c;
                st4.push(s);
            } else {
                let (p, c, s) = th::dkg_round4(s, &refs).unwrap();
                pk = Some(p);
                confirms[id] = c;
                st4.push(s);
            }
        }
        let shares: Vec<th::KeyShare> = st4
            .into_iter()
            .map(|s| s.finish(&confirms).unwrap())
            .collect();
        let pk = Arc::new(pk.unwrap());
        let shares: Arc<Vec<th::KeyShare>> = Arc::new(shares);

        // Signing until one attempt succeeds, measuring party 0's rounds.
        let mut signed = false;
        for n in 0..32u64 {
            let mut wa = Box::new([0u8; th::W_LEN]);
            let mut wb = Box::new([0u8; th::W_LEN]);
            let sh = shares.clone();
            let cell = Arc::new(std::sync::Mutex::new(None));
            let c2 = cell.clone();
            let mut wa_t = Box::new([0u8; th::W_LEN]);
            let used_r1 = stack_of(move || {
                let r = th::round1_into(&sh[0], &rnd("a", n), n, &mut wa_t);
                *c2.lock().unwrap() = Some((r, wa_t));
            });
            let ((ca, sa), wa_filled) = cell.lock().unwrap().take().unwrap();
            wa.copy_from_slice(&wa_filled[..]);
            let (cb, sb) = th::round1_into(&shares[1], &rnd("b", n), n, &mut wb);
            let sh = shares.clone();
            let cell = Arc::new(std::sync::Mutex::new(None));
            let c2 = cell.clone();
            let used_r2 = stack_of(move || {
                *c2.lock().unwrap() =
                    Some(th::round2(sa, &sh[0], 0b011, b"m", b"", &[ca, cb]).unwrap());
            });
            let sa = cell.lock().unwrap().take().unwrap();
            let sb = th::round2(sb, &shares[1], 0b011, b"m", b"", &[ca, cb]).unwrap();
            let (wa, wb) = (Arc::new(wa), Arc::new(wb));
            let (sh, wa2, wb2) = (shares.clone(), wa.clone(), wb.clone());
            let cell = Arc::new(std::sync::Mutex::new(None));
            let c2 = cell.clone();
            let used_r3 = stack_of(move || {
                let mut ra = Box::new([0u8; th::RESP_LEN]);
                th::round3_into(sa, &sh[0], &[&*wa2, &*wb2], &mut ra).unwrap();
                *c2.lock().unwrap() = Some(ra);
            });
            let ra = cell.lock().unwrap().take().unwrap();
            let mut rb = Box::new([0u8; th::RESP_LEN]);
            th::round3_into(sb, &shares[1], &[&*wa, &*wb], &mut rb).unwrap();
            let (pk2, ra, rb) = (pk.clone(), Arc::new(ra), Arc::new(rb));
            let cell = Arc::new(std::sync::Mutex::new(false));
            let c2 = cell.clone();
            let (wa3, wb3) = (wa.clone(), wb.clone());
            let used_c = stack_of(move || {
                let mut sig = Box::new([0u8; base::SIG_LEN]);
                *c2.lock().unwrap() =
                    th::combine_into(&pk2, b"m", b"", &[&*wa3, &*wb3], &[&*ra, &*rb], &mut sig);
            });
            if n == 0 {
                rows.push(("round 1 (round1_into)", used_r1));
                rows.push(("round 2", used_r2));
                rows.push(("round 3 (round3_into)", used_r3));
            }
            if *cell.lock().unwrap() {
                rows.push(("combine (combine_into, incl. verify)", used_c));
                signed = true;
                break;
            }
        }
        assert!(signed, "no signature in 32 attempts");

        // Repair of party 0 by parties 1 and 2.
        {
            let sh = shares.clone();
            rows.push((
                "repair help (repair_help_into)",
                stack_of(move || {
                    let mut m = Box::new([0u8; th::REPAIR_LEN]);
                    th::repair_help_into(&sh[1], 0, &mut m).unwrap();
                    std::hint::black_box(m);
                }),
            ));
        }
        let m1 = Box::new(th::repair_help(&shares[1], 0).unwrap());
        let m2 = Box::new(th::repair_help(&shares[2], 0).unwrap());
        {
            let pk2 = pk.clone();
            rows.push((
                "repair finish",
                stack_of(move || {
                    std::hint::black_box(
                        th::repair_finish(&pk2, 0, &[&*m1, &*m2], &[5; 32]).unwrap(),
                    );
                }),
            ));
        }

        println!("{} (budget {} bytes):", $name, $budget);
        let mut worst = 0;
        for (op, used) in &rows {
            println!("  {:<40} {:>7} bytes", op, used);
            worst = worst.max(*used);
        }
        for (op, used) in &rows {
            // Threshold operations, which run on the device, have a tighter
            // budget than single-party ML-DSA.
            let budget = if op.starts_with("ml-dsa") {
                $budget
            } else {
                THRESHOLD_BUDGET
            };
            assert!(
                *used <= budget,
                "{}: {} uses {} bytes of stack, budget {}",
                $name,
                op,
                used,
                budget
            );
        }
        worst
    }};
}

#[test]
fn stack_peaks_stay_within_budget() {
    let a = measure_level!("ML-DSA-44", th_ml_dsa_44, ml_dsa_44, 24 * 1024);
    let b = measure_level!("ML-DSA-65", th_ml_dsa_65, ml_dsa_65, 28 * 1024);
    let c = measure_level!("ML-DSA-87", th_ml_dsa_87, ml_dsa_87, 32 * 1024);
    println!("worst: 44 {a}, 65 {b}, 87 {c} bytes");
}
