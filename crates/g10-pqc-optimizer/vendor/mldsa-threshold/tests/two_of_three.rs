//! End-to-end tests: dealer and distributed key generation, signing by every
//! pair of parties at every ML-DSA level, share repair, share encoding, and
//! the failure paths. Every signature is checked with the plain ML-DSA
//! verifier, which passes the NIST ACVP vectors.

use ml_dsa_threshold::Error;
use ml_dsa_threshold_fips204::hazmat::shake256;

/// Deterministic test randomness.
fn rnd<const B: usize>(label: &str, n: u64) -> [u8; B] {
    let mut out = [0u8; B];
    shake256(&[label.as_bytes(), &n.to_le_bytes()], &mut out);
    out
}

macro_rules! level_tests {
    ($modname:ident, $th:ident, $base:ident, $runs:expr) => {
        mod $modname {
            use super::*;
            use ml_dsa_threshold::$th as th;
            use ml_dsa_threshold_fips204::$base as base;

            /// One attempt by signers a < b. Some(signature) on success.
            fn attempt(
                pk: &th::PublicKey,
                shares: &[&th::KeyShare; 3],
                a: usize,
                b: usize,
                msg: &[u8],
                n: u64,
            ) -> Option<th::Signature> {
                let act = (1u8 << a) | (1u8 << b);
                let (ca, wa, sa) = th::round1(shares[a], &rnd("a", n), n);
                let (cb, wb, sb) = th::round1(shares[b], &rnd("b", n), n);
                let cmts = [ca, cb];
                let sa = th::round2(sa, shares[a], act, msg, b"ctx", &cmts).unwrap();
                let sb = th::round2(sb, shares[b], act, msg, b"ctx", &cmts).unwrap();
                let ws = [&wa, &wb];
                let ra = th::round3(sa, shares[a], &ws).unwrap();
                let rb = th::round3(sb, shares[b], &ws).unwrap();
                th::combine(pk, msg, b"ctx", &ws, &[&ra, &rb])
            }

            /// Sign until an attempt succeeds; returns (signature, attempts).
            fn sign(
                pk: &th::PublicKey,
                shares: &[&th::KeyShare; 3],
                a: usize,
                b: usize,
                msg: &[u8],
                start: u64,
            ) -> (th::Signature, u64) {
                for k in 0..64 {
                    if let Some(sig) = attempt(pk, shares, a, b, msg, start + k) {
                        return (sig, k + 1);
                    }
                }
                panic!("64 failed attempts in a row");
            }

            fn check_all_pairs(
                pk: &th::PublicKey,
                shares: &[&th::KeyShare; 3],
                runs: u64,
                label: &str,
            ) -> (u64, u64) {
                let msg = b"pay 2 USDT";
                let (mut sigs, mut attempts) = (0, 0);
                for (a, b) in [(0, 1), (0, 2), (1, 2)] {
                    for run in 0..runs {
                        let (sig, n) = sign(
                            pk,
                            shares,
                            a,
                            b,
                            msg,
                            (a * 10 + b) as u64 * 1_000_000 + run * 1000,
                        );
                        assert!(
                            base::verify(pk, msg, b"ctx", &sig),
                            "{label}: pair ({a},{b})"
                        );
                        assert!(!base::verify(pk, b"pay 3 USDT", b"ctx", &sig));
                        assert!(!base::verify(pk, msg, b"other", &sig));
                        sigs += 1;
                        attempts += n;
                    }
                }
                (sigs, attempts)
            }

            /// Run the four DKG rounds for all three parties.
            fn run_dkg(tag: u64) -> (th::PublicKey, [th::KeyShare; 3]) {
                let mut cmts = [[0u8; 32]; 3];
                let mut st1 = Vec::new();
                for id in 0..3u8 {
                    let (c, s) = th::dkg_round1(id, &rnd("dkg", tag * 10 + id as u64)).unwrap();
                    cmts[id as usize] = c;
                    st1.push(s);
                }
                let mut r2 = [[0u8; 64]; 3];
                let mut seeds = [[0u8; 64]; 3]; // indexed by recipient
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
                let t_all = [&ts[0], &ts[1], &ts[2]];
                let mut pks = Vec::new();
                let mut confirms = [[0u8; 32]; 3];
                let mut st4 = Vec::new();
                for (id, s) in st3.into_iter().enumerate() {
                    let (pk, c, s) = th::dkg_round4(s, &t_all).unwrap();
                    pks.push(pk);
                    confirms[id] = c;
                    st4.push(s);
                }
                assert!(
                    pks.iter().all(|pk| pk == &pks[0]),
                    "parties disagree on the key"
                );
                let shares: Vec<th::KeyShare> = st4
                    .into_iter()
                    .map(|s| s.finish(&confirms).unwrap())
                    .collect();
                let shares: [th::KeyShare; 3] = shares.try_into().ok().unwrap();
                (pks[0], shares)
            }

            #[test]
            fn dealer_key_every_pair_signs() {
                let (pk, shares) = th::dealer_keygen(&[42u8; 32]);
                let (s, a) =
                    check_all_pairs(&pk, &[&shares[0], &shares[1], &shares[2]], $runs, "dealer");
                println!(
                    "{} dealer: {s} signatures in {a} attempts, success rate {:.2}",
                    stringify!($th),
                    s as f64 / a as f64
                );
            }

            #[test]
            fn dkg_key_every_pair_signs() {
                let (pk, shares) = run_dkg(1);
                let (s, a) =
                    check_all_pairs(&pk, &[&shares[0], &shares[1], &shares[2]], $runs, "dkg");
                println!("{} dkg: {s} signatures in {a} attempts", stringify!($th));
            }

            #[test]
            fn dkg_runs_give_independent_keys() {
                let (pk1, _) = run_dkg(2);
                let (pk2, _) = run_dkg(3);
                assert_ne!(pk1, pk2);
            }

            #[test]
            fn dkg_detects_cheating() {
                // A round-2 reveal that does not match the round-1 commitment.
                let mut cmts = [[0u8; 32]; 3];
                let mut st1 = Vec::new();
                for id in 0..3u8 {
                    let (c, s) = th::dkg_round1(id, &rnd("x", id as u64)).unwrap();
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
                let mut bad_r2 = r2;
                bad_r2[2][0] ^= 1;
                let s0 = st2.remove(0);
                assert_eq!(
                    th::dkg_round3(s0, &bad_r2, &seeds[0]).err(),
                    Some(Error::DkgCommitmentMismatch { party: 2 })
                );
                let s1 = st2.remove(0);
                // Party 1 receives its seed from party 0.
                let mut bad1 = seeds[1];
                bad1[0] ^= 1;
                assert_eq!(
                    th::dkg_round3(s1, &r2, &bad1).err(),
                    Some(Error::DkgSeedMismatch { party: 0 })
                );
            }

            #[test]
            fn dkg_detects_inconsistent_public_part_and_confirmation() {
                let mut cmts = [[0u8; 32]; 3];
                let mut st1 = Vec::new();
                for id in 0..3u8 {
                    let (c, s) = th::dkg_round1(id, &rnd("y", id as u64)).unwrap();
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
                // Party 2 lies about its first public part, sub-secret {0,2}.
                let mut lie = ts[2];
                lie[3] ^= 1;
                let s0 = st3.remove(0);
                assert_eq!(
                    th::dkg_round4(s0, &[&ts[0], &ts[1], &lie]).err(),
                    Some(Error::InconsistentPublicPart { subset: 0b101 })
                );
                // Honest round 4, then one confirmation differs.
                let s1 = st3.remove(0);
                let (_pk, c1, s1) = th::dkg_round4(s1, &[&ts[0], &ts[1], &ts[2]]).unwrap();
                let mut c2 = c1;
                c2[0] ^= 1;
                assert_eq!(
                    s1.finish(&[c1, c1, c2]).err(),
                    Some(Error::DkgConfirmMismatch { party: 2 })
                );
            }

            #[test]
            fn lost_share_is_repaired_by_the_other_two() {
                let (pk, shares) = run_dkg(4);
                for lost in 0..3u8 {
                    let helpers: Vec<u8> = (0..3).filter(|&j| j != lost).collect();
                    let m0 = th::repair_help(&shares[helpers[0] as usize], lost).unwrap();
                    let m1 = th::repair_help(&shares[helpers[1] as usize], lost).unwrap();
                    let new = th::repair_finish(&pk, lost, &[&m0, &m1], &rnd("hedge", lost as u64))
                        .unwrap();
                    // Same sub-secrets as before; only the hedge key is new.
                    let old_b = th::share_to_bytes(&shares[lost as usize]);
                    let new_b = th::share_to_bytes(&new);
                    assert_eq!(old_b[..101], new_b[..101]);
                    assert_eq!(old_b[133..], new_b[133..]);
                    assert_ne!(old_b[101..133], new_b[101..133]);
                    // The repaired share signs with both partners.
                    let mut set: [&th::KeyShare; 3] = [&shares[0], &shares[1], &shares[2]];
                    set[lost as usize] = &new;
                    for &h in &helpers {
                        let (a, b) = if h < lost { (h, lost) } else { (lost, h) };
                        let (sig, _) = sign(&pk, &set, a as usize, b as usize, b"after repair", 77);
                        assert!(base::verify(&pk, b"after repair", b"ctx", &sig));
                    }
                }
            }

            #[test]
            fn repair_rejects_a_lying_helper() {
                let (pk, shares) = th::dealer_keygen(&[5u8; 32]);
                let m1 = th::repair_help(&shares[1], 0).unwrap();
                let m2 = th::repair_help(&shares[2], 0).unwrap();
                let mut bad_seed = m1;
                bad_seed[10] ^= 1;
                assert_eq!(
                    th::repair_finish(&pk, 0, &[&bad_seed, &m2], &[0; 32]).err(),
                    Some(Error::RepairDoesNotMatchKey)
                );
                let mut bad_t = m2;
                bad_t[100] ^= 1;
                assert_eq!(
                    th::repair_finish(&pk, 0, &[&m1, &bad_t], &[0; 32]).err(),
                    Some(Error::InconsistentPublicPart { subset: 0b110 })
                );
                let mut other_pk = pk;
                other_pk[40] ^= 1;
                assert_eq!(
                    th::repair_finish(&other_pk, 0, &[&m1, &m2], &[0; 32]).err(),
                    Some(Error::RepairDoesNotMatchKey)
                );
                assert_eq!(
                    th::repair_help(&shares[1], 1).err(),
                    Some(Error::InvalidSigningSet)
                );
            }

            #[test]
            fn share_encoding_roundtrip_and_validation() {
                let (pk, shares) = th::dealer_keygen(&[6u8; 32]);
                let b = th::share_to_bytes(&shares[1]);
                assert_eq!(b.len(), ml_dsa_threshold::SHARE_BYTES);
                let back = th::share_from_bytes(&b).unwrap();
                assert_eq!(th::share_to_bytes(&back), b);
                // Decoded shares sign.
                let s0 = th::share_from_bytes(&th::share_to_bytes(&shares[0])).unwrap();
                let (sig, _) = sign(&pk, &[&s0, &back, &shares[2]], 0, 1, b"m", 9);
                assert!(base::verify(&pk, b"m", b"ctx", &sig));
                for (i, v) in [(0usize, 9u8), (1, 0), (4, 3), (133, 0b110)] {
                    let mut bad = b;
                    bad[i] = v;
                    assert_eq!(
                        th::share_from_bytes(&bad).err(),
                        Some(Error::InvalidEncoding),
                        "byte {i}"
                    );
                }
                assert_eq!(
                    th::share_from_bytes(&b[..10]).err(),
                    Some(Error::InvalidEncoding)
                );
            }

            #[test]
            fn signing_failure_paths() {
                let (pk, shares) = th::dealer_keygen(&[7u8; 32]);
                // Tampered commitment, attributed to its sender.
                let (ca, wa, sa) = th::round1(&shares[0], &[1; 32], 1);
                let (cb, mut wb, _sb) = th::round1(&shares[1], &[2; 32], 1);
                let sa = th::round2(sa, &shares[0], 0b011, b"m", b"", &[ca, cb]).unwrap();
                wb[10] ^= 1;
                assert_eq!(
                    th::round3(sa, &shares[0], &[&wa, &wb]).err(),
                    Some(Error::CommitmentMismatch { party: 1 })
                );
                // A party outside the signing set.
                let (c2, _w2, s2) = th::round1(&shares[2], &[3; 32], 1);
                assert_eq!(
                    th::round2(s2, &shares[2], 0b011, b"m", b"", &[c2, c2]).err(),
                    Some(Error::NotInSigningSet)
                );
                // Invalid signing sets.
                let (c0, _w0, s0) = th::round1(&shares[0], &[4; 32], 1);
                assert_eq!(
                    th::round2(s0, &shares[0], 0b111, b"m", b"", &[c0, c0]).err(),
                    Some(Error::InvalidSigningSet)
                );
                // State used with another party's share.
                let (c0, _w0, s0) = th::round1(&shares[0], &[5; 32], 1);
                assert_eq!(
                    th::round2(s0, &shares[1], 0b011, b"m", b"", &[c0, c0]).err(),
                    Some(Error::NotInSigningSet)
                );
                // Context too long.
                let (c0, _w0, s0) = th::round1(&shares[0], &[6; 32], 1);
                assert_eq!(
                    th::round2(s0, &shares[0], 0b011, b"m", &[0u8; 256], &[c0, c0]).err(),
                    Some(Error::ContextTooLong)
                );
                // Combine refuses responses for another message.
                let (sig, _) = sign(&pk, &[&shares[0], &shares[1], &shares[2]], 0, 1, b"m", 50);
                assert!(base::verify(&pk, b"m", b"ctx", &sig));
                let (ca, wa, sa) = th::round1(&shares[0], &[8; 32], 2);
                let (cb, wb, sb) = th::round1(&shares[1], &[9; 32], 2);
                let sa = th::round2(sa, &shares[0], 0b011, b"m", b"ctx", &[ca, cb]).unwrap();
                let sb = th::round2(sb, &shares[1], 0b011, b"m", b"ctx", &[ca, cb]).unwrap();
                let ra = th::round3(sa, &shares[0], &[&wa, &wb]).unwrap();
                let rb = th::round3(sb, &shares[1], &[&wa, &wb]).unwrap();
                assert!(th::combine(&pk, b"m2", b"ctx", &[&wa, &wb], &[&ra, &rb]).is_none());
            }

            #[test]
            fn round1_randomness_is_hedged() {
                let (_pk, shares) = th::dealer_keygen(&[8u8; 32]);
                let (c1, _, _) = th::round1(&shares[0], &[0; 32], 1);
                let (c2, _, _) = th::round1(&shares[0], &[0; 32], 2);
                let (c3, _, _) = th::round1(&shares[1], &[0; 32], 1);
                let (c4, _, _) = th::round1(&shares[0], &[0; 32], 1);
                // Same RNG output, different counter or share: different commitment.
                assert_ne!(c1, c2);
                assert_ne!(c1, c3);
                // Fully deterministic in (share, rnd, counter): the caller must
                // never repeat the counter.
                assert_eq!(c1, c4);
            }
        }
    };
}

level_tests!(level44, th_ml_dsa_44, ml_dsa_44, 10u64);
level_tests!(level65, th_ml_dsa_65, ml_dsa_65, 3u64);
level_tests!(level87, th_ml_dsa_87, ml_dsa_87, 3u64);
