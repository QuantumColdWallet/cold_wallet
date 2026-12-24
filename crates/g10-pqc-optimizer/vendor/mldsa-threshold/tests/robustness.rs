//! Every entry point that takes bytes from another party must reject random
//! or truncated input with an error, never panic, and never accept it.

use ml_dsa_threshold::th_ml_dsa_44 as th;
use ml_dsa_threshold::Error;
use ml_dsa_threshold_fips204::hazmat::shake256;
use ml_dsa_threshold_fips204::ml_dsa_44 as base;

fn fill(label: &str, n: u64, out: &mut [u8]) {
    shake256(&[label.as_bytes(), &n.to_le_bytes()], out);
}

#[test]
fn random_signatures_never_verify_or_panic() {
    let (pk, _) = th::dealer_keygen(&[1; 32]);
    let mut sig = [0u8; base::SIG_LEN];
    for n in 0..300 {
        fill("sig", n, &mut sig);
        assert!(!base::verify(&pk, b"m", b"", &sig));
    }
    // Hint section with structured nonsense: indices out of order.
    let mut s = [0u8; base::SIG_LEN];
    let off = base::SIG_LEN - 84;
    for (i, b) in s[off..].iter_mut().enumerate() {
        *b = (255 - i) as u8;
    }
    assert!(!base::verify(&pk, b"m", b"", &s));
}

#[test]
fn random_peer_messages_are_rejected() {
    let (pk, shares) = th::dealer_keygen(&[2; 32]);
    for n in 0..40u64 {
        let (ca, wa, sa) = th::round1(&shares[0], &[n as u8; 32], n);
        let mut wb = [0u8; th::W_LEN];
        fill("w", n, &mut wb);
        let mut cb = [0u8; 32];
        fill("c", n, &mut cb);
        let sa = th::round2(sa, &shares[0], 0b011, b"m", b"", &[ca, cb]).unwrap();
        assert_eq!(
            th::round3(sa, &shares[0], &[&wa, &wb]).err(),
            Some(Error::CommitmentMismatch { party: 1 })
        );

        // Combine on garbage: no signature, no panic.
        let mut ra = [0u8; th::RESP_LEN];
        let mut rb = [0u8; th::RESP_LEN];
        fill("ra", n, &mut ra);
        fill("rb", n, &mut rb);
        assert!(th::combine(&pk, b"m", b"", &[&wa, &wb], &[&ra, &rb]).is_none());
        ra[0] = 0xFF;
        rb[0] = 0xFF;
        assert!(th::combine(&pk, b"m", b"", &[&wa, &wa], &[&ra, &rb]).is_none());
    }
    // Wrong number of messages.
    let (_c, wa, sa) = th::round1(&shares[0], &[9; 32], 99);
    let (c, _, _) = th::round1(&shares[1], &[9; 32], 99);
    let sa = th::round2(sa, &shares[0], 0b011, b"m", b"", &[_c, c]).unwrap();
    assert_eq!(
        th::round3(sa, &shares[0], &[&wa]).err(),
        Some(Error::WrongMessageCount)
    );
    assert!(th::combine(&pk, b"m", b"", &[&wa], &[]).is_none());
}

#[test]
fn coefficients_at_or_above_q_are_malformed() {
    let (pk, shares) = th::dealer_keygen(&[3; 32]);
    // All-ones bytes decode to 2^23 - 1 > q in every coefficient.
    let bad = [0xFFu8; th::W_LEN];
    let (ca, wa, sa) = th::round1(&shares[0], &[1; 32], 1);
    // Make the hash match so the coefficient check is what fails.
    let mut cb = [0u8; 32];
    shake256(&[shares[1].public_key_hash(), &[1u8], &bad], &mut cb);
    let sa = th::round2(sa, &shares[0], 0b011, b"m", b"", &[ca, cb]).unwrap();
    assert_eq!(
        th::round3(sa, &shares[0], &[&wa, &bad]).err(),
        Some(Error::Malformed)
    );
    let r = [0xFFu8; th::RESP_LEN];
    assert!(th::combine(&pk, b"m", b"", &[&wa, &wa], &[&r, &r]).is_none());
}

#[test]
fn random_share_encodings_are_rejected() {
    let mut b = [0u8; ml_dsa_threshold::SHARE_BYTES];
    for n in 0..500 {
        fill("share", n, &mut b);
        assert!(th::share_from_bytes(&b).is_err());
    }
    for len in [
        0usize,
        1,
        100,
        ml_dsa_threshold::SHARE_BYTES - 1,
        ml_dsa_threshold::SHARE_BYTES + 1,
    ] {
        let v = vec![1u8; len];
        assert_eq!(th::share_from_bytes(&v).err(), Some(Error::InvalidEncoding));
    }
}

#[test]
fn random_repair_and_dkg_messages_are_rejected() {
    let (pk, _) = th::dealer_keygen(&[4; 32]);
    let mut m0 = [0u8; th::REPAIR_LEN];
    let mut m1 = [0u8; th::REPAIR_LEN];
    for n in 0..30 {
        fill("m0", n, &mut m0);
        fill("m1", n, &mut m1);
        m0[0] = 1;
        m0[1] = 0;
        m1[0] = 2;
        m1[1] = 0;
        assert!(th::repair_finish(&pk, 0, &[&m0, &m1], &[0; 32]).is_err());
    }
    assert!(th::dkg_round1(3, &[0; 64]).is_err());

    // DKG round 4 with random public parts from the others.
    let mut cmts = [[0u8; 32]; 3];
    let mut st1 = Vec::new();
    for id in 0..3u8 {
        let (c, s) = th::dkg_round1(id, &[id; 64]).unwrap();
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
    let (t0, s3) = th::dkg_round3(st2.remove(0), &r2, &seeds[0]).unwrap();
    let mut t1 = [0u8; th::DKG_T_LEN];
    let mut t2 = [0u8; th::DKG_T_LEN];
    fill("t1", 0, &mut t1);
    fill("t2", 0, &mut t2);
    assert!(matches!(
        th::dkg_round4(s3, &[&t0, &t1, &t2]).err(),
        Some(Error::InconsistentPublicPart { .. })
    ));
}

#[test]
fn into_variants_match_the_returning_api() {
    let (pk, shares) = th::dealer_keygen(&[10; 32]);
    let mut wa = [0u8; th::W_LEN];
    let mut wb = [0u8; th::W_LEN];
    for n in 0..20u64 {
        let (ca, sa) = th::round1_into(&shares[0], &[n as u8; 32], n, &mut wa);
        let (ca2, wa2, _) = th::round1(&shares[0], &[n as u8; 32], n);
        assert_eq!((ca, &wa[..]), (ca2, &wa2[..]));
        let (cb, sb) = th::round1_into(&shares[1], &[!(n as u8); 32], n, &mut wb);
        let sa = th::round2(sa, &shares[0], 0b011, b"m", b"", &[ca, cb]).unwrap();
        let sb = th::round2(sb, &shares[1], 0b011, b"m", b"", &[ca, cb]).unwrap();
        let mut ra = [0u8; th::RESP_LEN];
        let mut rb = [0u8; th::RESP_LEN];
        th::round3_into(sa, &shares[0], &[&wa, &wb], &mut ra).unwrap();
        th::round3_into(sb, &shares[1], &[&wa, &wb], &mut rb).unwrap();
        let mut sig = [0u8; base::SIG_LEN];
        if th::combine_into(&pk, b"m", b"", &[&wa, &wb], &[&ra, &rb], &mut sig) {
            assert!(base::verify(&pk, b"m", b"", &sig));
            return;
        }
    }
    panic!("no success in 20 attempts");
}

#[test]
fn invalid_party_ids_do_not_panic() {
    use ml_dsa_threshold::dkg::{seed_recipient, seed_sender};
    for id in 0..3u8 {
        assert!(seed_recipient(id).is_some());
        assert!(seed_sender(id).is_some());
    }
    for id in [3u8, 7, 8, 64, 255] {
        assert_eq!(seed_recipient(id), None);
        assert_eq!(seed_sender(id), None);
        assert!(th::dkg_round1(id, &[0; 64]).is_err());
        let (pk, shares) = th::dealer_keygen(&[1; 32]);
        assert!(th::repair_help(&shares[0], id).is_err());
        let m = [0u8; th::REPAIR_LEN];
        assert!(th::repair_finish(&pk, id, &[&m, &m], &[0; 32]).is_err());
    }
    // Signing sets are bit masks: anything but exactly two of bits 0..2.
    let (_pk, shares) = th::dealer_keygen(&[1; 32]);
    for act in [0u8, 0b001, 0b111, 0b1000, 0b1001, 0xFF] {
        let (c, _, st) = th::round1(&shares[0], &[0; 32], 0);
        assert!(
            th::round2(st, &shares[0], act, b"", b"", &[c, c]).is_err(),
            "act {act:#b}"
        );
    }
}

#[test]
fn hazmat_unpack_of_short_input_does_not_panic() {
    let p = ml_dsa_threshold_fips204::hazmat::unpack_simple(&[0xFF; 10], 23);
    assert_eq!(p.0[255], 0);
}
