//! The three signing rounds and Combine (Celi et al., Figs. 6 - 7).
//!
//! `K`, `L` are the ML-DSA dimensions, `R` the parallel instances per attempt.

use ml_dsa_threshold_fips204::hazmat::{
    add_q, centered, compute_mu, compute_tr, high_bits, make_hint, pack_signed, pack_simple,
    rej_ntt_poly, sample_in_ball, shake256, sub_q, unpack_simple, verify_mu, wipe, Poly, Shake256,
    D, N, Q,
};
use ml_dsa_threshold_fips204::Params;
use zeroize::Zeroize;

use crate::hyperball::{exceeds, round_q32, Hyperball, FRAC};
use crate::rss::{assigned, members, THRESHOLD};
use crate::share::{matrix_row, subsecret_poly, KeyShare};
use crate::Error;

/// Bytes of one polynomial packed with 23 bits per coefficient (mod q).
pub const POLY_Q_BYTES: usize = N * 23 / 8;

/// Threshold parameters for one (ML-DSA level, T, N). The radii are
/// integers, which lets the rejection test be exact.
#[derive(Debug)]
pub struct ThParams {
    /// Parallel instances per signing attempt.
    pub reps: usize,
    /// Stretch factor of the first l coordinates.
    pub nu: u64,
    /// Acceptance radius.
    pub r: u64,
    /// Radius of the commitment randomness.
    pub r_prime: u64,
}

/// acc += the 23-bit packed polynomial in `bytes`, decoded in place (no
/// temporary polynomial). Fails if a coefficient is not below q; `acc` is
/// then partly updated and must be discarded.
pub(crate) fn add_unpacked_q(acc: &mut Poly, bytes: &[u8]) -> Result<(), Error> {
    debug_assert_eq!(bytes.len(), POLY_Q_BYTES);
    let mut bits: u64 = 0;
    let mut nbits = 0u32;
    let mut it = bytes.iter();
    for c in acc.0.iter_mut() {
        while nbits < 23 {
            bits |= (*it.next().ok_or(Error::Malformed)? as u64) << nbits;
            nbits += 8;
        }
        let v = (bits & ((1 << 23) - 1)) as i32;
        bits >>= 23;
        nbits -= 23;
        if v >= Q {
            return Err(Error::Malformed);
        }
        *c = add_q(*c, v);
    }
    Ok(())
}

/// State kept by a signer between round 1 and round 2. It is consumed by
/// value: one commitment can only ever be answered once, because two
/// responses to one commitment reveal the share.
///
/// ```compile_fail
/// use ml_dsa_threshold::th_ml_dsa_44 as th;
/// let (_pk, shares) = th::dealer_keygen(&[0u8; 32]);
/// let (c, _w, st) = th::round1(&shares[0], &[1u8; 32], 0);
/// let _a = th::round2(st, &shares[0], 0b011, b"a", b"", &[c, c]);
/// let _b = th::round2(st, &shares[0], 0b011, b"b", b"", &[c, c]); // st already moved
/// ```
pub struct Round1State {
    pub(crate) id: u8,
    pub(crate) rhop: [u8; 64],
    pub(crate) cmt: [u8; 32],
}

/// State kept by a signer between round 2 and round 3.
pub struct Round2State {
    pub(crate) id: u8,
    pub(crate) act: u8,
    pub(crate) mu: [u8; 64],
    pub(crate) cmts: [[u8; 32]; THRESHOLD],
    pub(crate) rhop: [u8; 64],
}

impl Drop for Round1State {
    fn drop(&mut self) {
        self.rhop.zeroize();
    }
}

impl Drop for Round2State {
    fn drop(&mut self) {
        self.rhop.zeroize();
    }
}

fn commitment_hash(tr: &[u8; 64], id: u8, w: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(&[tr, &[id], w], &mut out);
    out
}

/// Derive the commitment randomness. Hedged: it depends on a private key in
/// the share as well as on the caller's random bytes and counter, so a
/// failing RNG alone does not make two attempts share randomness, and a
/// leaked RNG output alone does not reveal it.
fn derive_rhop<const K: usize, const L: usize>(
    share: &KeyShare<K, L>,
    rnd: &[u8; 32],
    counter: u64,
) -> [u8; 64] {
    let mut rhop = [0u8; 64];
    shake256(
        &[
            b"ml-dsa-threshold/v1/rhop",
            &share.hedge_key,
            &[share.id],
            &counter.to_le_bytes(),
            rnd,
        ],
        &mut rhop,
    );
    rhop
}

/// Round 1: write the R commitments w = A r1 + r2 to `w_out` and return
/// their hash. `rnd` must be fresh random bytes and `counter` must never
/// repeat for this share (e.g. a persisted monotonic counter).
pub(crate) fn round1<const K: usize, const L: usize, const R: usize>(
    th: &ThParams,
    share: &KeyShare<K, L>,
    rnd: &[u8; 32],
    counter: u64,
    w_out: &mut [u8],
) -> ([u8; 32], Round1State) {
    assert_eq!(th.reps, R);
    assert_eq!(w_out.len(), R * K * POLY_Q_BYTES);
    let rhop = derive_rhop(share, rnd, counter);
    for inst in 0..R {
        commit_instance::<K, L>(
            th,
            &share.rho,
            &rhop,
            inst,
            &mut w_out[inst * K * POLY_Q_BYTES..(inst + 1) * K * POLY_Q_BYTES],
        );
    }
    let cmt = commitment_hash(&share.tr, share.id, w_out);
    (
        cmt,
        Round1State {
            id: share.id,
            rhop,
            cmt,
        },
    )
}

/// One instance of round 1. r2 is staged in `out` while r1 is collected,
/// then each row becomes A r1 + r2. Peak stack: L + 3 polynomials.
#[inline(never)]
fn commit_instance<const K: usize, const L: usize>(
    th: &ThParams,
    rho: &[u8; 32],
    rhop: &[u8; 64],
    inst: usize,
    out: &mut [u8],
) {
    let hb = Hyperball::new(L, K, th.r_prime, th.nu, rhop, inst as u16);
    let mut r1 = [Poly::default(); L];
    let mut cur = Poly::default();
    hb.for_each(|i, x| {
        let v = round_q32(x);
        if i < N * L {
            r1[i / N].0[i % N] = v;
        } else {
            let j = i - N * L;
            cur.0[j % N] = v;
            if j % N == N - 1 {
                let row = j / N;
                pack_simple(
                    &cur,
                    23,
                    &mut out[row * POLY_Q_BYTES..(row + 1) * POLY_Q_BYTES],
                );
            }
        }
    });
    drop(hb);
    for p in r1.iter_mut() {
        p.ntt();
    }
    for row in 0..K {
        let slot = &mut out[row * POLY_Q_BYTES..(row + 1) * POLY_Q_BYTES];
        let mut w = matrix_row::<L>(rho, row, &r1);
        let mut r2 = unpack_simple(slot, 23);
        w.add_assign(&r2);
        pack_simple(&w, 23, slot);
        r2.zeroize();
        w.zeroize();
    }
    wipe(&mut r1);
    cur.zeroize();
}

/// mu = H(tr || 0 || |ctx| || ctx || msg), the pure ML-DSA message
/// representative.
pub(crate) fn message_mu(tr: &[u8; 64], msg: &[u8], ctx: &[u8]) -> Result<[u8; 64], Error> {
    if ctx.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    Ok(compute_mu(tr, &[&[0, ctx.len() as u8], ctx, msg]))
}

/// Round 2: record the signers' commitment hashes (increasing party order)
/// and the message. After this the signer reveals its commitments.
pub(crate) fn round2<const K: usize, const L: usize>(
    st: Round1State,
    share: &KeyShare<K, L>,
    act: u8,
    msg: &[u8],
    ctx: &[u8],
    cmts: &[[u8; 32]],
) -> Result<Round2State, Error> {
    let m = members(act)?;
    if st.id != share.id || !m.contains(&st.id) {
        return Err(Error::NotInSigningSet);
    }
    if cmts.len() != THRESHOLD {
        return Err(Error::WrongMessageCount);
    }
    let pos = m.iter().position(|&x| x == st.id).unwrap();
    if cmts[pos] != st.cmt {
        return Err(Error::CommitmentMismatch { party: st.id });
    }
    let mu = message_mu(&share.tr, msg, ctx)?;
    let mut c = [[0u8; 32]; THRESHOLD];
    c.copy_from_slice(cmts);
    Ok(Round2State {
        id: st.id,
        act,
        mu,
        cmts: c,
        rhop: st.rhop,
    })
}

/// Row i of the summed commitments of instance `inst`.
fn aggregate_row<const K: usize>(
    ws: &[&[u8]],
    inst: usize,
    i: usize,
    w: &mut Poly,
) -> Result<(), Error> {
    *w = Poly::default();
    let off = (inst * K + i) * POLY_Q_BYTES;
    for wb in ws {
        add_unpacked_q(w, &wb[off..off + POLY_Q_BYTES])?;
    }
    Ok(())
}

/// c~ = H(mu || w1Encode(HighBits(w))) and c = SampleInBall(c~) in the NTT
/// domain, reading w row by row from the commitments.
fn challenge<const K: usize>(
    p: &Params,
    mu: &[u8; 64],
    ws: &[&[u8]],
    inst: usize,
    ctilde: &mut [u8; 64],
) -> Result<Poly, Error> {
    let bits = p.w1_bits();
    let mut h = Shake256::new();
    h.absorb(mu);
    let mut w = Poly::default();
    for i in 0..K {
        aggregate_row::<K>(ws, inst, i, &mut w)?;
        let mut w1 = Poly::default();
        for (o, &x) in w1.0.iter_mut().zip(w.0.iter()) {
            *o = high_bits(x, p.gamma2);
        }
        let mut buf = [0u8; 32 * 6];
        pack_simple(&w1, bits, &mut buf[..32 * bits]);
        h.absorb(&buf[..32 * bits]);
    }
    let ctl = p.ctilde_len;
    h.squeeze(&mut ctilde[..ctl]);
    let mut c = sample_in_ball(&ctilde[..ctl], p.tau);
    c.ntt();
    Ok(c)
}

/// c * (sum of the assigned sub-secrets' polynomial `idx`), normal domain.
fn part_times_c(p: &Params, seeds: &[&[u8; 64]], idx: usize, c_hat: &Poly) -> Poly {
    let mut s = Poly::default();
    for seed in seeds {
        let mut part = subsecret_poly(p, seed, idx);
        s.add_assign(&part);
        part.zeroize();
    }
    s.ntt();
    let mut r = Poly::pointwise(c_hat, &s);
    s.zeroize();
    r.invntt_tomont();
    r
}

/// Round 3: check the revealed commitments against their hashes and answer
/// each instance's challenge, rejecting locally when the response would
/// leave the hyperball. Response layout: one flag byte (bit i = instance i
/// accepted), then R * L polynomials of 23 bits.
pub(crate) fn round3<const K: usize, const L: usize, const R: usize>(
    p: &Params,
    th: &ThParams,
    st: Round2State,
    share: &KeyShare<K, L>,
    ws: &[&[u8]],
    resp_out: &mut [u8],
) -> Result<(), Error> {
    assert!(th.reps == R && R <= 8);
    assert_eq!(resp_out.len(), 1 + R * L * POLY_Q_BYTES);
    if st.id != share.id {
        return Err(Error::NotInSigningSet);
    }
    let m = members(st.act)?;
    if ws.len() != THRESHOLD {
        return Err(Error::WrongMessageCount);
    }
    for (k, (&id, w)) in m.iter().zip(ws.iter()).enumerate() {
        if w.len() != R * K * POLY_Q_BYTES {
            return Err(Error::WrongLength);
        }
        if commitment_hash(&share.tr, id, w) != st.cmts[k] {
            return Err(Error::CommitmentMismatch { party: id });
        }
    }
    let (masks, n) = assigned(st.act, st.id)?;
    let mut seeds: [&[u8; 64]; 2] = [&share.seeds[0], &share.seeds[0]];
    for (slot, &mask) in seeds.iter_mut().zip(masks[..n].iter()) {
        *slot = share.seed_for(mask).ok_or(Error::NotInSigningSet)?;
    }

    resp_out.fill(0);
    let mut flags = 0u8;
    let zlen = L * POLY_Q_BYTES;
    for inst in 0..R {
        let mut ctilde = [0u8; 64];
        let c_hat = challenge::<K>(p, &st.mu, ws, inst, &mut ctilde)?;
        let out = &mut resp_out[1 + inst * zlen..1 + (inst + 1) * zlen];
        if respond_instance::<K, L>(p, th, &st.rhop, inst, &c_hat, &seeds[..n], out) {
            flags |= 1 << inst;
        } else {
            out.fill(0);
        }
    }
    resp_out[0] = flags;
    Ok(())
}

/// One instance of round 3: z = c s_part + r, streamed coordinate by
/// coordinate; c s_part is computed one polynomial at a time from the seeds.
/// Writes z1 to `out` and returns whether it stays in the ball.
/// Peak stack: 5 polynomials.
#[inline(never)]
fn respond_instance<const K: usize, const L: usize>(
    p: &Params,
    th: &ThParams,
    rhop: &[u8; 64],
    inst: usize,
    c_hat: &Poly,
    seeds: &[&[u8; 64]],
    out: &mut [u8],
) -> bool {
    let hb = Hyperball::new(L, K, th.r_prime, th.nu, rhop, inst as u16);
    let mut cs = Poly::default();
    let mut z = Poly::default();
    let (mut sum_a, mut sum_b) = (0u128, 0u128);
    hb.for_each(|i, x| {
        let (poly, k) = (i / N, i % N);
        if k == 0 {
            cs = part_times_c(p, seeds, poly, c_hat);
        }
        let zf = ((centered(cs.0[k]) as i64) << FRAC) + x;
        let sq = (zf as i128 * zf as i128) as u128;
        if poly < L {
            sum_a += sq;
            z.0[k] = round_q32(zf);
            if k == N - 1 {
                pack_simple(
                    &z,
                    23,
                    &mut out[poly * POLY_Q_BYTES..(poly + 1) * POLY_Q_BYTES],
                );
            }
        } else {
            sum_b += sq;
        }
    });
    drop(hb);
    cs.zeroize();
    z.zeroize();
    !exceeds(sum_a, sum_b, th.r, th.nu)
}

/// Combine (Fig. 7): add up the responses, compute the hint and output a
/// standard ML-DSA signature from the first instance that works. The
/// result is checked with the ML-DSA verifier before it is returned.
pub(crate) fn combine<const K: usize, const L: usize, const R: usize>(
    p: &Params,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    ws: &[&[u8]],
    resps: &[&[u8]],
    sig: &mut [u8],
) -> bool {
    assert_eq!(sig.len(), p.sig_len());
    if pk.len() != p.pk_len() || ws.len() != THRESHOLD || resps.len() != THRESHOLD {
        return false;
    }
    if ws.iter().any(|w| w.len() != R * K * POLY_Q_BYTES)
        || resps.iter().any(|r| r.len() != 1 + R * L * POLY_Q_BYTES)
    {
        return false;
    }
    let tr = compute_tr(pk);
    let Ok(mu) = message_mu(&tr, msg, ctx) else {
        return false;
    };
    let flags = resps.iter().fold(0xFFu8, |acc, r| acc & r[0]);
    for inst in 0..R {
        if flags & (1 << inst) == 0 {
            continue;
        }
        match combine_instance::<K, L>(p, pk, &mu, ws, resps, inst, sig) {
            Err(_) => return false,
            Ok(false) => continue,
            Ok(true) => {
                if verify_built::<K, L>(p, pk, &mu, sig) {
                    return true;
                }
            }
        }
    }
    false
}

/// Final check with the plain verifier, in its own frame so that its stack
/// does not add to the building step's.
#[inline(never)]
fn verify_built<const K: usize, const L: usize>(
    p: &Params,
    pk: &[u8],
    mu: &[u8; 64],
    sig: &[u8],
) -> bool {
    verify_mu::<K, L>(p, pk, mu, sig)
}

/// Build the signature of one instance into `sig`: z written as it is
/// summed, the hint row by row. Ok(false) if this instance does not give a
/// valid signature. Peak stack: L + 4 polynomials.
#[inline(never)]
fn combine_instance<const K: usize, const L: usize>(
    p: &Params,
    pk: &[u8],
    mu: &[u8; 64],
    ws: &[&[u8]],
    resps: &[&[u8]],
    inst: usize,
    sig: &mut [u8],
) -> Result<bool, Error> {
    let rho: [u8; 32] = pk[..32].try_into().unwrap();
    let ctl = p.ctilde_len;
    let zb = 32 * p.z_bits();
    let h_off = ctl + L * zb;

    let mut z_hat = [Poly::default(); L];
    for (j, zj) in z_hat.iter_mut().enumerate() {
        let off = 1 + (inst * L + j) * POLY_Q_BYTES;
        for r in resps {
            add_unpacked_q(zj, &r[off..off + POLY_Q_BYTES])?;
        }
        if zj.exceeds(p.gamma1 - p.beta) {
            return Ok(false);
        }
        pack_signed(
            zj,
            p.gamma1,
            p.z_bits(),
            &mut sig[ctl + j * zb..ctl + (j + 1) * zb],
        );
        zj.ntt();
    }
    let mut ctilde = [0u8; 64];
    let c_hat = challenge::<K>(p, mu, ws, inst, &mut ctilde)?;

    // approx = A z - c t1 2^d; the hint recovers HighBits(w) from it.
    sig[h_off..].fill(0);
    let mut ones = 0usize;
    let mut w = Poly::default();
    for i in 0..K {
        aggregate_row::<K>(ws, inst, i, &mut w)?;
        let mut a = Poly::default();
        for (j, zj) in z_hat.iter().enumerate() {
            a.mul_acc(&rej_ntt_poly(&rho, j as u8, i as u8), zj);
        }
        let mut t1 = unpack_simple(&pk[32 + 320 * i..32 + 320 * (i + 1)], 10);
        for x in t1.0.iter_mut() {
            *x <<= D;
        }
        t1.ntt();
        a.sub_assign(&Poly::pointwise(&c_hat, &t1));
        a.invntt_tomont();
        for j in 0..N {
            if centered(sub_q(w.0[j], a.0[j])).abs() >= p.gamma2 {
                return Ok(false);
            }
            if make_hint(w.0[j], a.0[j], p.gamma2) != 0 {
                if ones >= p.omega {
                    return Ok(false);
                }
                sig[h_off + ones] = j as u8;
                ones += 1;
            }
        }
        sig[h_off + p.omega + i] = ones as u8;
    }
    sig[..ctl].copy_from_slice(&ctilde[..ctl]);
    Ok(true)
}
