//! ML-DSA.KeyGen_internal, ML-DSA.Sign_internal and ML-DSA.Verify_internal
//! (FIPS 204, Algorithms 6 - 8), generic over the parameter set.
//!
//! `K` and `L` must equal `p.k` and `p.l`; the public API in `lib.rs` pairs
//! them. Byte buffers are slices whose lengths are checked against `Params`.

use zeroize::Zeroize;

use crate::encode::{pack_signed, pack_simple, unpack_signed, unpack_simple};
use crate::keccak::{shake256, Shake256};
use crate::params::Params;
use crate::poly::{caddq, wipe, Poly, D, N};
use crate::rounding::{high_bits, low_bits, make_hint, power2round, use_hint};
use crate::sample::{expand_mask_poly, rej_bounded_poly, rej_ntt_poly, sample_in_ball};

const T0_B: i32 = 1 << (D - 1);

/// mu = H(tr || M', 64) where M' is given as consecutive parts.
pub fn compute_mu(tr: &[u8; 64], mprime: &[&[u8]]) -> [u8; 64] {
    let mut h = Shake256::new();
    h.absorb(tr);
    for part in mprime {
        h.absorb(part);
    }
    let mut mu = [0u8; 64];
    h.squeeze(&mut mu);
    mu
}

/// tr = H(pk, 64).
pub fn compute_tr(pk: &[u8]) -> [u8; 64] {
    let mut tr = [0u8; 64];
    shake256(&[pk], &mut tr);
    tr
}

/// Row i of A_hat * v_hat, in the normal domain. A is regenerated from rho
/// entry by entry instead of being stored.
fn matrix_row<const L: usize>(rho: &[u8; 32], i: usize, v_hat: &[Poly; L]) -> Poly {
    let mut row = Poly::default();
    for (j, v) in v_hat.iter().enumerate() {
        row.mul_acc(&rej_ntt_poly(rho, j as u8, i as u8), v);
    }
    row.invntt_tomont();
    row
}

/// c_hat * NTT(v), in the normal domain.
fn challenge_times(c_hat: &Poly, v: &Poly) -> Poly {
    let mut t = *v;
    t.ntt();
    let mut r = Poly::pointwise(c_hat, &t);
    t.zeroize();
    r.invntt_tomont();
    r
}

/// Absorb HighBits of one polynomial, w1Encode'd, into the challenge hash.
fn absorb_w1(p: &Params, h: &mut Shake256, w: &Poly) {
    let bits = p.w1_bits();
    let mut w1 = Poly::default();
    for (o, &x) in w1.0.iter_mut().zip(w.0.iter()) {
        *o = high_bits(x, p.gamma2);
    }
    let mut buf = [0u8; 32 * 6];
    pack_simple(&w1, bits, &mut buf[..32 * bits]);
    h.absorb(&buf[..32 * bits]);
}

/// Offsets of the s1, s2 and t0 sections of an encoded secret key.
fn sk_offsets<const K: usize, const L: usize>(p: &Params) -> (usize, usize, usize) {
    let eb = 32 * p.eta_bits();
    (128, 128 + L * eb, 128 + (L + K) * eb)
}

/// Peak stack: L + 3 polynomials.
#[inline(never)]
pub(crate) fn keygen_internal<const K: usize, const L: usize>(
    p: &Params,
    xi: &[u8; 32],
    pk: &mut [u8],
    sk: &mut [u8],
) {
    assert!(K == p.k && L == p.l);
    assert_eq!(pk.len(), p.pk_len());
    assert_eq!(sk.len(), p.sk_len());

    let mut seed = [0u8; 128];
    shake256(&[xi, &[K as u8, L as u8]], &mut seed);
    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key = [0u8; 32];
    rho.copy_from_slice(&seed[..32]);
    rho_prime.copy_from_slice(&seed[32..96]);
    key.copy_from_slice(&seed[96..]);
    seed.zeroize();

    let eb = 32 * p.eta_bits();
    let (s1_off, s2_off, t0_off) = sk_offsets::<K, L>(p);

    // s1: packed into sk, then kept in the NTT domain.
    let mut s1_hat = [Poly::default(); L];
    for (j, s) in s1_hat.iter_mut().enumerate() {
        *s = rej_bounded_poly(&rho_prime, j as u16, p.eta);
        pack_signed(
            s,
            p.eta,
            p.eta_bits(),
            &mut sk[s1_off + j * eb..s1_off + (j + 1) * eb],
        );
        s.ntt();
    }

    // t = A s1 + s2, one row at a time.
    pk[..32].copy_from_slice(&rho);
    for i in 0..K {
        let mut s2 = rej_bounded_poly(&rho_prime, (L + i) as u16, p.eta);
        pack_signed(
            &s2,
            p.eta,
            p.eta_bits(),
            &mut sk[s2_off + i * eb..s2_off + (i + 1) * eb],
        );
        let mut t = matrix_row::<L>(&rho, i, &s1_hat);
        t.add_assign(&s2);
        s2.zeroize();
        let mut t1 = Poly::default();
        let mut t0 = Poly::default();
        for j in 0..N {
            let (hi, lo) = power2round(t.0[j]);
            t1.0[j] = hi;
            t0.0[j] = caddq(lo);
        }
        pack_simple(&t1, 10, &mut pk[32 + 320 * i..32 + 320 * (i + 1)]);
        pack_signed(
            &t0,
            T0_B,
            13,
            &mut sk[t0_off + i * 416..t0_off + (i + 1) * 416],
        );
        t.zeroize();
        t0.zeroize();
    }
    wipe(&mut s1_hat);
    rho_prime.zeroize();

    let tr = compute_tr(pk);
    sk[..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&key);
    sk[64..128].copy_from_slice(&tr);
    key.zeroize();
}

/// Sign_internal given mu (the message representative). `rnd` is 32 random
/// bytes for the hedged variant, or all zero for the deterministic one.
///
/// Peak stack: L + K + 4 polynomials. The secret-key polynomials are decoded
/// when needed; z and the hint are written into `sig` as they are produced.
#[inline(never)]
pub(crate) fn sign_mu<const K: usize, const L: usize>(
    p: &Params,
    sk: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
    sig: &mut [u8],
) {
    assert!(K == p.k && L == p.l);
    assert_eq!(sk.len(), p.sk_len());
    assert_eq!(sig.len(), p.sig_len());

    let mut rho = [0u8; 32];
    let mut key = [0u8; 32];
    rho.copy_from_slice(&sk[..32]);
    key.copy_from_slice(&sk[32..64]);
    let eb = 32 * p.eta_bits();
    let (s1_off, s2_off, t0_off) = sk_offsets::<K, L>(p);
    let s_poly = |off: usize, i: usize| {
        unpack_signed(&sk[off + i * eb..off + (i + 1) * eb], p.eta, p.eta_bits())
    };
    let t0_poly = |i: usize| unpack_signed(&sk[t0_off + i * 416..t0_off + (i + 1) * 416], T0_B, 13);

    let mut rho_pp = [0u8; 64];
    shake256(&[&key, rnd, mu], &mut rho_pp);
    key.zeroize();

    let ctl = p.ctilde_len;
    let zb = 32 * p.z_bits();
    let h_off = ctl + L * zb;
    let mut kappa: u16 = 0;
    let mut y_hat = [Poly::default(); L];
    let mut w = [Poly::default(); K];
    loop {
        let base = kappa;
        kappa = kappa.wrapping_add(L as u16);
        let y_of =
            |j: usize| expand_mask_poly(&rho_pp, base.wrapping_add(j as u16), p.gamma1, p.z_bits());
        for (j, yh) in y_hat.iter_mut().enumerate() {
            *yh = y_of(j);
            yh.ntt();
        }

        // w = A y; the challenge hashes HighBits(w).
        let mut h = Shake256::new();
        h.absorb(mu);
        for (i, wi) in w.iter_mut().enumerate() {
            *wi = matrix_row::<L>(&rho, i, &y_hat);
            absorb_w1(p, &mut h, wi);
        }
        let mut ctilde = [0u8; 64];
        h.squeeze(&mut ctilde[..ctl]);
        let mut c_hat = sample_in_ball(&ctilde[..ctl], p.tau);
        c_hat.ntt();

        // z = y + c s1, checked and packed one polynomial at a time.
        let mut reject = false;
        for j in 0..L {
            let mut s1 = s_poly(s1_off, j);
            let mut z = challenge_times(&c_hat, &s1);
            s1.zeroize();
            let mut y = y_of(j);
            z.add_assign(&y);
            y.zeroize();
            reject |= z.exceeds(p.gamma1 - p.beta);
            if reject {
                z.zeroize();
                break;
            }
            pack_signed(
                &z,
                p.gamma1,
                p.z_bits(),
                &mut sig[ctl + j * zb..ctl + (j + 1) * zb],
            );
            z.zeroize();
        }

        // r = w - c s2: low bits bound; then c t0 bound and the hint, row by row.
        if !reject {
            sig[h_off..].fill(0);
            let mut ones = 0usize;
            for i in 0..K {
                let mut s2 = s_poly(s2_off, i);
                let mut cs2 = challenge_times(&c_hat, &s2);
                s2.zeroize();
                w[i].sub_assign(&cs2);
                cs2.zeroize();
                let mut r0 = Poly::default();
                for j in 0..N {
                    r0.0[j] = caddq(low_bits(w[i].0[j], p.gamma2));
                }
                reject |= r0.exceeds(p.gamma2 - p.beta);
                r0.zeroize();
                let mut t0 = t0_poly(i);
                let mut ct0 = challenge_times(&c_hat, &t0);
                t0.zeroize();
                reject |= ct0.exceeds(p.gamma2);
                // h = MakeHint(-ct0, w - cs2 + ct0)
                for j in 0..N {
                    let r = w[i].0[j];
                    let bit = make_hint(crate::poly::add_q(r, ct0.0[j]), r, p.gamma2);
                    if bit != 0 {
                        if ones < p.omega {
                            sig[h_off + ones] = j as u8;
                        }
                        ones += 1;
                    }
                }
                ct0.zeroize();
                if ones > p.omega {
                    reject = true;
                }
                if reject {
                    break;
                }
                sig[h_off + p.omega + i] = ones as u8;
            }
        }
        wipe(&mut w);
        if reject {
            continue;
        }
        sig[..ctl].copy_from_slice(&ctilde[..ctl]);
        break;
    }
    wipe(&mut y_hat);
    rho_pp.zeroize();
}

/// Check a HintBitPack encoding and return, for row i, the byte range of
/// its hint indices.
fn hint_rows(hb: &[u8], omega: usize, k: usize) -> Option<[(u8, u8); 8]> {
    let mut rows = [(0u8, 0u8); 8];
    let mut index = 0usize;
    for (i, row) in rows.iter_mut().enumerate().take(k) {
        let end = hb[omega + i] as usize;
        if end < index || end > omega {
            return None;
        }
        for x in index + 1..end {
            if hb[x - 1] >= hb[x] {
                return None;
            }
        }
        *row = (index as u8, end as u8);
        index = end;
    }
    if hb[index..omega].iter().any(|&b| b != 0) {
        return None;
    }
    Some(rows)
}

/// Verify_internal given mu. Everything here is public.
///
/// Peak stack: L + 4 polynomials.
#[inline(never)]
pub fn verify_mu<const K: usize, const L: usize>(
    p: &Params,
    pk: &[u8],
    mu: &[u8; 64],
    sig: &[u8],
) -> bool {
    assert!(K == p.k && L == p.l);
    if pk.len() != p.pk_len() || sig.len() != p.sig_len() {
        return false;
    }
    let rho: [u8; 32] = pk[..32].try_into().unwrap();
    let ctl = p.ctilde_len;
    let ctilde = &sig[..ctl];
    let zb = 32 * p.z_bits();
    let h_off = ctl + L * zb;
    let hb = &sig[h_off..];
    let Some(rows) = hint_rows(hb, p.omega, K) else {
        return false;
    };

    let mut z_hat = [Poly::default(); L];
    for (j, zi) in z_hat.iter_mut().enumerate() {
        *zi = unpack_signed(&sig[ctl + j * zb..ctl + (j + 1) * zb], p.gamma1, p.z_bits());
        if zi.exceeds(p.gamma1 - p.beta) {
            return false;
        }
        zi.ntt();
    }
    let mut c_hat = sample_in_ball(ctilde, p.tau);
    c_hat.ntt();

    // w'_approx = A z - c t1 2^d, UseHint, hashed row by row.
    let mut h = Shake256::new();
    h.absorb(mu);
    for (i, &(start, end)) in rows.iter().enumerate().take(K) {
        let mut acc = Poly::default();
        for (j, zj) in z_hat.iter().enumerate() {
            acc.mul_acc(&rej_ntt_poly(&rho, j as u8, i as u8), zj);
        }
        let mut t1 = unpack_simple(&pk[32 + 320 * i..32 + 320 * (i + 1)], 10);
        for x in t1.0.iter_mut() {
            *x <<= D;
        }
        t1.ntt();
        acc.sub_assign(&Poly::pointwise(&c_hat, &t1));
        acc.invntt_tomont();
        let mut hint = [false; N];
        for &pos in &hb[start as usize..end as usize] {
            hint[pos as usize] = true;
        }
        let mut w1 = Poly::default();
        for ((o, &hj), &aj) in w1.0.iter_mut().zip(hint.iter()).zip(acc.0.iter()) {
            *o = use_hint(hj, aj, p.gamma2);
        }
        let bits = p.w1_bits();
        let mut buf = [0u8; 32 * 6];
        pack_simple(&w1, bits, &mut buf[..32 * bits]);
        h.absorb(&buf[..32 * bits]);
    }
    let mut ctilde2 = [0u8; 64];
    h.squeeze(&mut ctilde2[..ctl]);
    ctilde == &ctilde2[..ctl]
}
