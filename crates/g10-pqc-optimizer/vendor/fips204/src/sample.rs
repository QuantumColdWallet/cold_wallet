//! Pseudorandom sampling (FIPS 204, Section 7.3): RejNTTPoly (ExpandA),
//! RejBoundedPoly (ExpandS), ExpandMask and SampleInBall.

use crate::encode::unpack_signed;
use crate::keccak::{Shake128, Shake256};
use crate::poly::{caddq, Poly, N, Q};
use zeroize::Zeroize;

/// Entry `A[r][s]` of the public matrix, already in the NTT domain.
pub fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[s, r]);
    let mut p = Poly::default();
    let mut buf = [0u8; 168];
    let mut j = 0;
    while j < N {
        xof.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            if j == N {
                break;
            }
            let v = c[0] as i32 | (c[1] as i32) << 8 | ((c[2] & 0x7F) as i32) << 16;
            if v < Q {
                p.0[j] = v;
                j += 1;
            }
        }
    }
    p
}

/// A secret polynomial with coefficients in [-eta, eta], returned canonical.
/// Rejection on a half-byte depends only on the XOF output, as in FIPS 204.
pub fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16, eta: i32) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(rho_prime);
    xof.absorb(&nonce.to_le_bytes());
    let mut p = Poly::default();
    let mut buf = [0u8; 136];
    let mut j = 0;
    while j < N {
        xof.squeeze(&mut buf);
        for &b in buf.iter() {
            for z in [(b & 0x0F) as i32, (b >> 4) as i32] {
                if j == N {
                    break;
                }
                if eta == 2 {
                    if z < 15 {
                        let m5 = z - ((205 * z) >> 10) * 5;
                        p.0[j] = caddq(2 - m5);
                        j += 1;
                    }
                } else if z < 9 {
                    p.0[j] = caddq(4 - z);
                    j += 1;
                }
            }
        }
    }
    // The buffer holds output of a secret-seeded XOF.
    buf.zeroize();
    p
}

/// ExpandMask: the masking polynomial y[r] for counter kappa + r.
pub(crate) fn expand_mask_poly(rho_pp: &[u8; 64], nonce: u16, gamma1: i32, bits: usize) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(rho_pp);
    xof.absorb(&nonce.to_le_bytes());
    let mut buf = [0u8; 640];
    let buf = &mut buf[..32 * bits];
    xof.squeeze(buf);
    let p = unpack_signed(buf, gamma1, bits);
    zeroize::Zeroize::zeroize(buf);
    p
}

/// SampleInBall: the challenge c with exactly tau coefficients equal to +-1.
pub fn sample_in_ball(ctilde: &[u8], tau: usize) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(ctilde);
    let mut sb = [0u8; 8];
    xof.squeeze(&mut sb);
    let mut signs = u64::from_le_bytes(sb);
    let mut c = Poly::default();
    let mut jb = [0u8; 1];
    for i in (N - tau)..N {
        let j = loop {
            xof.squeeze(&mut jb);
            if (jb[0] as usize) <= i {
                break jb[0] as usize;
            }
        };
        c.0[i] = c.0[j];
        c.0[j] = if signs & 1 == 1 { Q - 1 } else { 1 };
        signs >>= 1;
    }
    c
}
