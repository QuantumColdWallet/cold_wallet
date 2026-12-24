//! Uniform sampling from an imbalanced hyperball (Celi et al., Fig. 4), in
//! constant-time fixed point.
//!
//! The authors' implementation draws Gaussians with float64 Box-Muller and
//! libm, which is neither constant time nor reproducible across platforms.
//! Here every step is integer arithmetic (see [`crate::fixmath`]):
//!
//! - the same SHAKE256 stream ("H" || rhop || nonce, 16 bytes per pair) feeds
//!   a fixed-point Box-Muller with absolute error below 2^-40 per Gaussian;
//! - the normalisation to radius R is done with an exact integer square root
//!   and an exact integer division;
//! - coordinates are produced in Q32, and the rejection test is an exact
//!   integer comparison, not a floating-point one.
//!
//! The vector is never stored: [`Hyperball::new`] makes one pass to get the
//! norm, and [`Hyperball::for_each`] regenerates the coordinates. This keeps
//! the RAM cost at a few hundred bytes instead of 8 * 256 * (k + l) bytes.

use ml_dsa_threshold_fips204::hazmat::{caddq, Shake256, N};
use zeroize::Zeroize;

use crate::fixmath::{ct_div, ct_isqrt, gaussian_pair_q56};

/// Fractional bits of the emitted coordinates.
pub const FRAC: u32 = 32;

fn stream(rhop: &[u8; 64], nonce: u16) -> Shake256 {
    let mut xof = Shake256::new();
    xof.absorb(b"H");
    xof.absorb(rhop);
    xof.absorb(&nonce.to_le_bytes());
    xof
}

/// A hyperball sample identified by (rhop, nonce), with its scale factor.
pub struct Hyperball {
    rhop: [u8; 64],
    nonce: u16,
    nu: i128,
    /// R / ||g|| in Q48.
    factor: u128,
    /// Number of stretched coordinates (n * l).
    stretched: usize,
    /// Number of coordinates (n * (k + l)).
    dims: usize,
}

impl Hyperball {
    /// Pass 1: compute the norm of the n(k + l) + 2 Gaussians.
    pub fn new(
        dims_l: usize,
        dims_k: usize,
        radius: u64,
        nu: u64,
        rhop: &[u8; 64],
        nonce: u16,
    ) -> Self {
        let dims = N * (dims_l + dims_k);
        let mut xof = stream(rhop, nonce);
        let mut sq = 0u128; // Q96
        let mut buf = [0u8; 16];
        for _ in 0..(dims + 2) / 2 {
            xof.squeeze(&mut buf);
            let (g1, g2) = pair(&buf);
            sq += ((g1 as i128 * g1 as i128) as u128) >> 16;
            sq += ((g2 as i128 * g2 as i128) as u128) >> 16;
        }
        buf.zeroize();
        let norm = ct_isqrt(sq); // Q48
        let factor = ct_div((radius as u128) << 96, norm);
        Self {
            rhop: *rhop,
            nonce,
            nu: nu as i128,
            factor,
            stretched: N * dims_l,
            dims,
        }
    }

    /// Pass 2: call `f(i, x_i)` for every coordinate, x_i in Q32. The first
    /// n * l coordinates are stretched by nu.
    pub fn for_each(&self, mut f: impl FnMut(usize, i64)) {
        let mut xof = stream(&self.rhop, self.nonce);
        let mut buf = [0u8; 16];
        let mut i = 0;
        while i < self.dims {
            xof.squeeze(&mut buf);
            let (g1, g2) = pair(&buf);
            for (k, g) in [g1, g2].into_iter().enumerate() {
                let mut x = (g as i128 * self.factor as i128) >> (56 + 48 - FRAC);
                if i + k < self.stretched {
                    x *= self.nu;
                }
                f(i + k, x as i64);
            }
            i += 2;
        }
        buf.zeroize();
    }
}

impl Drop for Hyperball {
    fn drop(&mut self) {
        self.rhop.zeroize();
        self.factor.zeroize();
    }
}

fn pair(buf: &[u8; 16]) -> (i64, i64) {
    let u1 = u64::from_le_bytes(buf[..8].try_into().unwrap());
    let u2 = u64::from_le_bytes(buf[8..].try_into().unwrap());
    gaussian_pair_q56(u1, u2)
}

/// Nearest integer to a Q32 value, canonical mod q.
#[inline(always)]
pub fn round_q32(x: i64) -> i32 {
    caddq(((x + (1 << (FRAC - 1))) >> FRAC) as i32)
}

/// Exact form of ||(a / nu, b)||_2 > r for Q32 coordinates, given the sums
/// of squares of the two parts (each in Q64): a + nu^2 b > nu^2 r^2.
#[inline(always)]
pub fn exceeds(sum_a: u128, sum_b: u128, r: u64, nu: u64) -> bool {
    let nu2 = (nu * nu) as u128;
    let lhs = sum_a + nu2 * sum_b;
    let rhs = (nu2 * (r as u128) * (r as u128)) << (2 * FRAC);
    lhs > rhs
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    /// The authors' algorithm in float64 (Go: SampleHyperball), with the
    /// same stream and the never-zero u1 used by the fixed-point version.
    fn float_reference(
        l: usize,
        k: usize,
        radius: f64,
        nu: f64,
        rhop: &[u8; 64],
        nonce: u16,
    ) -> Vec<f64> {
        let dims = N * (k + l);
        let mut xof = stream(rhop, nonce);
        let mut out = Vec::with_capacity(dims + 2);
        let mut sq = 0.0;
        let mut buf = [0u8; 16];
        for _ in 0..(dims + 2) / 2 {
            xof.squeeze(&mut buf);
            let u1 = u64::from_le_bytes(buf[..8].try_into().unwrap());
            let u2 = u64::from_le_bytes(buf[8..].try_into().unwrap());
            let f1 = ((u1 >> 1) | 1) as f64 / 9223372036854775808.0;
            let f2 = u2 as f64 / 18446744073709551616.0;
            let m = libm::sqrt(-2.0 * libm::log(f1));
            let a = 2.0 * core::f64::consts::PI * f2;
            let (z1, z2) = (m * libm::cos(a), m * libm::sin(a));
            sq += z1 * z1 + z2 * z2;
            out.push(z1);
            out.push(z2);
        }
        let factor = radius / libm::sqrt(sq);
        out.truncate(dims);
        for (i, x) in out.iter_mut().enumerate() {
            *x *= factor;
            if i < N * l {
                *x *= nu;
            }
        }
        out
    }

    #[test]
    fn fixed_point_matches_float_reference() {
        for (l, k, r, nu) in [
            (4, 4, 310138u64, 3u64),
            (5, 6, 540378, 6),
            (7, 8, 631703, 7),
        ] {
            for nonce in 0..3u16 {
                let rhop = [nonce as u8 ^ 0x5A; 64];
                let want = float_reference(l, k, r as f64, nu as f64, &rhop, nonce);
                let hb = Hyperball::new(l, k, r, nu, &rhop, nonce);
                let mut worst = 0f64;
                let mut round_diff = 0;
                hb.for_each(|i, x| {
                    let got = x as f64 / (1u64 << FRAC) as f64;
                    worst = worst.max((got - want[i]).abs());
                    if libm::round(got) != libm::round(want[i]) {
                        round_diff += 1;
                    }
                });
                // Coordinates are up to ~4.4e6; float64 itself only has
                // ~1e-9 absolute precision there.
                assert!(worst < 1e-6, "({l},{k}) worst {worst}");
                assert!(
                    round_diff <= 1,
                    "({l},{k}) rounding differs {round_diff} times"
                );
            }
        }
    }

    #[test]
    fn sample_is_inside_the_ball_and_near_its_surface() {
        let (l, k, r, nu) = (4, 4, 310138u64, 3u64);
        let hb = Hyperball::new(l, k, r, nu, &[1u8; 64], 7);
        let (mut sa, mut sb) = (0u128, 0u128);
        hb.for_each(|i, x| {
            let x2 = (x as i128 * x as i128) as u128;
            if i < N * l {
                sa += x2;
            } else {
                sb += x2;
            }
        });
        assert!(!exceeds(sa, sb, r, nu));
        // In dimension 2048 almost all the mass is within 0.5% of the surface.
        assert!(exceeds(sa, sb, r - r / 200, nu));
    }

    #[test]
    #[ignore]
    fn sampler_timing() {
        use std::time::Instant;
        let rhop = [7u8; 64];
        let n = 200;
        let t = Instant::now();
        for i in 0..n {
            let hb = Hyperball::new(4, 4, 310138, 3, &rhop, i);
            let mut acc = 0i64;
            hb.for_each(|_, x| acc = acc.wrapping_add(x));
            core::hint::black_box(acc);
        }
        let per = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = Instant::now();
        let mut acc = 0i64;
        for i in 0..(n as u64 * 2050) {
            let (a, b) =
                crate::fixmath::gaussian_pair_q56(i.wrapping_mul(0x9E3779B97F4A7C15), i ^ 0x1234);
            acc = acc.wrapping_add(a ^ b);
        }
        core::hint::black_box(acc);
        let gp = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = Instant::now();
        let mut xof = stream(&rhop, 0);
        let mut buf = [0u8; 16];
        for _ in 0..(n as u32 * 2050) {
            xof.squeeze(&mut buf);
        }
        let sh = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        std::println!(
            "ML-DSA-44 sample (2 passes): {per:.1} us; gaussian pairs {gp:.1} us; shake {sh:.1} us"
        );
    }

    #[test]
    fn rounding_is_to_nearest() {
        let one = 1i64 << FRAC;
        assert_eq!(round_q32(3 * one + one / 2 - 1), 3);
        assert_eq!(round_q32(3 * one + one / 2), 4);
        assert_eq!(round_q32(-3 * one - one / 2 + 1), caddq(-3));
        assert_eq!(round_q32(-one / 4), 0);
    }
}
