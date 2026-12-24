//! Constant-time fixed-point arithmetic for the hyperball sampler.
//!
//! Every routine runs a fixed number of iterations and selects with masks
//! instead of branching, so its timing does not depend on the (secret)
//! values. Integer types only: no floating point, no libm.
//!
//! Formats: `Qn` means a value scaled by 2^n.

/// ln 2 in Q62.
const LN2_Q62: u128 = 3_196_577_161_300_663_915;
/// pi / 4 in Q62.
const PI_4_Q62: u128 = 3_622_009_729_038_561_421;
const ONE_Q62: i128 = 1 << 62;

/// 2^62 / (2k + 1), the atanh series coefficients.
const ATANH_TERMS: usize = 21;
const ATANH_C: [u128; ATANH_TERMS] = {
    let mut c = [0u128; ATANH_TERMS];
    let mut k = 0;
    while k < ATANH_TERMS {
        c[k] = (1u128 << 62) / (2 * k as u128 + 1);
        k += 1;
    }
    c
};

/// (-1)^k / (2k)! and (-1)^k / (2k+1)! in Q62, for cos and sin.
const TRIG_TERMS: usize = 13;
const COS_C: [i128; TRIG_TERMS] = trig_coeffs(0);
const SIN_C: [i128; TRIG_TERMS] = trig_coeffs(1);

const fn trig_coeffs(offset: u128) -> [i128; TRIG_TERMS] {
    let mut c = [0i128; TRIG_TERMS];
    let mut k = 0;
    while k < TRIG_TERMS {
        let n = 2 * k as u128 + offset;
        let mut fact = 1u128;
        let mut i = 2;
        while i <= n {
            fact *= i;
            i += 1;
        }
        let v = ((1u128 << 62) / fact) as i128;
        c[k] = if k % 2 == 0 { v } else { -v };
        k += 1;
    }
    c
}

/// All ones if `a` is true, else zero, without branching.
#[inline(always)]
fn mask128(bit: u128) -> u128 {
    0u128.wrapping_sub(bit & 1)
}

#[inline(always)]
fn select_u128(m: u128, a: u128, b: u128) -> u128 {
    (a & m) | (b & !m)
}

#[inline(always)]
fn select_i128(m: u128, a: i128, b: i128) -> i128 {
    select_u128(m, a as u128, b as u128) as i128
}

/// floor(n / d) for n < 2^126 and 0 < d < 2^66, by restoring long division
/// over all 128 bits.
pub(crate) fn ct_div(n: u128, d: u128) -> u128 {
    let mut q = 0u128;
    let mut r = 0u128;
    let mut i = 128;
    while i > 0 {
        i -= 1;
        r = (r << 1) | ((n >> i) & 1);
        let diff = r.wrapping_sub(d);
        let ge = mask128((diff >> 127) ^ 1);
        r = select_u128(ge, diff, r);
        q |= (ge & 1) << i;
    }
    q
}

/// 1 / a in Q62 for a in [1, 1.5] given in Q62, by Newton's iteration
/// x <- x (2 - a x) from the chord 1.4 - 0.4 a (relative error below
/// 0.14). Six iterations bring the error under 2^-62. Fixed work, no
/// branches; replaces a 128-step long division in the logarithm.
pub(crate) fn recip_q62(a: u128) -> u128 {
    const TWO: u128 = 2 << 62;
    const C14: u128 = (14u128 << 62) / 10;
    const C04: u128 = (4u128 << 62) / 10;
    let mut x = C14 - ((C04 * a) >> 62);
    for _ in 0..6 {
        let ax = (a * x) >> 62;
        x = (x * (TWO - ax)) >> 62;
    }
    x
}

/// floor(sqrt(n)) for n < 2^126, bit by bit.
pub(crate) fn ct_isqrt(n: u128) -> u128 {
    let mut x = n;
    let mut res = 0u128;
    let mut bit = 1u128 << 126;
    for _ in 0..64 {
        let t = res + bit;
        let diff = x.wrapping_sub(t);
        let ge = mask128((diff >> 127) ^ 1);
        x = select_u128(ge, diff, x);
        res = select_u128(ge, (res >> 1) + bit, res >> 1);
        bit >>= 2;
    }
    res
}

/// Leading zeros of a u64 without branching on 32-bit targets, where the
/// compiler would otherwise test whether the high word is zero.
#[inline(always)]
pub(crate) fn ct_clz64(v: u64) -> u32 {
    let hi = (v >> 32) as u32;
    let lo = v as u32;
    // leading_zeros on u32 is a single CLZ instruction on ARMv7-M.
    let hi_zero = ((hi as u64).wrapping_sub(1) >> 63) as u32; // 1 if hi == 0
    hi.leading_zeros() + (0u32.wrapping_sub(hi_zero) & lo.leading_zeros())
}

/// -ln(v / 2^63) in Q62, for 0 < v < 2^63.
pub(crate) fn neg_ln_q62(v: u64) -> u128 {
    // v / 2^63 = m' * 2^-lz with m' = m / 2^63 in [1, 2).
    let lz = ct_clz64(v);
    let m = v << lz;
    // ln m' = 2 atanh(t), t = (m' - 1) / (m' + 1) in [0, 1/3),
    // computed as (m' - 1) * (1 / h) / 2 with h = (m' + 1) / 2 in [1, 1.5).
    let num = ((m - (1u64 << 63)) as u128) >> 1; // m' - 1 in Q62
    let h = ((m as u128) + (1u128 << 63)) >> 2; // (m' + 1) / 2 in Q62
    let t = (num * recip_q62(h)) >> 63;
    let t2 = (t * t) >> 62;
    let mut s = ATANH_C[ATANH_TERMS - 1];
    let mut k = ATANH_TERMS - 1;
    while k > 0 {
        k -= 1;
        s = ATANH_C[k] + ((s * t2) >> 62);
    }
    let atanh = (s * t) >> 62;
    (lz as u128) * LN2_Q62 - 2 * atanh
}

/// (cos, sin) of 2 * pi * (u / 2^64), each in Q62.
pub(crate) fn cos_sin_q62(u: u64) -> (i128, i128) {
    let octant = (u >> 61) as u128;
    let frac = (u << 3) as u128; // position inside the octant, Q64
    let theta = (frac * PI_4_Q62) >> 64; // [0, pi/4) in Q62

    // Odd octants mirror: use pi/4 - theta and swap cos and sin.
    let odd = mask128(octant & 1);
    let th = select_u128(odd, PI_4_Q62 - theta, theta) as i128;
    let th2 = (th * th) >> 62;

    let mut c = COS_C[TRIG_TERMS - 1];
    let mut s = SIN_C[TRIG_TERMS - 1];
    let mut k = TRIG_TERMS - 1;
    while k > 0 {
        k -= 1;
        c = COS_C[k] + ((c * th2) >> 62);
        s = SIN_C[k] + ((s * th2) >> 62);
    }
    s = (s * th) >> 62;

    let (c0, s0) = (select_i128(odd, s, c), select_i128(odd, c, s));

    // Rotate by quarter turns: k = octant / 2.
    let q = octant >> 1;
    let m1 = mask128((q ^ 1).wrapping_sub(1) >> 127);
    let m2 = mask128((q ^ 2).wrapping_sub(1) >> 127);
    let m3 = mask128((q ^ 3).wrapping_sub(1) >> 127);
    let mut cr = c0;
    let mut sr = s0;
    cr = select_i128(m1, -s0, cr);
    sr = select_i128(m1, c0, sr);
    cr = select_i128(m2, -c0, cr);
    sr = select_i128(m2, -s0, sr);
    cr = select_i128(m3, s0, cr);
    sr = select_i128(m3, -c0, sr);
    debug_assert!(cr.abs() <= ONE_Q62 + 16 && sr.abs() <= ONE_Q62 + 16);
    (cr, sr)
}

/// Two independent standard normal samples in Q56 from 16 random bytes
/// (Box-Muller).
pub(crate) fn gaussian_pair_q56(u1: u64, u2: u64) -> (i64, i64) {
    let v = (u1 >> 1) | 1; // uniform over the odd integers below 2^63, never zero
    let two_neg_ln = 2 * neg_ln_q62(v); // Q62, below 2^69
    let rad = ct_isqrt(two_neg_ln << 50) as i128; // sqrt in Q56
    let (c, s) = cos_sin_q62(u2);
    (((rad * c) >> 62) as i64, ((rad * s) >> 62) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn division_and_sqrt_are_exact() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2000 {
            let n = ((rng(&mut s) as u128) << 60) | rng(&mut s) as u128;
            let d = (rng(&mut s) as u128) | 1;
            assert_eq!(ct_div(n, d), n / d);
            let r = ct_isqrt(n);
            assert!(r * r <= n && (r + 1) * (r + 1) > n);
        }
        assert_eq!(ct_isqrt(0), 0);
        assert_eq!(ct_isqrt(1), 1);
        let n = (1u128 << 125) - 1;
        let r = ct_isqrt(n);
        assert!(r * r <= n && (r + 1) * (r + 1) > n);
    }

    #[test]
    fn reciprocal_is_accurate() {
        let one = 1u128 << 62;
        let mut s = 0xABCD_EF01_2345_6789u64;
        for _ in 0..20000 {
            let a = one + (rng(&mut s) as u128 % (one / 2 + 1));
            let x = recip_q62(a);
            // a * x should be 1 within a few units in the last place.
            let ax = (a * x) >> 62;
            assert!(ax.abs_diff(one) < 8, "a={a} ax={ax}");
        }
        assert!(((one * recip_q62(one)) >> 62).abs_diff(one) < 8);
        let a = one + one / 2;
        assert!(((a * recip_q62(a)) >> 62).abs_diff(one) < 8);
    }

    #[test]
    fn clz_matches_core() {
        let mut s = 0x5555_AAAA_1234_9876u64;
        for i in 0..64 {
            let v = (rng(&mut s) | 1) >> i;
            assert_eq!(ct_clz64(v), v.leading_zeros());
            assert_eq!(ct_clz64(1u64 << i), (1u64 << i).leading_zeros());
        }
        assert_eq!(ct_clz64(0), 64);
    }

    #[test]
    fn ln_matches_f64() {
        let mut s = 0x1234_5678_9ABC_DEF1u64;
        let mut worst = 0f64;
        for i in 0..20000 {
            let mut v = rng(&mut s) >> 1;
            v >>= i % 63; // cover small values too
            let v = v | 1;
            let got = neg_ln_q62(v) as f64 / (1u128 << 62) as f64;
            let want = -libm::log(v as f64 / 9223372036854775808.0);
            worst = worst.max((got - want).abs());
        }
        assert!(worst < 1e-13, "worst ln error {worst}");
    }

    #[test]
    fn cos_sin_match_f64() {
        let mut s = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut worst = 0f64;
        for _ in 0..20000 {
            let u = rng(&mut s);
            let (c, sn) = cos_sin_q62(u);
            let a = 2.0 * core::f64::consts::PI * (u as f64 / 18446744073709551616.0);
            let scale = (1u128 << 62) as f64;
            worst = worst
                .max((c as f64 / scale - libm::cos(a)).abs())
                .max((sn as f64 / scale - libm::sin(a)).abs());
        }
        // Octant boundaries included: u = 0, 2^61, ...
        for o in 0..8u64 {
            let (c, sn) = cos_sin_q62(o << 61);
            let a = core::f64::consts::PI / 4.0 * o as f64;
            let scale = (1u128 << 62) as f64;
            assert!((c as f64 / scale - libm::cos(a)).abs() < 1e-13);
            assert!((sn as f64 / scale - libm::sin(a)).abs() < 1e-13);
        }
        assert!(worst < 1e-13, "worst trig error {worst}");
    }

    #[test]
    fn gaussian_pair_matches_f64_box_muller() {
        let mut s = 0x0F0F_1234_ABCD_9876u64;
        let mut worst = 0f64;
        for _ in 0..20000 {
            let (u1, u2) = (rng(&mut s), rng(&mut s));
            let (g1, g2) = gaussian_pair_q56(u1, u2);
            let f1 = ((u1 >> 1) | 1) as f64 / 9223372036854775808.0;
            let f2 = u2 as f64 / 18446744073709551616.0;
            let m = libm::sqrt(-2.0 * libm::log(f1));
            let a = 2.0 * core::f64::consts::PI * f2;
            let scale = (1u64 << 56) as f64;
            worst = worst
                .max((g1 as f64 / scale - m * libm::cos(a)).abs())
                .max((g2 as f64 / scale - m * libm::sin(a)).abs());
        }
        assert!(worst < 1e-12, "worst gaussian error {worst}");
    }
}
