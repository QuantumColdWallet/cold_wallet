//! Power2Round, Decompose, HighBits / LowBits, MakeHint and UseHint
//! (FIPS 204, Section 7.4). Inputs are canonical coefficients in [0, q).

use crate::poly::{D, Q};

/// Split a into (a1, a0) with a = a1 * 2^d + a0 and a0 in (-2^(d-1), 2^(d-1)].
#[inline(always)]
pub fn power2round(a: i32) -> (i32, i32) {
    let a1 = (a + (1 << (D - 1)) - 1) >> D;
    (a1, a - (a1 << D))
}

/// Decompose a into (r1, r0) with a = r1 * 2 * gamma2 + r0 mod q, r0 centered,
/// and the q - 1 corner case folded into r1 = 0. Branch-free in a; branches
/// only on the public gamma2. Checked exhaustively against the FIPS 204
/// definition in the tests.
#[inline(always)]
pub fn decompose(a: i32, gamma2: i32) -> (i32, i32) {
    let mut a1 = (a + 127) >> 7;
    if gamma2 == (Q - 1) / 32 {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
    }
    let mut a0 = a - a1 * 2 * gamma2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

/// HighBits: r1 of [`decompose`].
#[inline(always)]
pub fn high_bits(a: i32, gamma2: i32) -> i32 {
    decompose(a, gamma2).0
}

#[inline(always)]
pub(crate) fn low_bits(a: i32, gamma2: i32) -> i32 {
    decompose(a, gamma2).1
}

/// 1 if adding z to r changes its high bits. Takes r + z and r directly.
#[inline(always)]
pub fn make_hint(r_plus_z: i32, r: i32, gamma2: i32) -> i32 {
    let d = high_bits(r_plus_z, gamma2) ^ high_bits(r, gamma2);
    // d != 0 -> 1, branch-free
    ((d | d.wrapping_neg()) >> 31) & 1
}

/// Recover the high bits of r + z from r and the hint. Verification only, so
/// branching is fine here.
pub(crate) fn use_hint(h: bool, a: i32, gamma2: i32) -> i32 {
    let (a1, a0) = decompose(a, gamma2);
    if !h {
        return a1;
    }
    let m = (Q - 1) / (2 * gamma2);
    if a0 > 0 {
        (a1 + 1) % m
    } else {
        (a1 - 1 + m) % m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decompose exactly as written in FIPS 204, Algorithm 36.
    fn decompose_spec(r: i32, gamma2: i32) -> (i32, i32) {
        let rp = r.rem_euclid(Q);
        let mut r0 = rp % (2 * gamma2);
        if r0 > gamma2 {
            r0 -= 2 * gamma2;
        }
        if rp - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((rp - r0) / (2 * gamma2), r0)
        }
    }

    #[test]
    fn decompose_matches_spec_exhaustively() {
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            for a in 0..Q {
                assert_eq!(decompose(a, gamma2), decompose_spec(a, gamma2), "a = {a}");
            }
        }
    }

    #[test]
    fn power2round_matches_spec() {
        for a in (0..Q).step_by(7) {
            let (a1, a0) = power2round(a);
            assert_eq!(a1 * (1 << D) + a0, a);
            assert!(a0 > -(1 << (D - 1)) && a0 <= 1 << (D - 1));
        }
    }
}
