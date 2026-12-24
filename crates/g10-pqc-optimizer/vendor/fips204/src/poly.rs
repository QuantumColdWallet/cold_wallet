//! Arithmetic in R_q = Z_q[X] / (X^256 + 1) and the number-theoretic transform.
//!
//! Convention: unless a function says otherwise, every coefficient is kept
//! canonical, in [0, q). Arithmetic is branch-free so that secret
//! coefficients do not influence timing.

use zeroize::Zeroize;

/// Polynomial degree.
pub const N: usize = 256;
/// The ML-DSA modulus.
pub const Q: i32 = 8_380_417;
/// Dropped bits of t (FIPS 204 `d`).
pub const D: u32 = 13;

/// q^-1 mod 2^32.
const QINV: i32 = 58_728_449;
const _: () = assert!((Q as u32).wrapping_mul(QINV as u32) == 1);

const fn pow_mod(mut b: u64, mut e: u64) -> u64 {
    let m = Q as u64;
    let mut r = 1u64;
    b %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % m;
        }
        b = b * b % m;
        e >>= 1;
    }
    r
}

const fn brv8(i: usize) -> u64 {
    let mut r = 0usize;
    let mut j = 0;
    while j < 8 {
        r |= ((i >> j) & 1) << (7 - j);
        j += 1;
    }
    r as u64
}

/// 2^32 mod q, the Montgomery factor.
const MONT: u64 = (1u64 << 32) % (Q as u64);

/// zeta^brv8(i) * 2^32 mod q, with zeta = 1753 the 512th root of unity.
pub(crate) const ZETAS: [i32; N] = {
    let mut z = [0i32; N];
    let mut i = 0;
    while i < N {
        z[i] = (pow_mod(1753, brv8(i)) * MONT % (Q as u64)) as i32;
        i += 1;
    }
    z
};

/// 2^64 / 256 mod q: scales the inverse NTT and returns to the normal domain.
pub(crate) const INV_NTT_F: i32 =
    (MONT * MONT % (Q as u64) * pow_mod(256, (Q - 2) as u64) % (Q as u64)) as i32;

#[inline(always)]
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

/// Add q if negative.
#[inline(always)]
pub fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// For a in [0, 2q): subtract q if a >= q.
#[inline(always)]
fn csubq(a: i32) -> i32 {
    caddq(a - Q)
}

/// a * b * 2^-32 mod q, canonical output.
#[inline(always)]
pub(crate) fn mont_mul(a: i32, b: i32) -> i32 {
    caddq(montgomery_reduce(a as i64 * b as i64))
}

/// a + b mod q for canonical inputs.
#[inline(always)]
pub fn add_q(a: i32, b: i32) -> i32 {
    csubq(a + b)
}

/// a - b mod q for canonical inputs.
#[inline(always)]
pub fn sub_q(a: i32, b: i32) -> i32 {
    caddq(a - b)
}

/// Map a canonical coefficient to (-(q-1)/2, (q-1)/2].
#[inline(always)]
pub fn centered(a: i32) -> i32 {
    a - ((((Q - 1) / 2 - a) >> 31) & Q)
}

/// A polynomial with 256 coefficients.
#[derive(Clone, Copy)]
pub struct Poly(pub [i32; N]);

impl Default for Poly {
    fn default() -> Self {
        Poly([0; N])
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Poly {
    /// self += b mod q.
    pub fn add_assign(&mut self, b: &Poly) {
        for (x, y) in self.0.iter_mut().zip(b.0.iter()) {
            *x = add_q(*x, *y);
        }
    }

    /// self -= b mod q.
    pub fn sub_assign(&mut self, b: &Poly) {
        for (x, y) in self.0.iter_mut().zip(b.0.iter()) {
            *x = sub_q(*x, *y);
        }
    }

    /// self += a o b (pointwise, Montgomery): both inputs in the NTT domain.
    pub fn mul_acc(&mut self, a: &Poly, b: &Poly) {
        for i in 0..N {
            self.0[i] = add_q(self.0[i], mont_mul(a.0[i], b.0[i]));
        }
    }

    /// a o b (pointwise, Montgomery).
    pub fn pointwise(a: &Poly, b: &Poly) -> Poly {
        let mut r = Poly::default();
        for i in 0..N {
            r.0[i] = mont_mul(a.0[i], b.0[i]);
        }
        r
    }

    /// Forward NTT, in place. Output is in bit-reversed order.
    pub fn ntt(&mut self) {
        let a = &mut self.0;
        let mut k = 0;
        let mut len = 128;
        while len > 0 {
            let mut start = 0;
            while start < N {
                k += 1;
                let zeta = ZETAS[k];
                for j in start..start + len {
                    let t = mont_mul(zeta, a[j + len]);
                    a[j + len] = sub_q(a[j], t);
                    a[j] = add_q(a[j], t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// Inverse NTT, in place, multiplied by 2^32. Applied to a pointwise
    /// Montgomery product it yields the plain product.
    pub fn invntt_tomont(&mut self) {
        let a = &mut self.0;
        let mut k = N;
        let mut len = 1;
        while len < N {
            let mut start = 0;
            while start < N {
                k -= 1;
                let zeta = Q - ZETAS[k];
                for j in start..start + len {
                    let t = a[j];
                    a[j] = add_q(t, a[j + len]);
                    a[j + len] = mont_mul(zeta, sub_q(t, a[j + len]));
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for x in a.iter_mut() {
            *x = mont_mul(INV_NTT_F, *x);
        }
    }

    /// True if any coefficient has |centered value| >= bound. Branch-free over
    /// the coefficients; the caller learns only the overall result.
    pub fn exceeds(&self, bound: i32) -> bool {
        let mut flag = 0i32;
        for &x in self.0.iter() {
            let c = centered(x);
            let abs = c - ((c >> 31) & (2 * c));
            flag |= (bound - 1 - abs) >> 31;
        }
        flag != 0
    }
}

/// Wipe a slice of polynomials.
pub fn wipe(polys: &mut [Poly]) {
    for p in polys {
        p.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_reference() {
        // Values published in the Dilithium reference implementation.
        assert_eq!(INV_NTT_F, 41978);
        assert_eq!(ZETAS[1], 25847);
        assert_eq!(centered(ZETAS[255]), 1976782);
    }

    fn schoolbook(a: &Poly, b: &Poly) -> Poly {
        let mut r = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = a.0[i] as i64 * b.0[j] as i64 % Q as i64;
                if i + j < N {
                    r[i + j] += p;
                } else {
                    r[i + j - N] -= p;
                }
            }
        }
        let mut out = Poly::default();
        for (o, x) in out.0.iter_mut().zip(r.iter()) {
            *o = x.rem_euclid(Q as i64) as i32;
        }
        out
    }

    #[test]
    fn ntt_multiplication_matches_schoolbook() {
        let mut seed = 12345u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 33) % Q as u64) as i32
        };
        for _ in 0..5 {
            let mut a = Poly::default();
            let mut b = Poly::default();
            for i in 0..N {
                a.0[i] = next();
                b.0[i] = next();
            }
            let want = schoolbook(&a, &b);
            let (mut ah, mut bh) = (a, b);
            ah.ntt();
            bh.ntt();
            let mut c = Poly::pointwise(&ah, &bh);
            c.invntt_tomont();
            assert_eq!(c.0, want.0);
        }
    }

    #[test]
    fn exceeds_bound() {
        let mut p = Poly::default();
        p.0[7] = Q - 5; // -5
        assert!(!p.exceeds(6));
        assert!(p.exceeds(5));
        p.0[7] = 5;
        assert!(!p.exceeds(6));
        assert!(p.exceeds(5));
    }
}
