//! Arithmetic in GF(2⁸) with irreducible polynomial x⁸+x⁴+x³+x+1 (0x11B).
//! Used by Shamir's Secret Sharing scheme.
//!
//! ## Why `BitXor` instead of `Add`/`Sub`
//!
//! In GF(2ⁿ) (finite field of characteristic 2), field addition and field
//! subtraction are **both XOR**. We implement `BitXor` (not `Add`/`Sub`)
//! because:
//!
//! 1. `^` is the actual operation performed (bitwise XOR on bytes).
//! 2. `Add`/`Sub` trait impls would imply integer arithmetic (e.g. u8 `+`),
//!    which is semantically wrong for GF(2ⁿ).
//! 3. Clippy's `suspicious_arithmetic_impl` fires on `^` inside `Add`/`Sub`
//!    impls (false positive for characteristic-2 fields). `BitXor` avoids
//!    the lint without needing `#[allow]`.
//!
//! Convention in this crate: `a ^ b` means "field addition in GF(2ⁿ)".

use core::ops::{BitXor, Mul};

/// Element of GF(2⁸) represented as a byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gf256(pub u8);

impl Gf256 {
    /// The zero element of GF(2⁸).
    pub const ZERO: Gf256 = Gf256(0);

    /// The one element of GF(2⁸).
    pub const ONE: Gf256 = Gf256(1);

    /// Creates a new element from a byte.
    pub fn new(val: u8) -> Self {
        Gf256(val)
    }

    /// Computes the multiplicative inverse in GF(2⁸).
    /// Returns `None` for the zero element.
    pub fn inverse(self) -> Option<Gf256> {
        if self.0 == 0 {
            None
        } else {
            // In GF(2⁸), a⁻¹ = a²⁵⁴
            Some(self.pow(254))
        }
    }

    /// Computes the power of the element.
    pub fn pow(self, exp: u8) -> Gf256 {
        if self.0 == 0 {
            return Gf256(0);
        }
        if exp == 0 {
            return Gf256(1);
        }

        let mut result = Gf256(1);
        let mut base = self;
        let mut e = exp;

        while e > 0 {
            if e & 1 == 1 {
                result = result * base;
            }
            base = base * base;
            e >>= 1;
        }
        result
    }
}

/// Field addition in GF(2ⁿ) is bitwise XOR.
///
/// In characteristic 2, `a + b == a - b == a ^ b`. We use `BitXor` because
/// it's the actual operation being performed. See module docs for rationale.
impl BitXor for Gf256 {
    type Output = Gf256;

    #[inline]
    fn bitxor(self, rhs: Gf256) -> Gf256 {
        Gf256(self.0 ^ rhs.0)
    }
}

impl Mul for Gf256 {
    type Output = Gf256;

    fn mul(self, rhs: Gf256) -> Gf256 {
        if self.0 == 0 || rhs.0 == 0 {
            return Gf256(0);
        }

        let mut a = self.0;
        let mut b = rhs.0;
        let mut result: u16 = 0;

        // Russian peasant multiplication in GF(2⁸)
        while b > 0 {
            if b & 1 == 1 {
                result ^= a as u16;
            }
            a = (a << 1) ^ if a & 0x80 != 0 { 0x1B } else { 0 };
            b >>= 1;
        }

        Gf256(result as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_identity() {
        let a = Gf256(0x53);
        assert_eq!(a ^ Gf256::ZERO, a);
    }

    #[test]
    fn test_add_self_zero() {
        let a = Gf256(0x53);
        assert_eq!(a ^ a, Gf256::ZERO);
    }

    #[test]
    fn test_mul_identity() {
        let a = Gf256(0x53);
        assert_eq!(a * Gf256::ONE, a);
    }

    #[test]
    fn test_mul_zero() {
        let a = Gf256(0x53);
        assert_eq!(a * Gf256::ZERO, Gf256::ZERO);
    }

    #[test]
    fn test_mul_commutative() {
        let a = Gf256(0x12);
        let b = Gf256(0x34);
        assert_eq!(a * b, b * a);
    }

    #[test]
    fn test_mul_associative() {
        let a = Gf256(0x12);
        let b = Gf256(0x34);
        let c = Gf256(0x56);
        assert_eq!((a * b) * c, a * (b * c));
    }

    #[test]
    fn test_distributive() {
        let a = Gf256(0x12);
        let b = Gf256(0x34);
        let c = Gf256(0x56);
        assert_eq!(a * (b ^ c), (a * b) ^ (a * c));
    }

    #[test]
    fn test_inverse() {
        let a = Gf256(0xAB);
        let inv = a.inverse().unwrap();
        assert_eq!(a * inv, Gf256::ONE);
    }

    #[test]
    fn test_zero_no_inverse() {
        assert_eq!(Gf256::ZERO.inverse(), None);
    }

    #[test]
    fn test_pow() {
        let a = Gf256(0x02);
        assert_eq!(a.pow(0), Gf256(1));
        assert_eq!(a.pow(1), Gf256(2));
        assert_eq!(a.pow(8), Gf256(0x1B));
    }

    #[test]
    fn test_pow_properties() {
        let a = Gf256(0x03);
        assert_eq!(a.pow(2), a * a);
        assert_eq!(a.pow(3), a * a * a);
    }
}
