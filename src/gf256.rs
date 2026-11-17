//! Arithmetic in GF(2⁸) with irreducible polynomial x⁸+x⁴+x³+x+1 (0x11B).
//! Used by Shamir's Secret Sharing scheme.

use core::ops::{Add, Mul, Sub};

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

impl Add for Gf256 {
    type Output = Gf256;
    #[inline]
    fn add(self, rhs: Gf256) -> Gf256 {
        Gf256(self.0 ^ rhs.0)
    }
}

impl Sub for Gf256 {
    type Output = Gf256;
    #[inline]
    fn sub(self, rhs: Gf256) -> Gf256 {
        Gf256(self.0 ^ rhs.0) // Addition and subtraction are the same in GF(2)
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
        assert_eq!(a + Gf256::ZERO, a);
    }

    #[test]
    fn test_add_self_zero() {
        let a = Gf256(0x53);
        assert_eq!(a + a, Gf256::ZERO);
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
        assert_eq!(a * (b + c), a * b + a * c);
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
        // 2^0 = 1
        assert_eq!(a.pow(0), Gf256(1));
        // 2^1 = 2
        assert_eq!(a.pow(1), Gf256(2));
        // 2^8 = 256 ≡ 0x1B in GF(2^8) with this polynomial
        let eight = a.pow(8);
        // 2^8 should equal the reduction of x⁸ mod irreducible polynomial
        assert_eq!(eight, Gf256(0x1B));
    }

    #[test]
    fn test_pow_properties() {
        let a = Gf256(0x03);
        let pow2 = a.pow(2);
        assert_eq!(pow2, a * a);
        
        let pow3 = a.pow(3);
        assert_eq!(pow3, a * a * a);
    }
}
