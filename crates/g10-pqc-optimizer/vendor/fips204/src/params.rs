//! ML-DSA parameter sets (FIPS 204, Table 1) and the encoded sizes they imply.

use crate::poly::Q;

/// One ML-DSA parameter set. `k` and `l` are repeated as const generics on the
/// algorithm functions so that vectors of polynomials can live on the stack.
#[derive(Debug)]
pub struct Params {
    /// Rows of the matrix A.
    pub k: usize,
    /// Columns of the matrix A.
    pub l: usize,
    /// Bound on the secret coefficients.
    pub eta: i32,
    /// Number of +-1 coefficients in the challenge.
    pub tau: usize,
    /// tau * eta.
    pub beta: i32,
    /// Range of the masking vector y.
    pub gamma1: i32,
    /// Low-order rounding range.
    pub gamma2: i32,
    /// Maximum number of 1s in the hint.
    pub omega: usize,
    /// Length of the commitment hash c~ in bytes (lambda / 4).
    pub ctilde_len: usize,
}

impl Params {
    /// Bits per coefficient of s1 / s2: bitlen(2 * eta).
    pub const fn eta_bits(&self) -> usize {
        if self.eta == 2 {
            3
        } else {
            4
        }
    }

    /// Bits per coefficient of z: 1 + bitlen(gamma1 - 1).
    pub const fn z_bits(&self) -> usize {
        if self.gamma1 == 1 << 17 {
            18
        } else {
            20
        }
    }

    /// Bits per coefficient of w1: bitlen((q - 1) / (2 * gamma2) - 1).
    pub const fn w1_bits(&self) -> usize {
        if self.gamma2 == (Q - 1) / 88 {
            6
        } else {
            4
        }
    }

    /// Encoded public key length.
    pub const fn pk_len(&self) -> usize {
        32 + 32 * self.k * 10
    }

    /// Encoded secret key length.
    pub const fn sk_len(&self) -> usize {
        32 + 32 + 64 + 32 * ((self.k + self.l) * self.eta_bits() + 13 * self.k)
    }

    /// Signature length.
    pub const fn sig_len(&self) -> usize {
        self.ctilde_len + self.l * 32 * self.z_bits() + self.omega + self.k
    }
}

/// ML-DSA-44.
pub const ML_DSA_44: Params = Params {
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    beta: 78,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
    ctilde_len: 32,
};

/// ML-DSA-65.
pub const ML_DSA_65: Params = Params {
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    beta: 196,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
    ctilde_len: 48,
};

/// ML-DSA-87.
pub const ML_DSA_87: Params = Params {
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    beta: 120,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
    ctilde_len: 64,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips204_table2() {
        assert_eq!(
            (ML_DSA_44.pk_len(), ML_DSA_44.sk_len(), ML_DSA_44.sig_len()),
            (1312, 2560, 2420)
        );
        assert_eq!(
            (ML_DSA_65.pk_len(), ML_DSA_65.sk_len(), ML_DSA_65.sig_len()),
            (1952, 4032, 3309)
        );
        assert_eq!(
            (ML_DSA_87.pk_len(), ML_DSA_87.sk_len(), ML_DSA_87.sig_len()),
            (2592, 4896, 4627)
        );
    }
}
