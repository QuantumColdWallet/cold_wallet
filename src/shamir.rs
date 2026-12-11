//! Shamir's Secret Sharing (4-of-4) over GF(2⁸).
//!
//! This module implements a tetrahedral backup scheme where a secret is split
//! into exactly 4 shares, and all 4 shares are required to reconstruct it.
//!
//! Field arithmetic uses `^` for addition/subtraction (see `gf256` docs).
//! In GF(2ⁿ): `a - b == a + b == a ^ b`.

use crate::gf256::Gf256;
use core::fmt;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// A single share of a Shamir secret.
///
/// The share contains the x-coordinate and the evaluated polynomial values.
#[derive(Clone)]
pub struct Share {
    /// The x-coordinate (evaluation point)
    pub x: u8,
    /// The polynomial evaluations for each byte of the secret
    pub data: Vec<u8>,
}

/// `Debug` redactado: una compartición es material secreto y nunca debe
/// acabar volcada en un log por un `{:?}` accidental.
impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Share")
            .field("x", &self.x)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl Share {
    /// Creates a new share with the given x-coordinate and data length.
    pub fn new(x: u8, len: usize) -> Self {
        Share {
            x,
            data: vec![0u8; len],
        }
    }

    /// Returns the length of the share data.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns true if the share data is empty.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Splits a secret into 4 shares using Shamir's Secret Sharing over GF(2⁸).
///
/// The threshold is exactly 4, meaning all 4 shares are required to reconstruct.
/// Each byte of the secret is hidden using a random polynomial of degree 3:
/// f(x) = a₀ ^ a₁x ^ a₂x² ^ a₃x³  (in GF(2ⁿ), `^` is field addition)
///
/// # Arguments
/// * `secret` - The secret to split (any length, typically 48 bytes for Dilithium5)
/// * `rng` - Cryptographic random number generator
///
/// # Returns
/// An array of 4 shares with x-coordinates 1, 2, 3, 4
pub fn split<R: RngCore + CryptoRng>(secret: &[u8], rng: &mut R) -> [Share; 4] {
    let n = secret.len();

    let mut shares = [
        Share::new(1, n),
        Share::new(2, n),
        Share::new(3, n),
        Share::new(4, n),
    ];

    for (i, &byte) in secret.iter().enumerate() {
        // Polynomial: f(x) = a₀ ^ a₁x ^ a₂x² ^ a₃x³
        let a0 = Gf256(byte); // The secret byte is the constant term
        let a1 = Gf256::new(random_u8(rng));
        let a2 = Gf256::new(random_u8(rng));
        let a3 = Gf256::new(random_u8(rng));

        // Evaluate polynomial at x = 1, 2, 3, 4
        let eval = |x: u8| -> u8 {
            let x_gf = Gf256(x);
            let x2 = x_gf * x_gf;
            let x3 = x2 * x_gf;
            (a0 ^ (a1 * x_gf) ^ (a2 * x2) ^ (a3 * x3)).0
        };

        shares[0].data[i] = eval(1);
        shares[1].data[i] = eval(2);
        shares[2].data[i] = eval(3);
        shares[3].data[i] = eval(4);
    }

    shares
}

/// Reconstructs a secret from exactly 4 shares.
///
/// Uses Lagrange interpolation at x=0 to recover the constant term
/// (which is the secret byte) for each position.
///
/// # Arguments
/// * `shares` - Slice of exactly 4 shares with x-coordinates 1, 2, 3, 4
///
/// # Returns
/// `Some(Vec<u8>)` containing the reconstructed secret, or `None` if invalid
pub fn combine(shares: &[Share]) -> Option<Vec<u8>> {
    // Must have exactly 4 shares
    if shares.len() != 4 {
        return None;
    }

    // All shares must have the same data length
    let len = shares[0].data.len();
    if shares.iter().any(|s| s.data.len() != len) {
        return None;
    }

    // Verify that we have shares with x-coordinates 1, 2, 3, 4 (in any order)
    let mut x_vals: Vec<u8> = shares.iter().map(|s| s.x).collect();
    x_vals.sort();
    if x_vals != vec![1, 2, 3, 4] {
        return None;
    }

    // Ordena las comparticiones por x una sola vez. La verificación previa
    // garantiza x ∈ {1,2,3,4}, pero se comprueba igualmente para no depender
    // de un `expect` en el bucle caliente.
    let mut by_x: [Option<&Share>; 5] = [None; 5];
    for share in shares {
        let idx = share.x as usize;
        if by_x.get(idx).is_none() || by_x[idx].is_some() {
            return None;
        }
        by_x[idx] = Some(share);
    }
    let ordered = [by_x[1]?, by_x[2]?, by_x[3]?, by_x[4]?];

    // Precompute Lagrange coefficients for interpolation at x=0
    // L_i(0) = ∏_{j≠i} (0 - x_j) / (x_i - x_j)
    //
    // In GF(2ⁿ): `0 - x_j == x_j` and `x_i - x_j == x_i ^ x_j`.
    let x = [Gf256(1), Gf256(2), Gf256(3), Gf256(4)];
    let lagrange = {
        let mut coeff = [Gf256::ZERO; 4];
        for i in 0..4 {
            let mut num = Gf256::ONE;
            let mut den = Gf256::ONE;
            for j in 0..4 {
                if i != j {
                    // 0 - x[j] = x[j] in GF(2ⁿ) (characteristic 2)
                    num = num * x[j];
                    // x[i] - x[j] = x[i] ^ x[j] in GF(2ⁿ)
                    den = den * (x[i] ^ x[j]);
                }
            }
            // El denominador solo es cero si dos x coinciden; ya se ha
            // verificado que son distintas, así que `inverse()` es `Some`.
            coeff[i] = num * den.inverse()?;
        }
        coeff
    };

    // Reconstruct each byte of the secret via Lagrange interpolation at x=0.
    let mut secret = vec![0u8; len];
    for (pos, out) in secret.iter_mut().enumerate() {
        let mut sum = Gf256::ZERO;
        for (i, share) in ordered.iter().enumerate() {
            sum = sum ^ (Gf256(share.data[pos]) * lagrange[i]);
        }
        *out = sum.0;
    }

    Some(secret)
}

/// Verifies that a set of shares can reconstruct the original secret.
///
/// This is useful for testing that shares haven't been corrupted
/// without actually revealing the secret.
pub fn verify_shares(shares: &[Share], expected_hash: &[u8; 32]) -> bool {
    if let Some(secret) = combine(shares).map(Zeroizing::new) {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&secret[..]);
        let hash: [u8; 32] = hasher.finalize().into();
        hash == *expected_hash
    } else {
        false
    }
}

/// Generates a random byte using the provided RNG.
fn random_u8<R: RngCore + CryptoRng>(rng: &mut R) -> u8 {
    let mut buf = [0u8; 1];
    rng.fill_bytes(&mut buf);
    buf[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_split_and_combine_32_bytes() {
        let secret = b"clave ultra secreta 1234567890!";
        let shares = split(secret, &mut thread_rng());
        let recovered = combine(&shares).unwrap();
        assert_eq!(&recovered[..], secret);
    }

    #[test]
    fn test_split_and_combine_48_bytes() {
        let secret = [0x42u8; 48];
        let shares = split(&secret, &mut thread_rng());
        let recovered = combine(&shares).unwrap();
        assert_eq!(&recovered[..], &secret[..]);
    }

    #[test]
    fn test_different_secrets_produce_different_shares() {
        let secret1 = [0x11u8; 32];
        let secret2 = [0x22u8; 32];

        let shares1 = split(&secret1, &mut thread_rng());
        let shares2 = split(&secret2, &mut thread_rng());

        assert_ne!(shares1[0].data, shares2[0].data);
    }

    #[test]
    fn test_missing_share_fails() {
        let secret = b"test secret for tetra quark!";
        let shares = split(secret, &mut thread_rng());

        let three_shares = vec![shares[0].clone(), shares[1].clone(), shares[2].clone()];
        assert!(combine(&three_shares).is_none());
    }

    #[test]
    fn test_wrong_x_coordinate_fails() {
        let secret = b"test secret";
        let mut shares = split(secret, &mut thread_rng());

        shares[0].x = 5;
        assert!(combine(&shares).is_none());
    }

    #[test]
    fn test_shares_with_different_lengths_fail() {
        let secret = b"test";
        let mut shares = split(secret, &mut thread_rng());

        shares[1].data.pop();
        assert!(combine(&shares).is_none());
    }

    #[test]
    fn test_empty_secret() {
        let secret: [u8; 0] = [];
        let shares = split(&secret, &mut thread_rng());
        let recovered = combine(&shares).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn test_share_debug_does_not_leak_data() {
        let secret = b"sensitive data 1234567890";
        let shares = split(secret, &mut thread_rng());

        let printed = format!("{:?}", shares[0]);
        assert_eq!(shares[0].data.len(), secret.len());
        assert!(
            printed.contains(&format!("len: {}", secret.len())),
            "salida inesperada: {printed}"
        );
        assert!(
            !printed.contains("data"),
            "Debug no debe exponer los bytes de la compartición: {printed}"
        );
    }

    #[test]
    fn test_verify_shares() {
        use sha2::Digest;

        let secret = b"verification test secret";
        let mut hasher = sha2::Sha256::new();
        hasher.update(secret);
        let hash: [u8; 32] = hasher.finalize().into();

        let shares = split(secret, &mut thread_rng());
        assert!(verify_shares(&shares, &hash));

        let mut bad_shares = shares.clone();
        bad_shares[0].data[0] ^= 0xFF;
        assert!(!verify_shares(&bad_shares, &hash));
    }
}
