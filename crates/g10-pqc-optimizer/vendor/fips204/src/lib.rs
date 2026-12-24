//! ML-DSA (FIPS 204) for `no_std` targets, with no heap and no C code.
//!
//! This crate is the single-party base of a threshold ML-DSA implementation:
//! the threshold protocol must produce signatures that this verifier, and any
//! other FIPS 204 verifier, accepts unchanged.
//!
//! Each parameter set has its own module ([`ml_dsa_44`], [`ml_dsa_65`],
//! [`ml_dsa_87`]) with fixed-size byte arrays for keys and signatures.
//! Randomness is supplied by the caller (`xi` for key generation, `rnd` for
//! hedged signing), so the crate needs no RNG of its own.
//!
//! Not implemented yet: HashML-DSA (the pre-hash variant).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod encode;
pub mod keccak;
mod mldsa;
mod params;
mod poly;
mod rounding;
mod sample;

pub use params::Params;

/// Low-level building blocks for protocols built on ML-DSA, such as the
/// threshold signer in `ml-dsa-threshold`. Misuse breaks security: these
/// functions do not check that they are combined the way FIPS 204 requires.
pub mod hazmat {
    pub use crate::encode::{pack_hint, pack_signed, pack_simple, unpack_signed, unpack_simple};
    pub use crate::keccak::{shake256, Shake128, Shake256};
    pub use crate::mldsa::{compute_mu, compute_tr, verify_mu};
    pub use crate::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    pub use crate::poly::{add_q, caddq, centered, sub_q, wipe, Poly, D, N, Q};
    pub use crate::rounding::{decompose, high_bits, make_hint, power2round};
    pub use crate::sample::{rej_bounded_poly, rej_ntt_poly, sample_in_ball};
}

/// Errors from the external signing interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The context string is longer than 255 bytes.
    ContextTooLong,
}

macro_rules! parameter_set {
    ($(#[$doc:meta])* $name:ident, $params:path, $k:literal, $l:literal) => {
        $(#[$doc])*
        pub mod $name {
            use crate::{mldsa, Error, Params};

            /// The parameter set.
            pub const PARAMS: &Params = &$params;
            /// Encoded public key length in bytes.
            pub const PK_LEN: usize = $params.pk_len();
            /// Encoded secret key length in bytes.
            pub const SK_LEN: usize = $params.sk_len();
            /// Signature length in bytes.
            pub const SIG_LEN: usize = $params.sig_len();

            /// Encoded public key.
            pub type PublicKey = [u8; PK_LEN];
            /// Encoded secret key.
            pub type SecretKey = [u8; SK_LEN];
            /// Encoded signature.
            pub type Signature = [u8; SIG_LEN];

            /// ML-DSA.KeyGen_internal: derive the key pair from a 32-byte seed.
            /// The seed must come from an approved RNG and be kept secret.
            pub fn keygen_internal(xi: &[u8; 32]) -> (PublicKey, SecretKey) {
                let mut pk = [0u8; PK_LEN];
                let mut sk = [0u8; SK_LEN];
                mldsa::keygen_internal::<$k, $l>(PARAMS, xi, &mut pk, &mut sk);
                (pk, sk)
            }

            /// [`keygen_internal`] writing into caller buffers (no large arrays
            /// on the stack).
            pub fn keygen_internal_into(xi: &[u8; 32], pk: &mut PublicKey, sk: &mut SecretKey) {
                mldsa::keygen_internal::<$k, $l>(PARAMS, xi, pk, sk);
            }

            /// [`sign`] writing the signature into `sig`.
            pub fn sign_into(
                sk: &SecretKey,
                msg: &[u8],
                ctx: &[u8],
                rnd: &[u8; 32],
                sig: &mut Signature,
            ) -> Result<(), Error> {
                if ctx.len() > 255 {
                    return Err(Error::ContextTooLong);
                }
                let mut tr = [0u8; 64];
                tr.copy_from_slice(&sk[64..128]);
                let mu = mldsa::compute_mu(&tr, &[&[0, ctx.len() as u8], ctx, msg]);
                mldsa::sign_mu::<$k, $l>(PARAMS, sk, &mu, rnd, sig);
                Ok(())
            }

            /// ML-DSA.Sign (pure, external interface). `rnd` is 32 fresh random
            /// bytes (hedged) or all zero (deterministic).
            pub fn sign(
                sk: &SecretKey,
                msg: &[u8],
                ctx: &[u8],
                rnd: &[u8; 32],
            ) -> Result<Signature, Error> {
                if ctx.len() > 255 {
                    return Err(Error::ContextTooLong);
                }
                Ok(sign_internal_parts(sk, &[&[0, ctx.len() as u8], ctx, msg], rnd))
            }

            /// ML-DSA.Sign_internal on M' (already formatted by the caller).
            pub fn sign_internal(sk: &SecretKey, mprime: &[u8], rnd: &[u8; 32]) -> Signature {
                sign_internal_parts(sk, &[mprime], rnd)
            }

            fn sign_internal_parts(sk: &SecretKey, mprime: &[&[u8]], rnd: &[u8; 32]) -> Signature {
                let mut tr = [0u8; 64];
                tr.copy_from_slice(&sk[64..128]);
                let mu = mldsa::compute_mu(&tr, mprime);
                sign_mu(sk, &mu, rnd)
            }

            /// Sign a precomputed message representative mu = H(tr || M').
            pub fn sign_mu(sk: &SecretKey, mu: &[u8; 64], rnd: &[u8; 32]) -> Signature {
                let mut sig = [0u8; SIG_LEN];
                mldsa::sign_mu::<$k, $l>(PARAMS, sk, mu, rnd, &mut sig);
                sig
            }

            /// ML-DSA.Verify (pure, external interface).
            pub fn verify(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> bool {
                if ctx.len() > 255 {
                    return false;
                }
                verify_internal_parts(pk, &[&[0, ctx.len() as u8], ctx, msg], sig)
            }

            /// ML-DSA.Verify_internal on M'.
            pub fn verify_internal(pk: &PublicKey, mprime: &[u8], sig: &Signature) -> bool {
                verify_internal_parts(pk, &[mprime], sig)
            }

            fn verify_internal_parts(pk: &PublicKey, mprime: &[&[u8]], sig: &Signature) -> bool {
                let tr = mldsa::compute_tr(pk);
                let mu = mldsa::compute_mu(&tr, mprime);
                verify_mu(pk, &mu, sig)
            }

            /// Verify against a precomputed mu.
            pub fn verify_mu(pk: &PublicKey, mu: &[u8; 64], sig: &Signature) -> bool {
                mldsa::verify_mu::<$k, $l>(PARAMS, pk, mu, sig)
            }

            /// mu = H(H(pk) || M') for the external interface, for callers that
            /// want to hash the message elsewhere (external-mu signing).
            pub fn message_representative(pk: &PublicKey, msg: &[u8], ctx: &[u8]) -> Result<[u8; 64], Error> {
                if ctx.len() > 255 {
                    return Err(Error::ContextTooLong);
                }
                let tr = mldsa::compute_tr(pk);
                Ok(mldsa::compute_mu(&tr, &[&[0, ctx.len() as u8], ctx, msg]))
            }
        }
    };
}

#[rustfmt::skip]
parameter_set!(
    /// ML-DSA-44 (security category 2).
    ml_dsa_44, crate::params::ML_DSA_44, 4, 4
);
#[rustfmt::skip]
parameter_set!(
    /// ML-DSA-65 (security category 3).
    ml_dsa_65, crate::params::ML_DSA_65, 6, 5
);
#[rustfmt::skip]
parameter_set!(
    /// ML-DSA-87 (security category 5).
    ml_dsa_87, crate::params::ML_DSA_87, 8, 7
);
