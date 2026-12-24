//! 2-of-3 threshold ML-DSA whose output is a standard FIPS 204 signature.
//!
//! Implements the scheme of Celi, del Pino, Espitau, Niot and Prest,
//! *Efficient Threshold ML-DSA* (USENIX Security 2026) for (T, N) = (2, 3),
//! with these additions:
//!
//! - **Fixed-point hyperball sampling** instead of float64 and libm,
//!   designed to run in constant time; exact integer rejection test on the
//!   represented coordinates; reproducible across platforms.
//! - **Streaming sampler**: the random vector is regenerated, never stored.
//! - **Hedged round-1 randomness** from a private share key, the caller's
//!   random bytes and a counter.
//! - **Seed-only key shares** of 263 bytes for every level.
//! - **Distributed key generation** ([`dkg`]) without a trusted dealer.
//! - **Share repair** ([`repair`]): any two parties rebuild the third
//!   party's lost share; the public key does not change.
//!
//! Signing takes three rounds per attempt (messages in increasing party
//! order):
//!
//! 1. `round1`: broadcast the hash of your commitments (can be precomputed
//!    before the message is known).
//! 2. after all hashes: `round2`, then reveal your commitments.
//! 3. after all commitments: `round3`, broadcast the response.
//!
//! Anyone then runs `combine`. An attempt fails with probability below 1/2;
//! on failure start again from round 1. The round states are consumed by
//! value: answering two challenges from one commitment reveals the share.
//!
//! Status: unaudited research code. The code is designed to avoid
//! secret-dependent branches and indices, with documented exceptions; only
//! the sampler core has been timed on hardware. No bound on the fixed-point
//! sampler's distance from the ideal distribution has been derived yet.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dkg;
mod fixmath;
mod hyperball;
mod keygen;
pub mod repair;
pub mod rss;
mod share;
mod sign;

/// Internal routines exposed only for measuring constant-time behaviour on
/// a target device (feature `ct-probe`). Not part of the stable API.
#[cfg(feature = "ct-probe")]
pub mod ct_probe {
    /// Two Gaussian samples in Q56 from two random words: the secret-dependent
    /// core of the sampler (logarithm, reciprocal, square root, sine, cosine).
    pub fn gaussian_pair_q56(u1: u64, u2: u64) -> (i64, i64) {
        crate::fixmath::gaussian_pair_q56(u1, u2)
    }
}

/// The single-party ML-DSA this crate builds on: key generation, signing
/// and the verifier that checks threshold signatures.
pub use ml_dsa_threshold_fips204 as fips204;

pub use dkg::{DkgState1, DkgState2, DkgState3, DkgState4, DKG_R2_BYTES};
pub use share::{KeyShare, SHARE_BYTES, SHARE_VERSION};
pub use sign::{Round1State, Round2State, ThParams, POLY_Q_BYTES};

/// Errors of key generation, signing and repair. Where a specific party is
/// at fault, it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signing set is not exactly two of the three parties.
    InvalidSigningSet,
    /// This party is not in the signing set, or a state or share belongs to
    /// another party.
    NotInSigningSet,
    /// Wrong number of messages.
    WrongMessageCount,
    /// A message has the wrong length.
    WrongLength,
    /// A revealed signing commitment does not match its round-1 hash.
    CommitmentMismatch {
        /// The party whose commitment is wrong.
        party: u8,
    },
    /// A message contains a coefficient outside [0, q).
    Malformed,
    /// The context string is longer than 255 bytes.
    ContextTooLong,
    /// A key share encoding is invalid or for another level.
    InvalidEncoding,
    /// A DKG round-2 reveal does not match the party's round-1 commitment.
    DkgCommitmentMismatch {
        /// The party at fault.
        party: u8,
    },
    /// A privately received DKG seed does not match its sampler's reveal.
    DkgSeedMismatch {
        /// The party that sent the seed.
        party: u8,
    },
    /// The two holders of a sub-secret published different public parts.
    InconsistentPublicPart {
        /// The sub-secret, as a bit mask of its two holders.
        subset: u8,
    },
    /// The parties did not all compute the same public key.
    DkgConfirmMismatch {
        /// A party whose confirmation differs.
        party: u8,
    },
    /// A repair message is addressed wrongly.
    RepairMismatch {
        /// The party that sent it.
        party: u8,
    },
    /// The repaired share does not reproduce the expected public key.
    RepairDoesNotMatchKey,
}

macro_rules! threshold_set {
    ($(#[$doc:meta])* $name:ident, $mldsa:ident, $params:path, $level:literal, $k:literal, $l:literal,
     reps = $reps:literal, nu = $nu:literal, r = $r:literal, r_prime = $rp:literal) => {
        $(#[$doc])*
        pub mod $name {
            use crate::{dkg, keygen, repair, sign};
            use crate::{DkgState1, DkgState2, Error, Round1State, Round2State, ThParams, POLY_Q_BYTES, SHARE_BYTES};
            use ml_dsa_threshold_fips204::$mldsa as base;
            use ml_dsa_threshold_fips204::Params;

            /// The ML-DSA parameter set.
            pub const PARAMS: &Params = &$params;
            /// Level tag stored in encoded shares.
            pub const LEVEL: u8 = $level;
            /// Threshold parameters for (T, N) = (2, 3), from the authors'
            /// implementation.
            pub const TH: ThParams = ThParams { reps: $reps, nu: $nu, r: $r, r_prime: $rp };
            /// Parallel instances per signing attempt.
            pub const REPS: usize = $reps;
            /// One signer's revealed commitments.
            pub const W_LEN: usize = REPS * $k * POLY_Q_BYTES;
            /// One signer's response.
            pub const RESP_LEN: usize = 1 + REPS * $l * POLY_Q_BYTES;
            /// One party's DKG round-3 broadcast.
            pub const DKG_T_LEN: usize = 2 * $k * POLY_Q_BYTES;
            /// One helper's repair message.
            pub const REPAIR_LEN: usize = repair::repair_msg_bytes($k);

            /// A party's key share.
            pub type KeyShare = crate::KeyShare<$k, $l>;
            /// DKG state after round 3.
            pub type DkgState3 = crate::DkgState3<$k, $l>;
            /// DKG state after round 4.
            pub type DkgState4 = crate::DkgState4<$k, $l>;
            /// The public key: an ordinary ML-DSA public key.
            pub type PublicKey = base::PublicKey;
            /// The signature: an ordinary ML-DSA signature.
            pub type Signature = base::Signature;

            /// Trusted-dealer key generation from a secret 32-byte seed.
            pub fn dealer_keygen(seed: &[u8; 32]) -> (PublicKey, [KeyShare; 3]) {
                let mut pk = [0u8; base::PK_LEN];
                let shares = keygen::dealer_keygen::<$k, $l>(PARAMS, seed, &mut pk);
                (pk, shares)
            }

            /// Encode a share (secret).
            pub fn share_to_bytes(share: &KeyShare) -> [u8; SHARE_BYTES] {
                share.to_bytes(LEVEL)
            }

            /// Decode a share written by [`share_to_bytes`].
            pub fn share_from_bytes(b: &[u8]) -> Result<KeyShare, Error> {
                KeyShare::from_bytes(LEVEL, b)
            }

            /// DKG round 1 for party `id`: broadcast the returned commitment.
            pub fn dkg_round1(id: u8, rnd: &[u8; 64]) -> Result<([u8; 32], DkgState1), Error> {
                dkg::round1(id, rnd)
            }

            /// DKG round 3: returns the public parts to broadcast.
            pub fn dkg_round3(
                st: DkgState2,
                r2: &[[u8; dkg::DKG_R2_BYTES]; 3],
                received_seed: &[u8; 64],
            ) -> Result<([u8; DKG_T_LEN], DkgState3), Error> {
                let mut t = [0u8; DKG_T_LEN];
                let st = st.round3::<$k, $l>(PARAMS, r2, received_seed, &mut t)?;
                Ok((t, st))
            }

            /// [`dkg_round3`] writing the public parts into `t_out` (no large
            /// array on the stack).
            pub fn dkg_round3_into(
                st: DkgState2,
                r2: &[[u8; dkg::DKG_R2_BYTES]; 3],
                received_seed: &[u8; 64],
                t_out: &mut [u8; DKG_T_LEN],
            ) -> Result<DkgState3, Error> {
                st.round3::<$k, $l>(PARAMS, r2, received_seed, t_out)
            }

            /// DKG round 4: returns the public key and the confirmation to broadcast.
            pub fn dkg_round4(
                st: DkgState3,
                t_all: &[&[u8; DKG_T_LEN]; 3],
            ) -> Result<(PublicKey, [u8; 32], DkgState4), Error> {
                let mut pk = [0u8; base::PK_LEN];
                let refs: [&[u8]; 3] = [&t_all[0][..], &t_all[1][..], &t_all[2][..]];
                let (c, st) = st.round4(PARAMS, &refs, &mut pk)?;
                Ok((pk, c, st))
            }

            /// Round 1. `rnd` must be fresh random bytes and `counter` must
            /// never repeat for this share. Returns the hash to broadcast now,
            /// the commitments to reveal after round 2, and the state.
            pub fn round1(share: &KeyShare, rnd: &[u8; 32], counter: u64) -> ([u8; 32], [u8; W_LEN], Round1State) {
                let mut w = [0u8; W_LEN];
                let (cmt, st) = sign::round1::<$k, $l, $reps>(&TH, share, rnd, counter, &mut w);
                (cmt, w, st)
            }

            /// [`round1`] writing the commitments into `w_out` instead of
            /// returning them, so that no large array passes over the stack
            /// (for devices with small stacks).
            pub fn round1_into(share: &KeyShare, rnd: &[u8; 32], counter: u64, w_out: &mut [u8; W_LEN]) -> ([u8; 32], Round1State) {
                sign::round1::<$k, $l, $reps>(&TH, share, rnd, counter, w_out)
            }

            /// Round 2. `cmts` are the signers' hashes in increasing party order.
            pub fn round2(
                st: Round1State,
                share: &KeyShare,
                act: u8,
                msg: &[u8],
                ctx: &[u8],
                cmts: &[[u8; 32]],
            ) -> Result<Round2State, Error> {
                sign::round2(st, share, act, msg, ctx, cmts)
            }

            /// Round 3. `ws` are the signers' commitments in increasing party order.
            pub fn round3(st: Round2State, share: &KeyShare, ws: &[&[u8; W_LEN]]) -> Result<[u8; RESP_LEN], Error> {
                if ws.len() != 2 {
                    return Err(Error::WrongMessageCount);
                }
                let refs: [&[u8]; 2] = [&ws[0][..], &ws[1][..]];
                let mut resp = [0u8; RESP_LEN];
                sign::round3::<$k, $l, $reps>(PARAMS, &TH, st, share, &refs, &mut resp)?;
                Ok(resp)
            }

            /// [`round3`] writing the response into `resp_out`.
            pub fn round3_into(st: Round2State, share: &KeyShare, ws: &[&[u8; W_LEN]], resp_out: &mut [u8; RESP_LEN]) -> Result<(), Error> {
                if ws.len() != 2 {
                    return Err(Error::WrongMessageCount);
                }
                let refs: [&[u8]; 2] = [&ws[0][..], &ws[1][..]];
                sign::round3::<$k, $l, $reps>(PARAMS, &TH, st, share, &refs, resp_out)
            }

            /// [`combine`] writing the signature into `sig_out`; returns false
            /// if this attempt failed.
            pub fn combine_into(
                pk: &PublicKey,
                msg: &[u8],
                ctx: &[u8],
                ws: &[&[u8; W_LEN]],
                resps: &[&[u8; RESP_LEN]],
                sig_out: &mut Signature,
            ) -> bool {
                if ws.len() != 2 || resps.len() != 2 {
                    return false;
                }
                let w_refs: [&[u8]; 2] = [&ws[0][..], &ws[1][..]];
                let r_refs: [&[u8]; 2] = [&resps[0][..], &resps[1][..]];
                sign::combine::<$k, $l, $reps>(PARAMS, pk, msg, ctx, &w_refs, &r_refs, sig_out)
            }

            /// Combine commitments and responses (increasing party order) into
            /// a standard ML-DSA signature, or None if this attempt failed.
            pub fn combine(
                pk: &PublicKey,
                msg: &[u8],
                ctx: &[u8],
                ws: &[&[u8; W_LEN]],
                resps: &[&[u8; RESP_LEN]],
            ) -> Option<Signature> {
                if ws.len() != 2 || resps.len() != 2 {
                    return None;
                }
                let w_refs: [&[u8]; 2] = [&ws[0][..], &ws[1][..]];
                let r_refs: [&[u8]; 2] = [&resps[0][..], &resps[1][..]];
                let mut sig = [0u8; base::SIG_LEN];
                sign::combine::<$k, $l, $reps>(PARAMS, pk, msg, ctx, &w_refs, &r_refs, &mut sig).then_some(sig)
            }

            /// Repair, helper side: the message for party `lost` (secret).
            pub fn repair_help(share: &KeyShare, lost: u8) -> Result<[u8; REPAIR_LEN], Error> {
                let mut out = [0u8; REPAIR_LEN];
                repair::help::<$k, $l>(PARAMS, share, lost, &mut out)?;
                Ok(out)
            }

            /// [`repair_help`] writing the message into `out`.
            pub fn repair_help_into(share: &KeyShare, lost: u8, out: &mut [u8; REPAIR_LEN]) -> Result<(), Error> {
                repair::help::<$k, $l>(PARAMS, share, lost, out)
            }

            /// Repair, lost side: rebuild the share from both helpers'
            /// messages (increasing helper order), checked against `pk`.
            pub fn repair_finish(pk: &PublicKey, lost: u8, msgs: &[&[u8; REPAIR_LEN]; 2], rnd: &[u8; 32]) -> Result<KeyShare, Error> {
                let refs: [&[u8]; 2] = [&msgs[0][..], &msgs[1][..]];
                repair::finish::<$k, $l>(PARAMS, pk, lost, &refs, rnd)
            }
        }
    };
}

#[rustfmt::skip]
threshold_set!(
    /// 2-of-3 threshold ML-DSA-44.
    th_ml_dsa_44, ml_dsa_44, ml_dsa_threshold_fips204::hazmat::ML_DSA_44, 44, 4, 4,
    reps = 3, nu = 3, r = 310060, r_prime = 310138
);
#[rustfmt::skip]
threshold_set!(
    /// 2-of-3 threshold ML-DSA-65.
    th_ml_dsa_65, ml_dsa_65, ml_dsa_threshold_fips204::hazmat::ML_DSA_65, 65, 6, 5,
    reps = 5, nu = 6, r = 540212, r_prime = 540378
);
#[rustfmt::skip]
threshold_set!(
    /// 2-of-3 threshold ML-DSA-87.
    th_ml_dsa_87, ml_dsa_87, ml_dsa_threshold_fips204::hazmat::ML_DSA_87, 87, 8, 7,
    reps = 4, nu = 7, r = 631601, r_prime = 631703
);
