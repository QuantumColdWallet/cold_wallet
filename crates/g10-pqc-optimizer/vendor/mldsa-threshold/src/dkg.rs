//! Distributed key generation for 2-of-3, without a trusted dealer.
//!
//! Each of the three sub-secrets s_I (I = {0,1}, {0,2}, {1,2}) is sampled by
//! one member of I and sent privately to the other member, so every party
//! samples exactly one and receives exactly one:
//!
//! | sub-secret | sampled by | received by |
//! |---|---|---|
//! | {0,1} | 0 | 1 |
//! | {1,2} | 1 | 2 |
//! | {0,2} | 2 | 0 |
//!
//! Four broadcast rounds (messages in increasing party order):
//!
//! 1. commit: H(id || rho_i || H(seed)) - fixes rho_i and the seed before
//!    anything is revealed, so nobody can choose theirs after seeing others'.
//! 2. reveal rho_i and H(seed) (broadcast); send the seed itself to the
//!    other member of the subset (private, authenticated, encrypted channel:
//!    the caller's transport provides it).
//! 3. rho = H(rho_0 || rho_1 || rho_2); each party publishes t_I = A s1_I +
//!    s2_I for both sub-secrets it holds.
//! 4. every t_I is published by its two holders; they must agree. Everyone
//!    computes pk from sum t_I and broadcasts H(pk); all three must match.
//!
//! Why this is sound (static corruption of one party):
//! - Exactly one sub-secret is held by the two honest parties only, and it
//!   is sampled by an honest party; the adversary sees it only through its
//!   public part t_I, an MLWE sample. The public key is that sample plus
//!   values the adversary already knows, so it is pseudorandom under MLWE as
//!   in the dealer setting (publishing full t rather than t1 corresponds to
//!   making t0 public, which ML-DSA's security does not rely on hiding).
//! - A sub-secret is always derived from a seed by the ML-DSA ExpandS, so
//!   it is short whoever chose the seed; its receiver re-derives it and
//!   checks it against the round-1 commitment.
//! - Each t_I is computed by at least one honest holder, and a mismatch
//!   between the two holders aborts, so the adversary cannot shift the key.
//! - rho is fixed by a commit-then-reveal, so no party can bias A.
//!
//! A corrupted party can always make the protocol abort; it cannot make the
//! honest parties accept different keys (round 4) or a key it controls.

use ml_dsa_threshold_fips204::hazmat::{pack_simple, shake256, Poly};
use ml_dsa_threshold_fips204::Params;
use zeroize::Zeroize;

use crate::keygen::PkWriter;
use crate::rss::{N_PARTIES, SHARES_PER_PARTY, SUBSETS};
use crate::share::{held_masks, public_part_rows, KeyShare};
use crate::sign::{add_unpacked_q, POLY_Q_BYTES};
use crate::Error;

/// Round-2 broadcast: rho_i || H(seed).
pub const DKG_R2_BYTES: usize = 64;

/// The sub-secret party `id` samples.
pub(crate) fn sampled_mask(id: u8) -> u8 {
    [0b011, 0b110, 0b101][id as usize]
}

/// The party that samples sub-secret `mask`.
fn sampler_of(mask: u8) -> u8 {
    (0..N_PARTIES as u8)
        .find(|&i| sampled_mask(i) == mask)
        .unwrap()
}

/// The sub-secret party `id` receives from another party.
pub(crate) fn received_mask(id: u8) -> u8 {
    held_masks(id)
        .into_iter()
        .find(|&m| sampler_of(m) != id)
        .unwrap()
}

/// The party that must receive this party's seed, or None for an invalid id.
pub fn seed_recipient(id: u8) -> Option<u8> {
    if id as usize >= N_PARTIES {
        return None;
    }
    let m = sampled_mask(id);
    (0..N_PARTIES as u8).find(|&j| j != id && m & (1 << j) != 0)
}

/// The party this party receives a seed from in round 2, or None for an
/// invalid id.
pub fn seed_sender(id: u8) -> Option<u8> {
    if id as usize >= N_PARTIES {
        return None;
    }
    Some(sampler_of(received_mask(id)))
}

fn seed_hash(mask: u8, seed: &[u8; 64]) -> [u8; 32] {
    let mut h = [0u8; 32];
    shake256(&[b"ml-dsa-threshold/v1/dkg/seed", &[mask], seed], &mut h);
    h
}

fn commitment(id: u8, rho_i: &[u8; 32], sh: &[u8; 32]) -> [u8; 32] {
    let mut h = [0u8; 32];
    shake256(&[b"ml-dsa-threshold/v1/dkg/cmt", &[id], rho_i, sh], &mut h);
    h
}

fn confirmation(pk: &[u8]) -> [u8; 32] {
    let mut h = [0u8; 32];
    shake256(&[b"ml-dsa-threshold/v1/dkg/confirm", pk], &mut h);
    h
}

/// After round 1.
pub struct DkgState1 {
    id: u8,
    rho_i: [u8; 32],
    seed: [u8; 64],
    hedge_key: [u8; 32],
    cmt: [u8; 32],
}

/// After round 2.
pub struct DkgState2 {
    s1: DkgState1,
    cmts: [[u8; 32]; N_PARTIES],
}

/// After round 3.
pub struct DkgState3<const K: usize, const L: usize> {
    id: u8,
    rho: [u8; 32],
    hedge_key: [u8; 32],
    seeds: [[u8; 64]; SHARES_PER_PARTY],
}

/// After round 4: the key is known, waiting for the confirmations.
pub struct DkgState4<const K: usize, const L: usize> {
    share: KeyShare<K, L>,
    confirm: [u8; 32],
}

impl Drop for DkgState1 {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.hedge_key.zeroize();
    }
}

impl<const K: usize, const L: usize> Drop for DkgState3<K, L> {
    fn drop(&mut self) {
        self.seeds.zeroize();
        self.hedge_key.zeroize();
    }
}

/// Round 1. `rnd` must be 64 fresh random bytes. Returns the commitment to
/// broadcast.
pub fn round1(id: u8, rnd: &[u8; 64]) -> Result<([u8; 32], DkgState1), Error> {
    if id as usize >= N_PARTIES {
        return Err(Error::NotInSigningSet);
    }
    let mut buf = [0u8; 128];
    shake256(&[b"ml-dsa-threshold/v1/dkg/r1", &[id], rnd], &mut buf);
    let mut st = DkgState1 {
        id,
        rho_i: buf[..32].try_into().unwrap(),
        seed: buf[32..96].try_into().unwrap(),
        hedge_key: buf[96..].try_into().unwrap(),
        cmt: [0; 32],
    };
    buf.zeroize();
    st.cmt = commitment(id, &st.rho_i, &seed_hash(sampled_mask(id), &st.seed));
    Ok((st.cmt, st))
}

impl DkgState1 {
    /// Round 2, after receiving all three commitments. Returns the broadcast
    /// (rho_i || H(seed)) and the seed to send privately to
    /// [`seed_recipient`]`(id)`.
    pub fn round2(
        self,
        cmts: &[[u8; 32]; N_PARTIES],
    ) -> Result<([u8; DKG_R2_BYTES], [u8; 64], DkgState2), Error> {
        if cmts[self.id as usize] != self.cmt {
            return Err(Error::DkgCommitmentMismatch { party: self.id });
        }
        let mut out = [0u8; DKG_R2_BYTES];
        out[..32].copy_from_slice(&self.rho_i);
        out[32..].copy_from_slice(&seed_hash(sampled_mask(self.id), &self.seed));
        let seed = self.seed;
        Ok((
            out,
            seed,
            DkgState2 {
                s1: self,
                cmts: *cmts,
            },
        ))
    }
}

impl DkgState2 {
    /// Round 3, after receiving every round-2 broadcast and the private seed
    /// from the party that sampled the sub-secret this party receives. Writes this party's two public
    /// parts (2 * K polynomials, 23 bits each) to broadcast.
    pub fn round3<const K: usize, const L: usize>(
        self,
        p: &Params,
        r2: &[[u8; DKG_R2_BYTES]; N_PARTIES],
        received_seed: &[u8; 64],
        t_out: &mut [u8],
    ) -> Result<DkgState3<K, L>, Error> {
        assert!(K == p.k && L == p.l);
        assert_eq!(t_out.len(), SHARES_PER_PARTY * K * POLY_Q_BYTES);
        let id = self.s1.id;
        for (j, (msg, cmt)) in r2.iter().zip(self.cmts.iter()).enumerate() {
            let rho_j: [u8; 32] = msg[..32].try_into().unwrap();
            let sh_j: [u8; 32] = msg[32..].try_into().unwrap();
            if commitment(j as u8, &rho_j, &sh_j) != *cmt {
                return Err(Error::DkgCommitmentMismatch { party: j as u8 });
            }
        }
        let rmask = received_mask(id);
        let from = sampler_of(rmask);
        if seed_hash(rmask, received_seed)[..] != r2[from as usize][32..] {
            return Err(Error::DkgSeedMismatch { party: from });
        }

        let mut rho = [0u8; 32];
        shake256(
            &[
                b"ml-dsa-threshold/v1/dkg/rho",
                &r2[0][..32],
                &r2[1][..32],
                &r2[2][..32],
            ],
            &mut rho,
        );

        let masks = held_masks(id);
        let mut seeds = [[0u8; 64]; SHARES_PER_PARTY];
        for (slot, &m) in masks.iter().enumerate() {
            seeds[slot] = if m == rmask {
                *received_seed
            } else {
                self.s1.seed
            };
            public_part_rows::<K, L>(p, &rho, &[&seeds[slot]], |i, ti| {
                let off = (slot * K + i) * POLY_Q_BYTES;
                pack_simple(ti, 23, &mut t_out[off..off + POLY_Q_BYTES]);
            });
        }
        Ok(DkgState3 {
            id,
            rho,
            hedge_key: self.s1.hedge_key,
            seeds,
        })
    }
}

impl<const K: usize, const L: usize> DkgState3<K, L> {
    /// Round 4, after receiving every party's public parts. Each sub-secret's
    /// public part comes from both its holders and must be identical.
    /// Writes the public key and returns the confirmation to broadcast.
    pub fn round4(
        self,
        p: &Params,
        t_all: &[&[u8]; N_PARTIES],
        pk: &mut [u8],
    ) -> Result<([u8; 32], DkgState4<K, L>), Error> {
        assert_eq!(pk.len(), p.pk_len());
        let part_len = K * POLY_Q_BYTES;
        if t_all.iter().any(|t| t.len() != SHARES_PER_PARTY * part_len) {
            return Err(Error::WrongLength);
        }
        // Each sub-secret's part: where its first holder put it, after
        // checking that the second holder sent the same bytes.
        let mut first = [&[] as &[u8]; SUBSETS.len()];
        for (sub, &mask) in SUBSETS.iter().enumerate() {
            let mut copies: [&[u8]; 2] = [&[], &[]];
            let mut n = 0;
            for j in 0..N_PARTIES as u8 {
                if mask & (1 << j) != 0 {
                    let slot = held_masks(j).iter().position(|&m| m == mask).unwrap();
                    copies[n] = &t_all[j as usize][slot * part_len..(slot + 1) * part_len];
                    n += 1;
                }
            }
            if copies[0] != copies[1] {
                return Err(Error::InconsistentPublicPart { subset: mask });
            }
            first[sub] = copies[0];
        }
        // t = sum of the parts, one row at a time.
        let mut w = PkWriter::new(&self.rho, pk);
        for i in 0..K {
            let mut t = Poly::default();
            for part in first.iter() {
                add_unpacked_q(&mut t, &part[i * POLY_Q_BYTES..(i + 1) * POLY_Q_BYTES])?;
            }
            w.row(i, &t);
        }
        let tr = w.finish();
        let share = KeyShare {
            id: self.id,
            rho: self.rho,
            tr,
            hedge_key: self.hedge_key,
            masks: held_masks(self.id),
            seeds: self.seeds,
        };
        let confirm = confirmation(pk);
        Ok((confirm, DkgState4 { share, confirm }))
    }
}

impl<const K: usize, const L: usize> DkgState4<K, L> {
    /// Finish once all three confirmations are in: they must all equal ours.
    pub fn finish(self, confirms: &[[u8; 32]; N_PARTIES]) -> Result<KeyShare<K, L>, Error> {
        for (j, c) in confirms.iter().enumerate() {
            if *c != self.confirm {
                return Err(Error::DkgConfirmMismatch { party: j as u8 });
            }
        }
        Ok(self.share)
    }
}
