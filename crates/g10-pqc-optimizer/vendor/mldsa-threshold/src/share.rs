//! Key shares: storage format and the polynomials derived from them.
//!
//! A share stores the 64-byte seeds of its two sub-secrets, not the
//! polynomials: 263 bytes in total for every ML-DSA level, which fits a
//! secure element. The sub-secrets are re-expanded when signing.

use ml_dsa_threshold_fips204::hazmat::{rej_bounded_poly, rej_ntt_poly, wipe, Poly};
use ml_dsa_threshold_fips204::Params;
use zeroize::Zeroize;

use crate::rss::{N_PARTIES, SHARES_PER_PARTY, SUBSETS, THRESHOLD};
use crate::Error;

/// Format version of [`KeyShare::to_bytes`].
pub const SHARE_VERSION: u8 = 1;
/// Encoded size of a key share.
pub const SHARE_BYTES: usize = 5 + 32 + 64 + 32 + SHARES_PER_PARTY * 65;

/// One party's key share. `K`, `L` tie it to an ML-DSA level.
pub struct KeyShare<const K: usize, const L: usize> {
    pub(crate) id: u8,
    pub(crate) rho: [u8; 32],
    pub(crate) tr: [u8; 64],
    /// Private key that hedges the round-1 randomness.
    pub(crate) hedge_key: [u8; 32],
    pub(crate) masks: [u8; SHARES_PER_PARTY],
    pub(crate) seeds: [[u8; 64]; SHARES_PER_PARTY],
}

impl<const K: usize, const L: usize> Drop for KeyShare<K, L> {
    fn drop(&mut self) {
        self.hedge_key.zeroize();
        self.seeds.zeroize();
    }
}

/// The subsets party `id` holds, in [`SUBSETS`] order.
pub(crate) fn held_masks(id: u8) -> [u8; SHARES_PER_PARTY] {
    let mut out = [0u8; SHARES_PER_PARTY];
    let mut n = 0;
    for &m in SUBSETS.iter() {
        if m & (1 << id) != 0 {
            out[n] = m;
            n += 1;
        }
    }
    out
}

/// Polynomial `idx` of a sub-secret: s1[idx] for idx < l, s2[idx - l] after.
pub(crate) fn subsecret_poly(p: &Params, seed: &[u8; 64], idx: usize) -> Poly {
    rej_bounded_poly(seed, idx as u16, p.eta)
}

/// Row i of A * v_hat in the normal domain, regenerating A from rho.
pub(crate) fn matrix_row<const L: usize>(rho: &[u8; 32], i: usize, v_hat: &[Poly; L]) -> Poly {
    let mut row = Poly::default();
    for (j, v) in v_hat.iter().enumerate() {
        row.mul_acc(&rej_ntt_poly(rho, j as u8, i as u8), v);
    }
    row.invntt_tomont();
    row
}

/// The public part t_I = A s1_I + s2_I of one or more sub-secrets (summed),
/// handed to `row` one row at a time. Peak stack: L + 3 polynomials.
#[inline(never)]
pub(crate) fn public_part_rows<const K: usize, const L: usize>(
    p: &Params,
    rho: &[u8; 32],
    seeds: &[&[u8; 64]],
    mut row: impl FnMut(usize, &Poly),
) {
    let mut s1_hat = [Poly::default(); L];
    for (j, s) in s1_hat.iter_mut().enumerate() {
        for seed in seeds {
            let mut part = subsecret_poly(p, seed, j);
            s.add_assign(&part);
            part.zeroize();
        }
        s.ntt();
    }
    for i in 0..K {
        let mut t = matrix_row::<L>(rho, i, &s1_hat);
        for seed in seeds {
            let mut e = subsecret_poly(p, seed, L + i);
            t.add_assign(&e);
            e.zeroize();
        }
        row(i, &t);
        t.zeroize();
    }
    wipe(&mut s1_hat);
}

impl<const K: usize, const L: usize> KeyShare<K, L> {
    /// Party index, 0, 1 or 2.
    pub fn id(&self) -> u8 {
        self.id
    }

    /// H(pk): identifies the public key this share belongs to.
    pub fn public_key_hash(&self) -> &[u8; 64] {
        &self.tr
    }

    pub(crate) fn seed_for(&self, mask: u8) -> Option<&[u8; 64]> {
        self.masks
            .iter()
            .position(|&m| m == mask)
            .map(|i| &self.seeds[i])
    }

    /// Serialize. `level` is 44, 65 or 87 and is checked on decoding.
    /// The output is secret.
    pub fn to_bytes(&self, level: u8) -> [u8; SHARE_BYTES] {
        let mut out = [0u8; SHARE_BYTES];
        out[0] = SHARE_VERSION;
        out[1] = level;
        out[2] = N_PARTIES as u8;
        out[3] = THRESHOLD as u8;
        out[4] = self.id;
        out[5..37].copy_from_slice(&self.rho);
        out[37..101].copy_from_slice(&self.tr);
        out[101..133].copy_from_slice(&self.hedge_key);
        let mut off = 133;
        for (m, s) in self.masks.iter().zip(self.seeds.iter()) {
            out[off] = *m;
            out[off + 1..off + 65].copy_from_slice(s);
            off += 65;
        }
        out
    }

    /// Parse and validate a share written by [`KeyShare::to_bytes`].
    pub fn from_bytes(level: u8, b: &[u8]) -> Result<Self, Error> {
        if b.len() != SHARE_BYTES
            || b[0] != SHARE_VERSION
            || b[1] != level
            || b[2] as usize != N_PARTIES
            || b[3] as usize != THRESHOLD
            || b[4] as usize >= N_PARTIES
        {
            return Err(Error::InvalidEncoding);
        }
        let id = b[4];
        let expected = held_masks(id);
        let mut share = KeyShare {
            id,
            rho: b[5..37].try_into().unwrap(),
            tr: b[37..101].try_into().unwrap(),
            hedge_key: b[101..133].try_into().unwrap(),
            masks: [0; SHARES_PER_PARTY],
            seeds: [[0; 64]; SHARES_PER_PARTY],
        };
        let mut off = 133;
        for (i, &want) in expected.iter().enumerate() {
            if b[off] != want {
                return Err(Error::InvalidEncoding);
            }
            share.masks[i] = b[off];
            share.seeds[i].copy_from_slice(&b[off + 1..off + 65]);
            off += 65;
        }
        Ok(share)
    }
}
