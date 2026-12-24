//! Public key assembly and trusted-dealer key generation.

use ml_dsa_threshold_fips204::hazmat::{compute_tr, pack_simple, power2round, Poly, Shake256};
use ml_dsa_threshold_fips204::Params;
use zeroize::Zeroize;

use crate::rss::{N_PARTIES, SHARES_PER_PARTY, SUBSETS};
use crate::share::{held_masks, public_part_rows, KeyShare};

/// Writes pk = (rho, t1) row by row; `add_row(i, t_i)` is called once per
/// row with the full row of t. Returns tr = H(pk) once the last row is in.
pub(crate) struct PkWriter<'a> {
    pk: &'a mut [u8],
}

impl<'a> PkWriter<'a> {
    pub(crate) fn new(rho: &[u8; 32], pk: &'a mut [u8]) -> Self {
        pk[..32].copy_from_slice(rho);
        Self { pk }
    }

    pub(crate) fn row(&mut self, i: usize, t: &Poly) {
        let mut t1 = Poly::default();
        for (o, &x) in t1.0.iter_mut().zip(t.0.iter()) {
            *o = power2round(x).0;
        }
        pack_simple(&t1, 10, &mut self.pk[32 + 320 * i..32 + 320 * (i + 1)]);
    }

    pub(crate) fn finish(self) -> [u8; 64] {
        compute_tr(self.pk)
    }
}

/// Trusted-dealer key generation (Celi et al., Fig. 5) from a secret seed.
///
/// The derivation follows the authors' implementation: SHAKE256(seed || k ||
/// l) yields rho, then one 32-byte key per party (used here as the hedge
/// key), then one 64-byte seed per sub-secret in [`SUBSETS`] order.
/// Peak stack: L + 3 polynomials.
pub(crate) fn dealer_keygen<const K: usize, const L: usize>(
    p: &Params,
    seed: &[u8; 32],
    pk: &mut [u8],
) -> [KeyShare<K, L>; N_PARTIES] {
    assert!(K == p.k && L == p.l);
    assert_eq!(pk.len(), p.pk_len());
    let mut h = Shake256::new();
    h.absorb(seed);
    h.absorb(&[K as u8, L as u8]);
    let mut rho = [0u8; 32];
    h.squeeze(&mut rho);

    let mut shares: [KeyShare<K, L>; N_PARTIES] = core::array::from_fn(|i| KeyShare {
        id: i as u8,
        rho,
        tr: [0; 64],
        hedge_key: [0; 32],
        masks: held_masks(i as u8),
        seeds: [[0; 64]; SHARES_PER_PARTY],
    });
    for s in shares.iter_mut() {
        h.squeeze(&mut s.hedge_key);
    }

    let mut sub_seeds = [[0u8; 64]; SUBSETS.len()];
    for (sub_seed, &mask) in sub_seeds.iter_mut().zip(SUBSETS.iter()) {
        h.squeeze(sub_seed);
        for s in shares.iter_mut() {
            if let Some(slot) = s.masks.iter().position(|&m| m == mask) {
                s.seeds[slot] = *sub_seed;
            }
        }
    }
    // t = sum of the public parts = A (sum s1_I) + sum s2_I.
    let mut w = PkWriter::new(&rho, pk);
    public_part_rows::<K, L>(
        p,
        &rho,
        &[&sub_seeds[0], &sub_seeds[1], &sub_seeds[2]],
        |i, t| w.row(i, t),
    );
    let tr = w.finish();
    sub_seeds.zeroize();
    for s in shares.iter_mut() {
        s.tr = tr;
    }
    shares
}
