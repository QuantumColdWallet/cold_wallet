//! Rebuilding a lost key share from the other two parties.
//!
//! Party x holds the sub-secrets {x,a} and {x,b}; party a also holds {x,a}
//! and party b also holds {x,b}. So the two remaining parties can give x
//! back exactly what it had, and the public key does not change.
//!
//! Each helper sends x (over a private, authenticated channel - the message
//! contains a secret seed):
//! - the seed of the sub-secret it shares with x, and
//! - the public part t of the sub-secret held by the two helpers.
//!
//! x then recomputes all three public parts and checks that they give
//! exactly the public key it expects (which it must know from a trusted
//! source, e.g. the wallet's recorded key). A wrong seed changes the public
//! key except with negligible probability, so a helper that lies is caught;
//! the two helpers must also agree on the third public part.
//!
//! Note: this restores the old share. If the lost device may be in someone
//! else's hands, that copy remains one of the two shares needed to sign.

use ml_dsa_threshold_fips204::hazmat::{pack_simple, shake256, Poly};
use ml_dsa_threshold_fips204::Params;
use zeroize::{Zeroize, Zeroizing};

use crate::keygen::PkWriter;
use crate::rss::{N_PARTIES, SHARES_PER_PARTY, SUBSETS};
use crate::share::{held_masks, public_part_rows, KeyShare};
use crate::sign::{add_unpacked_q, POLY_Q_BYTES};
use crate::Error;

/// Size of one helper's repair message for a level with `k` rows.
pub const fn repair_msg_bytes(k: usize) -> usize {
    2 + 64 + k * POLY_Q_BYTES
}

/// Helper side: build the repair message for party `lost`. The output
/// contains a secret seed.
pub fn help<const K: usize, const L: usize>(
    p: &Params,
    share: &KeyShare<K, L>,
    lost: u8,
    out: &mut [u8],
) -> Result<(), Error> {
    assert_eq!(out.len(), repair_msg_bytes(K));
    if lost as usize >= N_PARTIES || lost == share.id {
        return Err(Error::InvalidSigningSet);
    }
    let shared = (1u8 << lost) | (1u8 << share.id);
    let other = SUBSETS
        .iter()
        .copied()
        .find(|&m| m & (1 << lost) == 0)
        .unwrap();
    let seed = share.seed_for(shared).ok_or(Error::InvalidEncoding)?;
    let other_seed = share.seed_for(other).ok_or(Error::InvalidEncoding)?;
    out[0] = share.id;
    out[1] = lost;
    out[2..66].copy_from_slice(seed);
    public_part_rows::<K, L>(p, &share.rho, &[other_seed], |i, ti| {
        let off = 66 + i * POLY_Q_BYTES;
        pack_simple(ti, 23, &mut out[off..off + POLY_Q_BYTES]);
    });
    Ok(())
}

/// Lost side: rebuild the share of party `lost` from the two helpers'
/// messages (in increasing helper order), checking the result against `pk`.
/// `rnd` (32 fresh random bytes) seeds a new hedge key.
pub fn finish<const K: usize, const L: usize>(
    p: &Params,
    pk: &[u8],
    lost: u8,
    msgs: &[&[u8]; 2],
    rnd: &[u8; 32],
) -> Result<KeyShare<K, L>, Error> {
    assert!(K == p.k && L == p.l);
    if pk.len() != p.pk_len() || lost as usize >= N_PARTIES {
        return Err(Error::WrongLength);
    }
    let helpers: [u8; 2] = {
        let mut h = [0u8; 2];
        let mut n = 0;
        for j in 0..N_PARTIES as u8 {
            if j != lost {
                h[n] = j;
                n += 1;
            }
        }
        h
    };
    for (m, &h) in msgs.iter().zip(helpers.iter()) {
        if m.len() != repair_msg_bytes(K) {
            return Err(Error::WrongLength);
        }
        if m[0] != h || m[1] != lost {
            return Err(Error::RepairMismatch { party: h });
        }
    }
    // Both helpers must report the same public part for their own subset.
    if msgs[0][66..] != msgs[1][66..] {
        return Err(Error::InconsistentPublicPart {
            subset: (1 << helpers[0]) | (1 << helpers[1]),
        });
    }

    let rho: [u8; 32] = pk[..32].try_into().unwrap();
    let masks = held_masks(lost);
    // Secret seeds: wiped on every return path, including the early errors.
    let mut seeds = Zeroizing::new([[0u8; 64]; SHARES_PER_PARTY]);
    for &mask in SUBSETS.iter() {
        if mask & (1 << lost) != 0 {
            let helper = (mask & !(1 << lost)).trailing_zeros() as usize;
            let k = helpers.iter().position(|&h| h as usize == helper).unwrap();
            let slot = masks.iter().position(|&m| m == mask).unwrap();
            seeds[slot].copy_from_slice(&msgs[k][2..66]);
        }
    }
    // The helpers' own part: check every coefficient before using it.
    let third = &msgs[0][66..];
    for i in 0..K {
        let mut scratch = Poly::default();
        add_unpacked_q(
            &mut scratch,
            &third[i * POLY_Q_BYTES..(i + 1) * POLY_Q_BYTES],
        )?;
    }
    // t = our two parts (from the seeds) + the helpers' part, row by row.
    let mut pk2 = [0u8; 32 + 320 * 8];
    let pk2 = &mut pk2[..pk.len()];
    let mut w = PkWriter::new(&rho, pk2);
    public_part_rows::<K, L>(p, &rho, &[&seeds[0], &seeds[1]], |i, ti| {
        let mut t = *ti;
        // Checked above, cannot fail.
        let _ = add_unpacked_q(&mut t, &third[i * POLY_Q_BYTES..(i + 1) * POLY_Q_BYTES]);
        w.row(i, &t);
        t.zeroize();
    });
    let tr = w.finish();
    if pk2 != pk {
        return Err(Error::RepairDoesNotMatchKey);
    }
    let mut hedge_key = [0u8; 32];
    shake256(
        &[b"ml-dsa-threshold/v1/hedge", &[lost], rnd],
        &mut hedge_key,
    );
    Ok(KeyShare {
        id: lost,
        rho,
        tr,
        hedge_key,
        masks,
        seeds: *seeds,
    })
}
