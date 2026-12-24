//! Short replicated secret sharing for (T, N) = (2, 3).
//!
//! One ML-DSA-shaped secret is sampled for every subset of N - T + 1 = 2
//! parties; party i holds the secrets of the subsets that contain i. Any two
//! parties together hold all three, and each signing set splits them with a
//! fixed table (Celi et al., Algorithm 6).

use crate::Error;

/// Number of parties.
pub const N_PARTIES: usize = 3;
/// Signing threshold.
pub const THRESHOLD: usize = 2;
/// Sub-secrets held by each party: C(N - 1, T - 1).
pub const SHARES_PER_PARTY: usize = 2;

/// The subsets of size N - T + 1 as bit masks, in the order their secrets
/// are derived (Gosper's hack starting from 0b011).
pub const SUBSETS: [u8; 3] = [0b011, 0b101, 0b110];

/// Assignment for the signing set {0, 1}: the first signer uses the
/// secrets of {0,1} and {0,2}, the second the secret of {1,2}.
const SHARING: [&[u8]; THRESHOLD] = [&[0b011, 0b101], &[0b110]];

/// Check a signing set and return its members in increasing order.
pub fn members(act: u8) -> Result<[u8; THRESHOLD], Error> {
    if act >> N_PARTIES != 0 || act.count_ones() as usize != THRESHOLD {
        return Err(Error::InvalidSigningSet);
    }
    let mut out = [0u8; THRESHOLD];
    let mut n = 0;
    for i in 0..N_PARTIES as u8 {
        if act & (1 << i) != 0 {
            out[n] = i;
            n += 1;
        }
    }
    Ok(out)
}

/// Subset masks whose secrets party `id` adds up when signing with `act`.
/// Returns the masks and how many of them are used.
pub fn assigned(act: u8, id: u8) -> Result<([u8; SHARES_PER_PARTY], usize), Error> {
    let m = members(act)?;
    let pos = m
        .iter()
        .position(|&x| x == id)
        .ok_or(Error::NotInSigningSet)?;

    // perm maps the canonical index to the real party: signers first, then
    // the others, each in increasing order.
    let mut perm = [0u8; N_PARTIES];
    let (mut i1, mut i2) = (0, THRESHOLD);
    for j in 0..N_PARTIES as u8 {
        if act & (1 << j) != 0 {
            perm[i1] = j;
            i1 += 1;
        } else {
            perm[i2] = j;
            i2 += 1;
        }
    }

    let mut out = [0u8; SHARES_PER_PARTY];
    for (k, &u) in SHARING[pos].iter().enumerate() {
        let mut mapped = 0u8;
        for (i, &p) in perm.iter().enumerate() {
            if u & (1 << i) != 0 {
                mapped |= 1 << p;
            }
        }
        out[k] = mapped;
    }
    Ok((out, SHARING[pos].len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_signing_set_covers_all_secrets_once() {
        for act in [0b011u8, 0b101, 0b110] {
            let mut seen = 0u8;
            for id in members(act).unwrap() {
                let (masks, n) = assigned(act, id).unwrap();
                for &m in &masks[..n] {
                    assert!(m & (1 << id) != 0, "party {id} does not hold {m:03b}");
                    let bit = 1 << SUBSETS.iter().position(|&s| s == m).unwrap();
                    assert_eq!(seen & bit, 0, "secret {m:03b} used twice");
                    seen |= bit;
                }
            }
            assert_eq!(seen, 0b111, "act {act:03b}");
        }
    }

    #[test]
    fn rejects_bad_sets() {
        assert_eq!(members(0b111), Err(Error::InvalidSigningSet));
        assert_eq!(members(0b001), Err(Error::InvalidSigningSet));
        assert_eq!(members(0b1001), Err(Error::InvalidSigningSet));
        assert_eq!(assigned(0b011, 2), Err(Error::NotInSigningSet));
    }
}
