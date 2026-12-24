//! Bit packing of polynomials (FIPS 204, Section 7.1 - 7.2).
//!
//! Coefficients are written least-significant bit first, one after another,
//! which is what SimpleBitPack / BitPack specify.

use crate::poly::{caddq, centered, Poly, N};

/// Pack 256 values, each < 2^bits, into 32 * bits bytes.
fn pack_values(vals: impl Iterator<Item = u32>, bits: usize, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * bits);
    let mut acc: u64 = 0;
    let mut nacc = 0usize;
    let mut o = 0usize;
    for v in vals {
        acc |= (v as u64) << nacc;
        nacc += bits;
        while nacc >= 8 {
            out[o] = acc as u8;
            o += 1;
            acc >>= 8;
            nacc -= 8;
        }
    }
    debug_assert_eq!(o, out.len());
}

/// Unpack 256 values of `bits` bits each.
fn unpack_values(inp: &[u8], bits: usize, mut f: impl FnMut(usize, u32)) {
    debug_assert_eq!(inp.len(), 32 * bits);
    let mask = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut nacc = 0usize;
    let mut bytes = inp.iter();
    for i in 0..N {
        while nacc < bits {
            // A short input reads as zeros instead of panicking; every caller
            // in this crate passes the exact length.
            acc |= (bytes.next().copied().unwrap_or(0) as u64) << nacc;
            nacc += 8;
        }
        f(i, (acc & mask) as u32);
        acc >>= bits;
        nacc -= bits;
    }
}

/// SimpleBitPack: canonical coefficients already < 2^bits.
pub fn pack_simple(p: &Poly, bits: usize, out: &mut [u8]) {
    pack_values(p.0.iter().map(|&x| x as u32), bits, out);
}

/// SimpleBitUnpack: inverse of [`pack_simple`].
pub fn unpack_simple(inp: &[u8], bits: usize) -> Poly {
    let mut p = Poly::default();
    unpack_values(inp, bits, |i, v| p.0[i] = v as i32);
    p
}

/// BitPack(w, a, b) for a canonical polynomial whose centered coefficients lie
/// in [-a, b]: stores b - w.
pub fn pack_signed(p: &Poly, b: i32, bits: usize, out: &mut [u8]) {
    pack_values(p.0.iter().map(|&x| (b - centered(x)) as u32), bits, out);
}

/// BitUnpack: coefficient = b - stored value, returned canonical.
pub fn unpack_signed(inp: &[u8], b: i32, bits: usize) -> Poly {
    let mut p = Poly::default();
    unpack_values(inp, bits, |i, v| p.0[i] = caddq(b - v as i32));
    p
}

/// HintBitPack into omega + k bytes.
pub fn pack_hint(h: &[Poly], omega: usize, out: &mut [u8]) {
    let k = h.len();
    debug_assert_eq!(out.len(), omega + k);
    out.fill(0);
    let mut index = 0usize;
    for (i, hp) in h.iter().enumerate() {
        for (j, &bit) in hp.0.iter().enumerate() {
            if bit != 0 {
                out[index] = j as u8;
                index += 1;
            }
        }
        out[omega + i] = index as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_roundtrip() {
        for bits in [4usize, 6, 10] {
            let mut p = Poly::default();
            for (i, c) in p.0.iter_mut().enumerate() {
                *c = ((i * 37 + 11) % (1 << bits)) as i32;
            }
            let mut buf = [0u8; 320];
            pack_simple(&p, bits, &mut buf[..32 * bits]);
            assert_eq!(unpack_simple(&buf[..32 * bits], bits).0, p.0);
        }
    }

    #[test]
    fn signed_roundtrip() {
        let b = 1 << 19;
        let mut p = Poly::default();
        for (i, c) in p.0.iter_mut().enumerate() {
            *c = caddq((i as i32 * 4099) % (2 * b) - b + 1);
        }
        let mut buf = [0u8; 640];
        pack_signed(&p, b, 20, &mut buf);
        assert_eq!(unpack_signed(&buf, b, 20).0, p.0);
    }
}
