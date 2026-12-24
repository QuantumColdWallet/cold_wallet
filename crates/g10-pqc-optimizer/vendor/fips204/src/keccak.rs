//! Keccak-f\[1600\] and the SHAKE128 / SHAKE256 extendable-output functions
//! (FIPS 202), written for `no_std` with no dependencies.

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The Keccak-f[1600] permutation.
pub(crate) fn keccak_f1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for rc in RC.iter() {
        // theta
        for x in 0..5 {
            bc[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let t = bc[(x + 4) % 5] ^ bc[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[y + x] ^= t;
            }
        }
        // rho and pi
        let mut t = st[1];
        for i in 0..24 {
            let j = PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(ROTC[i]);
            t = tmp;
        }
        // chi
        for y in (0..25).step_by(5) {
            bc.copy_from_slice(&st[y..y + 5]);
            for x in 0..5 {
                st[y + x] ^= (!bc[(x + 1) % 5]) & bc[(x + 2) % 5];
            }
        }
        // iota
        st[0] ^= rc;
    }
}

/// A SHAKE sponge. `RATE` is 168 for SHAKE128 and 136 for SHAKE256.
#[derive(Clone)]
pub struct Shake<const RATE: usize> {
    st: [u64; 25],
    pos: usize,
    squeezing: bool,
}

/// SHAKE128 (FIPS 202).
pub type Shake128 = Shake<168>;
/// SHAKE256 (FIPS 202).
pub type Shake256 = Shake<136>;

impl<const RATE: usize> Default for Shake<RATE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const RATE: usize> Shake<RATE> {
    /// A fresh sponge in the absorbing phase.
    pub const fn new() -> Self {
        Self {
            st: [0; 25],
            pos: 0,
            squeezing: false,
        }
    }

    #[inline(always)]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.st[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    #[inline(always)]
    fn get_byte(&self, i: usize) -> u8 {
        (self.st[i / 8] >> (8 * (i % 8))) as u8
    }

    /// Absorb more input. Panics if called after the first squeeze.
    pub fn absorb(&mut self, data: &[u8]) {
        assert!(!self.squeezing, "absorb after squeeze");
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == RATE {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        self.xor_byte(self.pos, 0x1F);
        self.xor_byte(RATE - 1, 0x80);
        keccak_f1600(&mut self.st);
        self.pos = 0;
        self.squeezing = true;
    }

    /// Squeeze output; the first call ends the absorbing phase.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        for o in out.iter_mut() {
            if self.pos == RATE {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            *o = self.get_byte(self.pos);
            self.pos += 1;
        }
    }
}

impl<const RATE: usize> Drop for Shake<RATE> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.st);
    }
}

/// One-shot SHAKE256 over several input parts.
pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for p in parts {
        h.absorb(p);
    }
    h.squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc_free_hex::Hex<'_> {
        alloc_free_hex::Hex(b)
    }

    mod alloc_free_hex {
        pub struct Hex<'a>(pub &'a [u8]);
        impl core::fmt::Display for Hex<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                for b in self.0 {
                    write!(f, "{:02x}", b)?;
                }
                Ok(())
            }
        }
    }

    extern crate std;
    use std::format;

    #[test]
    fn shake128_empty() {
        let mut out = [0u8; 32];
        Shake128::new().squeeze(&mut out);
        assert_eq!(
            format!("{}", hex(&out)),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
    }

    #[test]
    fn shake256_empty() {
        let mut out = [0u8; 32];
        Shake256::new().squeeze(&mut out);
        assert_eq!(
            format!("{}", hex(&out)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn split_absorb_and_squeeze_match_one_shot() {
        let data: [u8; 500] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let mut a = [0u8; 400];
        let mut h = Shake256::new();
        h.absorb(&data);
        h.squeeze(&mut a);

        let mut b = [0u8; 400];
        let mut h = Shake256::new();
        for chunk in data.chunks(37) {
            h.absorb(chunk);
        }
        for chunk in b.chunks_mut(41) {
            h.squeeze(chunk);
        }
        assert_eq!(a, b);
    }
}
