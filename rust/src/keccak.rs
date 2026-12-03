//! Keccak-f[1600] and the SHAKE128/SHAKE256 XOFs (FIPS 202), written out by hand.
//!
//! ML-DSA calls SHAKE thousands of times per signature, so this is the hot path. It's the
//! plain 24-round permutation over 25 lanes; no SIMD.

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

// Rotation offsets and lane order for the combined rho+pi step.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho + pi
        let mut last = a[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = a[j];
            a[j] = last.rotate_left(RHO[i]);
            last = tmp;
        }
        // chi
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // iota
        a[0] ^= rc;
    }
}

/// A SHAKE instance: absorb with `update`, then `finalize` once and `squeeze` as much as needed.
#[derive(Clone)]
pub struct Shake {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    squeezing: bool,
}

impl Shake {
    pub fn shake128() -> Self {
        Self::new(168)
    }

    pub fn shake256() -> Self {
        Self::new(136)
    }

    fn new(rate: usize) -> Self {
        Self {
            state: [0; 25],
            rate,
            pos: 0,
            squeezing: false,
        }
    }

    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    fn get_byte(&self, i: usize) -> u8 {
        (self.state[i / 8] >> (8 * (i % 8))) as u8
    }

    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        debug_assert!(!self.squeezing, "update after finalize");
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
        self
    }

    pub fn finalize(&mut self) -> &mut Self {
        // SHAKE domain separation (1111) then pad10*1.
        self.xor_byte(self.pos, 0x1f);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
        self
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        debug_assert!(self.squeezing, "squeeze before finalize");
        for o in out {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *o = self.get_byte(self.pos);
            self.pos += 1;
        }
    }
}

/// One-shot SHAKE256 over the concatenation of `parts`.
pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake::shake256();
    for p in parts {
        h.update(p);
    }
    h.finalize().squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc::string::String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    #[test]
    fn empty_input() {
        // FIPS 202 / NIST CAVP values for the empty message.
        let mut out = [0u8; 32];
        Shake::shake128().finalize().squeeze(&mut out);
        assert_eq!(
            hex(&out),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        let mut out = [0u8; 64];
        shake256(&[], &mut out);
        assert_eq!(
            hex(&out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );
    }

    #[test]
    fn multi_block_absorb_and_squeeze() {
        // Squeezing in pieces must equal squeezing at once, across block boundaries.
        let data = [0xa3u8; 200];
        let mut whole = [0u8; 500];
        shake256(&[&data], &mut whole);
        let mut h = Shake::shake256();
        h.update(&data[..1])
            .update(&data[1..137])
            .update(&data[137..])
            .finalize();
        let mut pieces = [0u8; 500];
        for chunk in pieces.chunks_mut(7) {
            h.squeeze(chunk);
        }
        assert_eq!(whole, pieces);
        assert_eq!(hex(&whole[..16]), "cd8a920ed141aa0407a22d59288652e9");
    }
}
