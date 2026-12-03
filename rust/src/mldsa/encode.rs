//! Bit packing (FIPS 204 §7.1-7.2).

use super::params::N;
use super::poly::Poly;
use alloc::vec::Vec;

/// Append 256 values of `bits` bits each, little-endian bit order.
pub fn pack(out: &mut Vec<u8>, vals: impl Iterator<Item = u32>, bits: u32) {
    let mut acc: u64 = 0;
    let mut n = 0;
    for v in vals {
        acc |= (v as u64) << n;
        n += bits;
        while n >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            n -= 8;
        }
    }
    debug_assert_eq!(n, 0);
}

/// Read 256 values of `bits` bits each. `bytes` must be exactly 32·bits long.
pub fn unpack(bytes: &[u8], bits: u32) -> [u32; N] {
    debug_assert_eq!(bytes.len(), 32 * bits as usize);
    let mut out = [0u32; N];
    let mask = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut n = 0;
    let mut it = bytes.iter();
    for o in out.iter_mut() {
        while n < bits {
            acc |= (*it.next().unwrap() as u64) << n;
            n += 8;
        }
        *o = (acc & mask) as u32;
        acc >>= bits;
        n -= bits;
    }
    out
}

/// HintBitPack (Algorithm 20).
pub fn pack_hint(out: &mut Vec<u8>, h: &[[bool; N]], omega: usize) {
    let k = h.len();
    let mut y = alloc::vec![0u8; omega + k];
    let mut index = 0;
    for (i, row) in h.iter().enumerate() {
        for (j, &bit) in row.iter().enumerate() {
            if bit {
                y[index] = j as u8;
                index += 1;
            }
        }
        y[omega + i] = index as u8;
    }
    out.extend_from_slice(&y);
}

/// HintBitUnpack (Algorithm 21). Rejects every malformed encoding the spec rejects.
pub fn unpack_hint(y: &[u8], k: usize, omega: usize) -> Option<alloc::vec::Vec<[bool; N]>> {
    let mut h = alloc::vec![[false; N]; k];
    let mut index = 0usize;
    for (i, row) in h.iter_mut().enumerate() {
        let end = y[omega + i] as usize;
        if end < index || end > omega {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            row[y[index] as usize] = true;
            index += 1;
        }
    }
    if y[index..omega].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

pub fn coeffs(p: &Poly) -> impl Iterator<Item = u32> + '_ {
    p.iter().map(|&x| x as u32)
}
