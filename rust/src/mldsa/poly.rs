//! Arithmetic mod q, the NTT, and the rounding helpers (FIPS 204 §7.4-7.5).
//!
//! Coefficients are kept in [0, q). Operations on secret data avoid data-dependent branches;
//! `%` by the constant q compiles to multiply-and-shift, not a division instruction.

use super::params::{D, N, Q};

pub type Poly = [i32; N];

#[inline(always)]
pub fn add(a: i32, b: i32) -> i32 {
    let s = a + b - Q;
    s + (Q & (s >> 31))
}

#[inline(always)]
pub fn sub(a: i32, b: i32) -> i32 {
    let s = a - b;
    s + (Q & (s >> 31))
}

#[inline(always)]
pub fn mul(a: i32, b: i32) -> i32 {
    ((a as u64 * b as u64) % Q as u64) as i32
}

/// Map a value in (−q, q) into [0, q).
#[inline(always)]
pub fn reduce_signed(a: i32) -> i32 {
    a + (Q & (a >> 31))
}

/// Centered representative in (−(q−1)/2, (q−1)/2].
#[inline(always)]
pub fn centered(a: i32) -> i32 {
    a - (Q & (((Q - 1) / 2 - a) >> 31))
}

const fn pow_mod(mut b: u64, mut e: u32) -> u64 {
    let mut r = 1u64;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q as u64;
        }
        b = b * b % Q as u64;
        e >>= 1;
    }
    r
}

const fn brv8(x: u32) -> u32 {
    (x as u8).reverse_bits() as u32
}

/// ζ^brv(i) mod q, with ζ = 1753 the 512th root of unity (FIPS 204 Appendix B).
const ZETAS: [i32; N] = {
    let mut z = [0i32; N];
    let mut i = 0;
    while i < N {
        z[i] = pow_mod(1753, brv8(i as u32)) as i32;
        i += 1;
    }
    z
};

/// 256⁻¹ mod q.
const N_INV: i32 = 8_347_681;

/// FIPS 204 Algorithm 41.
pub fn ntt(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mul(z, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 204 Algorithm 42.
pub fn intt(w: &mut Poly) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = Q - ZETAS[m];
            for j in start..start + len {
                let t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(z, sub(t, w[j + len]));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for x in w.iter_mut() {
        *x = mul(*x, N_INV);
    }
}

pub fn pointwise(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0; N];
    for i in 0..N {
        r[i] = mul(a[i], b[i]);
    }
    r
}

pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0; N];
    for i in 0..N {
        r[i] = add(a[i], b[i]);
    }
    r
}

pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0; N];
    for i in 0..N {
        r[i] = sub(a[i], b[i]);
    }
    r
}

/// True if any centered coefficient has |x| ≥ bound. Scans every coefficient.
pub fn exceeds(p: &Poly, bound: i32) -> bool {
    let mut bad = 0i32;
    for &x in p {
        let c = centered(x);
        let abs = c - ((c >> 31) & (2 * c));
        bad |= (bound - 1 - abs) >> 31;
    }
    bad != 0
}

/// FIPS 204 Algorithm 35: r = r1·2^d + r0 with r0 in (−2^(d−1), 2^(d−1)].
#[inline(always)]
pub fn power2round(r: i32) -> (i32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    (r1, r - (r1 << D))
}

/// FIPS 204 Algorithm 36, branch-free (same arithmetic as the reference implementation).
/// Returns (r1, r0) with r0 centered.
#[inline(always)]
pub fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let mut r1 = (r + 127) >> 7;
    if gamma2 == (Q - 1) / 32 {
        r1 = (r1 * 1025 + (1 << 21)) >> 22;
        r1 &= 15;
    } else {
        r1 = (r1 * 11275 + (1 << 23)) >> 24;
        r1 ^= ((43 - r1) >> 31) & r1;
    }
    let mut r0 = r - r1 * 2 * gamma2;
    r0 -= (((Q - 1) / 2 - r0) >> 31) & Q;
    (r1, r0)
}

/// FIPS 204 Algorithm 39: true if adding z changes the high bits of r.
#[inline(always)]
pub fn make_hint(z: i32, r: i32, gamma2: i32) -> bool {
    decompose(r, gamma2).0 != decompose(add(r, z), gamma2).0
}

/// FIPS 204 Algorithm 40. Runs on public data only.
pub fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    if !h {
        r1
    } else if r0 > 0 {
        (r1 + 1) % m
    } else {
        (r1 - 1 + m) % m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntt_round_trip() {
        let mut p = [0i32; N];
        for (i, x) in p.iter_mut().enumerate() {
            *x = ((i as i64 * 7_654_321) % Q as i64) as i32;
        }
        let orig = p;
        ntt(&mut p);
        intt(&mut p);
        assert_eq!(p, orig);
    }

    #[test]
    fn ntt_multiplies_in_the_ring() {
        // x * x^255 = x^256 = −1 in Z_q[X]/(X^256 + 1).
        let mut a = [0i32; N];
        let mut b = [0i32; N];
        a[1] = 1;
        b[255] = 1;
        ntt(&mut a);
        ntt(&mut b);
        let mut c = pointwise(&a, &b);
        intt(&mut c);
        let mut expected = [0i32; N];
        expected[0] = Q - 1;
        assert_eq!(c, expected);
    }

    #[test]
    fn decompose_matches_spec_definition() {
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            for r in (0..Q)
                .step_by(997)
                .chain([0, 1, Q - 1, Q - 2, gamma2, 2 * gamma2])
            {
                // Spec: r0 = r mod± 2γ2; if r − r0 = q − 1 then (0, r0 − 1) else ((r − r0)/2γ2, r0).
                let mut r0 = r % (2 * gamma2);
                if r0 > gamma2 {
                    r0 -= 2 * gamma2;
                }
                let expected = if r - r0 == Q - 1 {
                    (0, r0 - 1)
                } else {
                    ((r - r0) / (2 * gamma2), r0)
                };
                assert_eq!(decompose(r, gamma2), expected, "r={r} gamma2={gamma2}");
            }
        }
    }
}
