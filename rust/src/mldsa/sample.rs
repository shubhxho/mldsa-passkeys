//! Sampling from SHAKE output (FIPS 204 §7.3).

use super::params::{N, Params, Q};
use super::poly::{Poly, reduce_signed};
use crate::keccak::Shake;

/// RejNTTPoly (Algorithm 30): uniform coefficients in [0, q) from SHAKE128(ρ ‖ s ‖ r).
pub fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> Poly {
    let mut g = Shake::shake128();
    g.update(rho).update(&[s, r]).finalize();
    let mut a = [0i32; N];
    let mut j = 0;
    let mut buf = [0u8; 168];
    while j < N {
        g.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            let z = c[0] as i32 | (c[1] as i32) << 8 | ((c[2] & 0x7f) as i32) << 16;
            if z < Q {
                a[j] = z;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
    a
}

/// ExpandA (Algorithm 32). Â[r][s] = RejNTTPoly(ρ ‖ s ‖ r).
pub fn expand_a(p: &Params, rho: &[u8; 32]) -> alloc::vec::Vec<alloc::vec::Vec<Poly>> {
    (0..p.k)
        .map(|r| {
            (0..p.l)
                .map(|s| rej_ntt_poly(rho, s as u8, r as u8))
                .collect()
        })
        .collect()
}

/// RejBoundedPoly (Algorithm 31): coefficients in [−η, η] from SHAKE256(ρ′ ‖ IntegerToBytes(r, 2)).
pub fn rej_bounded_poly(p: &Params, rho_prime: &[u8; 64], r: u16) -> Poly {
    let mut h = Shake::shake256();
    h.update(rho_prime).update(&r.to_le_bytes()).finalize();
    let mut a = [0i32; N];
    let mut j = 0;
    let mut buf = [0u8; 136];
    'outer: loop {
        h.squeeze(&mut buf);
        for &b in &buf {
            for nib in [b & 15, b >> 4] {
                let v = coeff_from_half_byte(p.eta, nib as i32);
                if let Some(v) = v {
                    a[j] = reduce_signed(v);
                    j += 1;
                    if j == N {
                        break 'outer;
                    }
                }
            }
        }
    }
    a
}

/// CoeffFromHalfByte (Algorithm 15).
fn coeff_from_half_byte(eta: i32, b: i32) -> Option<i32> {
    if eta == 2 && b < 15 {
        Some(2 - b % 5)
    } else if eta == 4 && b < 9 {
        Some(4 - b)
    } else {
        None
    }
}

/// ExpandMask (Algorithm 34): y[r] from SHAKE256(ρ″ ‖ IntegerToBytes(κ + r, 2)).
pub fn expand_mask(p: &Params, rho2: &[u8; 64], kappa: u16) -> alloc::vec::Vec<Poly> {
    let bits = p.z_bits();
    let mut buf = alloc::vec![0u8; 32 * bits as usize];
    (0..p.l)
        .map(|r| {
            let mut h = Shake::shake256();
            h.update(rho2)
                .update(&(kappa + r as u16).to_le_bytes())
                .finalize();
            h.squeeze(&mut buf);
            let v = super::encode::unpack(&buf, bits);
            let mut y = [0i32; N];
            for i in 0..N {
                y[i] = reduce_signed(p.gamma1 - v[i] as i32);
            }
            y
        })
        .collect()
}

/// SampleInBall (Algorithm 29): τ coefficients of ±1, the rest 0.
pub fn sample_in_ball(p: &Params, c_tilde: &[u8]) -> Poly {
    let mut h = Shake::shake256();
    h.update(c_tilde).finalize();
    let mut s = [0u8; 8];
    h.squeeze(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0i32; N];
    for i in (N - p.tau)..N {
        let mut j = [0u8; 1];
        loop {
            h.squeeze(&mut j);
            if j[0] as usize <= i {
                break;
            }
        }
        let j = j[0] as usize;
        c[i] = c[j];
        c[j] = if (signs >> (i + p.tau - N)) & 1 == 1 {
            Q - 1
        } else {
            1
        };
    }
    c
}
