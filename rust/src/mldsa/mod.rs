//! ML-DSA (FIPS 204), implemented from the spec.
//!
//! Only what passkeys need: key generation from a 32-byte seed (the RFC 9964 private key
//! format), pure ML-DSA signing and verification with a context string. No HashML-DSA.
//!
//! The secret-dependent arithmetic is branch-free; the rejection loop in signing still
//! reveals how many attempts were made, as in every ML-DSA implementation. This has not
//! been checked with a constant-time verification tool.

mod encode;
mod params;
mod poly;
mod sample;

pub use params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, N, Params, Q};

use crate::ct::ct_eq;
use crate::keccak::{Shake, shake256};
use alloc::vec::Vec;
use encode::{coeffs, pack, pack_hint, unpack, unpack_hint};
use poly::{
    Poly, centered, decompose, exceeds, intt, make_hint, ntt, pointwise, poly_add, poly_sub,
};

type PolyVec = Vec<Poly>;
type PolyMat = Vec<Vec<Poly>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// The context string is longer than 255 bytes.
    ContextTooLong,
}

fn mat_vec_ntt(a: &PolyMat, v_hat: &PolyVec) -> PolyVec {
    a.iter()
        .map(|row| {
            let mut acc = [0i32; N];
            for (aij, vj) in row.iter().zip(v_hat) {
                acc = poly_add(&acc, &pointwise(aij, vj));
            }
            acc
        })
        .collect()
}

fn ntt_vec(v: &PolyVec) -> PolyVec {
    v.iter()
        .map(|p| {
            let mut q = *p;
            ntt(&mut q);
            q
        })
        .collect()
}

fn intt_vec(mut v: PolyVec) -> PolyVec {
    v.iter_mut().for_each(intt);
    v
}

fn w1_encode(p: &Params, w1: &[[i32; N]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(w1.len() * 32 * p.w1_bits() as usize);
    for poly in w1 {
        pack(&mut out, coeffs(poly), p.w1_bits());
    }
    out
}

/// Expanded signing key, derived from the seed on construction and wiped on drop.
pub struct SigningKey {
    params: Params,
    k: [u8; 32],
    tr: [u8; 64],
    a_hat: PolyMat,
    s1_hat: PolyVec,
    s2_hat: PolyVec,
    t0_hat: PolyVec,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        // Volatile writes so the compiler can't drop the wipe as dead stores.
        fn wipe(v: &mut [i32]) {
            for x in v {
                unsafe { core::ptr::write_volatile(x, 0) };
            }
        }
        for p in self
            .s1_hat
            .iter_mut()
            .chain(&mut self.s2_hat)
            .chain(&mut self.t0_hat)
        {
            wipe(p);
        }
        for b in &mut self.k {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// ML-DSA.KeyGen_internal (Algorithm 6). Returns the signing key and the encoded public key.
pub fn keygen(p: &Params, seed: &[u8; 32]) -> (SigningKey, Vec<u8>) {
    let mut h = [0u8; 128];
    shake256(&[seed, &[p.k as u8, p.l as u8]], &mut h);
    let rho: [u8; 32] = h[..32].try_into().unwrap();
    let rho_prime: [u8; 64] = h[32..96].try_into().unwrap();
    let k: [u8; 32] = h[96..].try_into().unwrap();
    for b in &mut h {
        unsafe { core::ptr::write_volatile(b, 0) };
    }

    let a_hat = sample::expand_a(p, &rho);
    let s1: PolyVec = (0..p.l)
        .map(|r| sample::rej_bounded_poly(p, &rho_prime, r as u16))
        .collect();
    let s2: PolyVec = (0..p.k)
        .map(|r| sample::rej_bounded_poly(p, &rho_prime, (r + p.l) as u16))
        .collect();
    let s1_hat = ntt_vec(&s1);
    let t = intt_vec(mat_vec_ntt(&a_hat, &s1_hat));

    let mut pk = Vec::with_capacity(p.public_key_bytes());
    pk.extend_from_slice(&rho);
    let mut t0 = Vec::with_capacity(p.k);
    for (ti, s2i) in t.iter().zip(&s2) {
        let ti = poly_add(ti, s2i);
        let mut t1 = [0i32; N];
        let mut t0i = [0i32; N];
        for j in 0..N {
            let (hi, lo) = poly::power2round(ti[j]);
            t1[j] = hi;
            t0i[j] = poly::reduce_signed(lo);
        }
        pack(&mut pk, coeffs(&t1), 10);
        t0.push(t0i);
    }
    let mut tr = [0u8; 64];
    shake256(&[&pk], &mut tr);

    let sk = SigningKey {
        params: *p,
        k,
        tr,
        a_hat,
        s2_hat: ntt_vec(&s2),
        s1_hat,
        t0_hat: ntt_vec(&t0),
    };
    (sk, pk)
}

/// M′ = 0 ‖ |ctx| ‖ ctx ‖ M for pure ML-DSA (Algorithms 2 and 3).
fn mu(tr: &[u8; 64], ctx: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    shake256(&[tr, &[0, ctx.len() as u8], ctx, msg], &mut out);
    out
}

impl SigningKey {
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// ML-DSA.Sign (Algorithm 2 / Sign_internal, Algorithm 7). `rnd` is 32 fresh random
    /// bytes for hedged signing, or all zeros for the deterministic variant.
    pub fn sign(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        if ctx.len() > 255 {
            return Err(SignError::ContextTooLong);
        }
        let p = &self.params;
        let mu = mu(&self.tr, ctx, msg);
        let mut rho2 = [0u8; 64];
        shake256(&[&self.k, rnd, &mu], &mut rho2);

        let mut kappa: u16 = 0;
        loop {
            let y = sample::expand_mask(p, &rho2, kappa);
            kappa = kappa.wrapping_add(p.l as u16);
            let y_hat = ntt_vec(&y);
            let w = intt_vec(mat_vec_ntt(&self.a_hat, &y_hat));
            let w1: PolyVec = w
                .iter()
                .map(|wi| wi.map(|x| decompose(x, p.gamma2).0))
                .collect();

            let mut c_tilde = alloc::vec![0u8; p.c_tilde_bytes()];
            shake256(&[&mu, &w1_encode(p, &w1)], &mut c_tilde);
            let mut c_hat = sample::sample_in_ball(p, &c_tilde);
            ntt(&mut c_hat);

            let cs1 = intt_vec(self.s1_hat.iter().map(|s| pointwise(&c_hat, s)).collect());
            let z: PolyVec = y.iter().zip(&cs1).map(|(a, b)| poly_add(a, b)).collect();
            if z.iter().any(|zi| exceeds(zi, p.gamma1 - p.beta)) {
                continue;
            }
            let cs2 = intt_vec(self.s2_hat.iter().map(|s| pointwise(&c_hat, s)).collect());
            let w_cs2: PolyVec = w.iter().zip(&cs2).map(|(a, b)| poly_sub(a, b)).collect();
            let r0_too_big = w_cs2.iter().any(|r| {
                exceeds(
                    &r.map(|x| poly::reduce_signed(decompose(x, p.gamma2).1)),
                    p.gamma2 - p.beta,
                )
            });
            if r0_too_big {
                continue;
            }
            let ct0 = intt_vec(self.t0_hat.iter().map(|t| pointwise(&c_hat, t)).collect());
            if ct0.iter().any(|c| exceeds(c, p.gamma2)) {
                continue;
            }
            let mut ones = 0;
            let h: Vec<[bool; N]> = w_cs2
                .iter()
                .zip(&ct0)
                .map(|(r, c)| {
                    let mut row = [false; N];
                    for j in 0..N {
                        // MakeHint(−ct0, w − cs2 + ct0)
                        row[j] = make_hint(poly::sub(0, c[j]), poly::add(r[j], c[j]), p.gamma2);
                        ones += row[j] as usize;
                    }
                    row
                })
                .collect();
            if ones > p.omega {
                continue;
            }

            let mut sig = Vec::with_capacity(p.signature_bytes());
            sig.extend_from_slice(&c_tilde);
            for zi in &z {
                pack(
                    &mut sig,
                    zi.iter().map(|&x| (p.gamma1 - centered(x)) as u32),
                    p.z_bits(),
                );
            }
            pack_hint(&mut sig, &h, p.omega);
            debug_assert_eq!(sig.len(), p.signature_bytes());
            return Ok(sig);
        }
    }
}

/// ML-DSA.Verify (Algorithm 3 / Verify_internal, Algorithm 8). Malformed inputs return false.
pub fn verify(p: &Params, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if pk.len() != p.public_key_bytes() || sig.len() != p.signature_bytes() || ctx.len() > 255 {
        return false;
    }
    let rho: [u8; 32] = pk[..32].try_into().unwrap();
    let ct_len = p.c_tilde_bytes();
    let c_tilde = &sig[..ct_len];
    let zb = 32 * p.z_bits() as usize;
    let z: PolyVec = (0..p.l)
        .map(|i| {
            let v = unpack(&sig[ct_len + i * zb..ct_len + (i + 1) * zb], p.z_bits());
            v.map(|x| poly::reduce_signed(p.gamma1 - x as i32))
        })
        .collect();
    let Some(h) = unpack_hint(&sig[ct_len + p.l * zb..], p.k, p.omega) else {
        return false;
    };
    if z.iter().any(|zi| exceeds(zi, p.gamma1 - p.beta)) {
        return false;
    }

    let a_hat = sample::expand_a(p, &rho);
    let mut tr = [0u8; 64];
    shake256(&[pk], &mut tr);
    let mu = mu(&tr, ctx, msg);
    let mut c_hat = sample::sample_in_ball(p, c_tilde);
    ntt(&mut c_hat);

    let az = mat_vec_ntt(&a_hat, &ntt_vec(&z));
    let w1: PolyVec = (0..p.k)
        .map(|i| {
            let t1 = unpack(&pk[32 + i * 320..32 + (i + 1) * 320], 10);
            let mut t1_hat = t1.map(|x| (x as i32) << params::D);
            ntt(&mut t1_hat);
            let mut w = poly_sub(&az[i], &pointwise(&c_hat, &t1_hat));
            intt(&mut w);
            let mut out = [0i32; N];
            for j in 0..N {
                out[j] = poly::use_hint(h[i][j], w[j], p.gamma2);
            }
            out
        })
        .collect();

    let mut c_tilde2 = alloc::vec![0u8; ct_len];
    let mut hsh = Shake::shake256();
    hsh.update(&mu)
        .update(&w1_encode(p, &w1))
        .finalize()
        .squeeze(&mut c_tilde2);
    ct_eq(c_tilde, &c_tilde2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips_204_table_2() {
        assert_eq!(
            [ML_DSA_44, ML_DSA_65, ML_DSA_87].map(|p| (
                p.public_key_bytes(),
                p.signature_bytes(),
                p.secret_key_bytes()
            )),
            [(1312, 2420, 2560), (1952, 3309, 4032), (2592, 4627, 4896)]
        );
    }

    #[test]
    fn sign_verify_round_trip_with_context() {
        for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
            let (sk, pk) = keygen(&p, &[7u8; 32]);
            let sig = sk.sign(b"hello", b"ctx", &[1u8; 32]).unwrap();
            assert!(verify(&p, &pk, b"hello", b"ctx", &sig));
            assert!(!verify(&p, &pk, b"hello", b"", &sig));
            assert!(!verify(&p, &pk, b"hellp", b"ctx", &sig));
        }
    }

    #[test]
    fn rejects_overlong_context() {
        let (sk, _) = keygen(&ML_DSA_44, &[0u8; 32]);
        assert_eq!(
            sk.sign(b"m", &[0u8; 256], &[0u8; 32]),
            Err(SignError::ContextTooLong)
        );
    }
}
