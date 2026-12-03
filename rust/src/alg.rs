//! COSE algorithms: ML-DSA from RFC 9964 §8.1.1, ES256 from RFC 9053.

use crate::mldsa::{self, ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};
use alloc::vec::Vec;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    Es256,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Alg {
    pub const ALL: [Alg; 4] = [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87, Alg::Es256];
    pub const ML_DSA: [Alg; 3] = [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87];

    pub const fn cose_id(self) -> i64 {
        match self {
            Alg::Es256 => -7,
            Alg::MlDsa44 => -48,
            Alg::MlDsa65 => -49,
            Alg::MlDsa87 => -50,
        }
    }

    pub fn from_cose_id(id: i64) -> Option<Alg> {
        Alg::ALL.into_iter().find(|a| a.cose_id() == id)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Alg::Es256 => "ES256",
            Alg::MlDsa44 => "ML-DSA-44",
            Alg::MlDsa65 => "ML-DSA-65",
            Alg::MlDsa87 => "ML-DSA-87",
        }
    }

    pub fn from_name(name: &str) -> Option<Alg> {
        Alg::ALL.into_iter().find(|a| a.name() == name)
    }

    pub const fn ml_dsa_params(self) -> Option<&'static Params> {
        match self {
            Alg::Es256 => None,
            Alg::MlDsa44 => Some(&ML_DSA_44),
            Alg::MlDsa65 => Some(&ML_DSA_65),
            Alg::MlDsa87 => Some(&ML_DSA_87),
        }
    }

    pub const fn is_ml_dsa(self) -> bool {
        !matches!(self, Alg::Es256)
    }
}

/// Verify `sig` over `msg`. ML-DSA: pure, empty context (RFC 9964 §5). ES256: DER signature
/// over SHA-256(msg); high-S is accepted, as WebAuthn doesn't require low-S.
/// `public_key` is the raw ML-DSA key or the 65-byte uncompressed P-256 point.
pub fn verify(alg: Alg, public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg.ml_dsa_params() {
        Some(p) => mldsa::verify(p, public_key, msg, b"", sig),
        None => {
            let Ok(vk) = VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(der) = DerSignature::from_bytes(sig) else {
                return false;
            };
            let Ok(s) = Signature::try_from(der) else {
                return false;
            };
            let s = s.normalize_s();
            vk.verify(msg, &s).is_ok()
        }
    }
}

/// Private key material held by the software authenticator: a 32-byte ML-DSA seed
/// (RFC 9964 §4) or a 32-byte P-256 scalar.
pub struct PrivateKey {
    pub alg: Alg,
    pub secret: [u8; 32],
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        for b in &mut self.secret {
            // SAFETY: b is a valid, aligned &mut u8.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

impl PrivateKey {
    /// Build from secret bytes; None if they aren't a valid P-256 scalar.
    pub fn from_secret(alg: Alg, secret: [u8; 32]) -> Option<Self> {
        if alg == Alg::Es256 {
            SigningKey::from_slice(&secret).ok()?;
        }
        Some(Self { alg, secret })
    }

    pub fn public_key(&self) -> Vec<u8> {
        match self.alg.ml_dsa_params() {
            Some(p) => mldsa::keygen(p, &self.secret).1,
            None => {
                let sk = SigningKey::from_slice(&self.secret).expect("validated");
                sk.verifying_key().to_sec1_point(false).as_bytes().to_vec()
            }
        }
    }

    /// Sign `msg`. `rnd` is the ML-DSA hedging randomness (ignored for ES256, which uses
    /// RFC 6979 deterministic nonces).
    pub fn sign(&self, msg: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        match self.alg.ml_dsa_params() {
            Some(p) => mldsa::keygen(p, &self.secret)
                .0
                .sign(msg, b"", rnd)
                .expect("empty context"),
            None => {
                let sk = SigningKey::from_slice(&self.secret).expect("validated");
                let sig: DerSignature = sk.sign(msg);
                sig.as_bytes().to_vec()
            }
        }
    }
}
