//! COSE_Key for credential public keys.
//!
//! ML-DSA uses the AKP key type (RFC 9964 §3): `{1: 7, 3: alg, -1: pub}`.
//! ES256 uses EC2 (RFC 9053 §7.1): `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`.

use crate::alg::Alg;
use crate::cbor::{self, Value};
use alloc::vec;
use alloc::vec::Vec;
use p256::ecdsa::VerifyingKey;
use sha2::{Digest, Sha256};

pub const KTY_EC2: i64 = 2;
pub const KTY_AKP: i64 = 7;
const CRV_P256: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPublicKey {
    pub alg: Alg,
    /// Raw ML-DSA public key, or the uncompressed SEC1 P-256 point.
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseKeyError {
    NotAMap,
    UnsupportedAlg,
    WrongKeyType,
    BadKeyLength,
    PrivateKeyMaterial,
    InvalidPoint,
    MissingParameter,
}

fn int(i: i64) -> Value {
    Value::Int(i)
}

impl CredentialPublicKey {
    pub fn to_cose(&self) -> Vec<u8> {
        let alg = int(self.alg.cose_id());
        let map = match self.alg {
            Alg::Es256 => vec![
                (int(1), int(KTY_EC2)),
                (int(3), alg),
                (int(-1), int(CRV_P256)),
                (int(-2), Value::Bytes(self.public_key[1..33].to_vec())),
                (int(-3), Value::Bytes(self.public_key[33..65].to_vec())),
            ],
            _ => vec![
                (int(1), int(KTY_AKP)),
                (int(3), alg),
                (int(-1), Value::Bytes(self.public_key.clone())),
            ],
        };
        cbor::encode(&Value::Map(map))
    }

    /// Validate a decoded COSE_Key (RFC 9964 §7.3, §7.4): kty must fit alg, no private
    /// parameters, exact key length, and EC points must be on the curve.
    pub fn from_cose(v: &Value) -> Result<Self, CoseKeyError> {
        if !matches!(v, Value::Map(_)) {
            return Err(CoseKeyError::NotAMap);
        }
        let Some(Value::Int(alg_id)) = v.get_int(3) else {
            return Err(CoseKeyError::UnsupportedAlg);
        };
        let alg = Alg::from_cose_id(*alg_id).ok_or(CoseKeyError::UnsupportedAlg)?;
        let kty = v.get_int(1);
        let bytes = |label| match v.get_int(label) {
            Some(Value::Bytes(b)) => Ok(b.clone()),
            _ => Err(CoseKeyError::MissingParameter),
        };
        match alg.ml_dsa_params() {
            Some(p) => {
                if kty != Some(&int(KTY_AKP)) {
                    return Err(CoseKeyError::WrongKeyType);
                }
                if v.get_int(-2).is_some() {
                    return Err(CoseKeyError::PrivateKeyMaterial);
                }
                let public_key = bytes(-1)?;
                if public_key.len() != p.public_key_bytes() {
                    return Err(CoseKeyError::BadKeyLength);
                }
                Ok(Self { alg, public_key })
            }
            None => {
                if kty != Some(&int(KTY_EC2)) || v.get_int(-1) != Some(&int(CRV_P256)) {
                    return Err(CoseKeyError::WrongKeyType);
                }
                if v.get_int(-4).is_some() {
                    return Err(CoseKeyError::PrivateKeyMaterial);
                }
                let (x, y) = (bytes(-2)?, bytes(-3)?);
                if x.len() != 32 || y.len() != 32 {
                    return Err(CoseKeyError::BadKeyLength);
                }
                let mut public_key = vec![4u8];
                public_key.extend_from_slice(&x);
                public_key.extend_from_slice(&y);
                VerifyingKey::from_sec1_bytes(&public_key)
                    .map_err(|_| CoseKeyError::InvalidPoint)?;
                Ok(Self { alg, public_key })
            }
        }
    }

    pub fn from_cose_bytes(b: &[u8]) -> Result<Self, CoseKeyError> {
        let v = cbor::decode(b).map_err(|_| CoseKeyError::NotAMap)?;
        Self::from_cose(&v)
    }

    /// COSE Key Thumbprint, RFC 9679, SHA-256. Required members: AKP {kty, alg, pub}
    /// (RFC 9964 §6); EC2 {kty, crv, x, y}.
    pub fn thumbprint(&self) -> [u8; 32] {
        let bytes = match self.alg {
            Alg::Es256 => cbor::encode(&Value::Map(vec![
                (int(1), int(KTY_EC2)),
                (int(-1), int(CRV_P256)),
                (int(-2), Value::Bytes(self.public_key[1..33].to_vec())),
                (int(-3), Value::Bytes(self.public_key[33..65].to_vec())),
            ])),
            _ => self.to_cose(),
        };
        Sha256::digest(&bytes).into()
    }
}
