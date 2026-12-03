//! Authenticator data (WebAuthn L3 §6.1).

use crate::cbor::{self, Value};
use crate::cose::{CoseKeyError, CredentialPublicKey};
use alloc::vec::Vec;

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const BS: u8 = 0x10;
pub const AT: u8 = 0x40;
pub const ED: u8 = 0x80;

const MAX_CREDENTIAL_ID: usize = 1023;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub public_key: CredentialPublicKey,
    /// The COSE_Key bytes exactly as sent.
    pub public_key_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub attested: Option<AttestedCredential>,
    pub extensions: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDataError {
    Truncated,
    BackupStateWithoutEligible,
    CredentialIdTooLong,
    BadCbor,
    BadKey(CoseKeyError),
    ExtensionsNotMap,
    TrailingBytes,
}

impl AuthenticatorData {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    pub fn parse(buf: &[u8]) -> Result<Self, AuthDataError> {
        use AuthDataError::*;
        if buf.len() < 37 {
            return Err(Truncated);
        }
        let flags = buf[32];
        if flags & BS != 0 && flags & BE == 0 {
            return Err(BackupStateWithoutEligible);
        }
        let mut out = AuthenticatorData {
            rp_id_hash: buf[..32].try_into().unwrap(),
            flags,
            sign_count: u32::from_be_bytes(buf[33..37].try_into().unwrap()),
            attested: None,
            extensions: None,
        };
        let mut pos = 37;
        if flags & AT != 0 {
            if buf.len() < pos + 18 {
                return Err(Truncated);
            }
            let aaguid: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
            let id_len = u16::from_be_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            pos += 18;
            if id_len > MAX_CREDENTIAL_ID {
                return Err(CredentialIdTooLong);
            }
            if buf.len() < pos + id_len {
                return Err(Truncated);
            }
            let credential_id = buf[pos..pos + id_len].to_vec();
            pos += id_len;
            let (key, n) = cbor::decode_first(&buf[pos..]).map_err(|_| BadCbor)?;
            let public_key = CredentialPublicKey::from_cose(&key).map_err(BadKey)?;
            out.attested = Some(AttestedCredential {
                aaguid,
                credential_id,
                public_key,
                public_key_bytes: buf[pos..pos + n].to_vec(),
            });
            pos += n;
        }
        if flags & ED != 0 {
            let (ext, n) = cbor::decode_first(&buf[pos..]).map_err(|_| BadCbor)?;
            if !matches!(ext, Value::Map(_)) {
                return Err(ExtensionsNotMap);
            }
            out.extensions = Some(ext);
            pos += n;
        }
        if pos != buf.len() {
            return Err(TrailingBytes);
        }
        Ok(out)
    }

    /// Serialize. AT and ED flags are set from the presence of `attested` / `extensions`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut flags = self.flags & !(AT | ED);
        let mut out = Vec::with_capacity(37);
        out.extend_from_slice(&self.rp_id_hash);
        out.push(0);
        out.extend_from_slice(&self.sign_count.to_be_bytes());
        if let Some(a) = &self.attested {
            flags |= AT;
            out.extend_from_slice(&a.aaguid);
            out.extend_from_slice(&(a.credential_id.len() as u16).to_be_bytes());
            out.extend_from_slice(&a.credential_id);
            out.extend_from_slice(&a.public_key.to_cose());
        }
        if let Some(e) = &self.extensions {
            flags |= ED;
            out.extend_from_slice(&cbor::encode(e));
        }
        out[32] = flags;
        out
    }
}
