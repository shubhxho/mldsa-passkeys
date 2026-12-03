//! A software authenticator that emits real WebAuthn bytes. For tests and demos; keys are
//! kept in memory and ML-DSA private keys are stored as 32-byte seeds (RFC 9964 §4).

use crate::alg::{Alg, PrivateKey};
use crate::authdata::{AttestedCredential, AuthenticatorData, UP, UV};
use crate::base64url;
use crate::cbor::{self, Value};
use crate::clientdata::{self, CeremonyType};
use crate::cose::CredentialPublicKey;
use crate::response::{AuthenticationResponse, RegistrationResponse};
use crate::server::AttestationFormat;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Source of randomness for key generation, credential ids and ML-DSA hedging.
pub trait RandomSource {
    fn fill(&mut self, out: &mut [u8]);
}

/// The operating system's CSPRNG.
#[cfg(feature = "std")]
pub struct OsRandom;

#[cfg(feature = "std")]
impl RandomSource for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        getrandom::fill(out).expect("OS randomness unavailable");
    }
}

/// DOMException names a browser would reject with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticatorError {
    NotAllowed,
    NotSupported,
    InvalidState,
    Security,
}

pub struct CreationOptions<'a> {
    pub rp_id: &'a str,
    pub user_id: &'a [u8],
    pub challenge: &'a [u8],
    /// pubKeyCredParams, in preference order.
    pub algorithms: &'a [Alg],
    pub exclude_credentials: &'a [Vec<u8>],
    pub user_verification_required: bool,
}

pub struct RequestOptions<'a> {
    pub rp_id: &'a str,
    pub challenge: &'a [u8],
    pub allow_credentials: &'a [Vec<u8>],
    pub user_verification_required: bool,
}

pub struct SoftwareCredential {
    pub id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub key: PrivateKey,
    pub sign_count: u32,
}

pub struct SoftwareAuthenticator {
    pub credentials: Vec<SoftwareCredential>,
    pub supported: Vec<Alg>,
    pub user_verification: bool,
    pub counter: bool,
    pub attestation: AttestationFormat,
}

impl Default for SoftwareAuthenticator {
    fn default() -> Self {
        Self {
            credentials: Vec::new(),
            supported: Alg::ALL.to_vec(),
            user_verification: true,
            counter: true,
            attestation: AttestationFormat::None,
        }
    }
}

/// Browser-style RP ID check: https (or http://localhost), host equal to or under rp_id.
fn rp_id_valid_for(rp_id: &str, origin: &str) -> bool {
    let (scheme, rest) = match origin.split_once("://") {
        Some(x) => x,
        None => return false,
    };
    let host = rest.split([':', '/']).next().unwrap_or("");
    let secure = scheme == "https" || (scheme == "http" && host == "localhost");
    secure
        && !host.is_empty()
        && (host == rp_id || host.strip_suffix(rp_id).is_some_and(|p| p.ends_with('.')))
}

impl SoftwareAuthenticator {
    fn flags(&self) -> u8 {
        UP | if self.user_verification { UV } else { 0 }
    }

    /// Like `navigator.credentials.create()`.
    pub fn create_credential(
        &mut self,
        rng: &mut dyn RandomSource,
        opts: &CreationOptions,
        origin: &str,
    ) -> Result<RegistrationResponse, AuthenticatorError> {
        if !rp_id_valid_for(opts.rp_id, origin) {
            return Err(AuthenticatorError::Security);
        }
        let alg = *opts
            .algorithms
            .iter()
            .find(|a| self.supported.contains(a))
            .ok_or(AuthenticatorError::NotSupported)?;
        if opts.user_verification_required && !self.user_verification {
            return Err(AuthenticatorError::NotAllowed);
        }
        if self
            .credentials
            .iter()
            .any(|c| c.rp_id == opts.rp_id && opts.exclude_credentials.contains(&c.id))
        {
            return Err(AuthenticatorError::InvalidState);
        }

        let key = loop {
            let mut secret = [0u8; 32];
            rng.fill(&mut secret);
            if let Some(k) = PrivateKey::from_secret(alg, secret) {
                break k;
            }
        };
        let mut id = vec![0u8; 16];
        rng.fill(&mut id);

        let client_data_json = clientdata::build(CeremonyType::Create, opts.challenge, origin);
        let auth_data = AuthenticatorData {
            rp_id_hash: Sha256::digest(opts.rp_id.as_bytes()).into(),
            flags: self.flags(),
            sign_count: 0,
            attested: Some(AttestedCredential {
                aaguid: [0; 16],
                credential_id: id.clone(),
                public_key: CredentialPublicKey {
                    alg,
                    public_key: key.public_key(),
                },
                public_key_bytes: Vec::new(), // filled in on parse; not used for encoding
            }),
            extensions: None,
        }
        .to_bytes();

        let (fmt, stmt) = match self.attestation {
            AttestationFormat::None => ("none", Vec::new()),
            AttestationFormat::PackedSelf => {
                let mut rnd = [0u8; 32];
                rng.fill(&mut rnd);
                let mut msg = auth_data.clone();
                msg.extend_from_slice(&Sha256::digest(&client_data_json));
                (
                    "packed",
                    vec![
                        (Value::Text("alg".into()), Value::Int(alg.cose_id())),
                        (
                            Value::Text("sig".into()),
                            Value::Bytes(key.sign(&msg, &rnd)),
                        ),
                    ],
                )
            }
        };
        let attestation_object = cbor::encode(&Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text(fmt.into())),
            (Value::Text("attStmt".into()), Value::Map(stmt)),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]));

        self.credentials.push(SoftwareCredential {
            id: id.clone(),
            rp_id: opts.rp_id.into(),
            user_handle: opts.user_id.to_vec(),
            key,
            sign_count: 0,
        });
        Ok(RegistrationResponse {
            id: base64url::encode(&id),
            raw_id: id,
            client_data_json,
            attestation_object,
            transports: vec![String::from("internal")],
        })
    }

    /// Like `navigator.credentials.get()`. Uses the newest matching credential.
    pub fn get_assertion(
        &mut self,
        rng: &mut dyn RandomSource,
        opts: &RequestOptions,
        origin: &str,
    ) -> Result<AuthenticationResponse, AuthenticatorError> {
        if !rp_id_valid_for(opts.rp_id, origin) {
            return Err(AuthenticatorError::Security);
        }
        if opts.user_verification_required && !self.user_verification {
            return Err(AuthenticatorError::NotAllowed);
        }
        let flags = self.flags();
        let counter = self.counter;
        let cred = self
            .credentials
            .iter_mut()
            .rev()
            .find(|c| {
                c.rp_id == opts.rp_id
                    && (opts.allow_credentials.is_empty() || opts.allow_credentials.contains(&c.id))
            })
            .ok_or(AuthenticatorError::NotAllowed)?;
        if counter {
            cred.sign_count += 1;
        }
        let client_data_json = clientdata::build(CeremonyType::Get, opts.challenge, origin);
        let authenticator_data = AuthenticatorData {
            rp_id_hash: Sha256::digest(opts.rp_id.as_bytes()).into(),
            flags,
            sign_count: if counter { cred.sign_count } else { 0 },
            attested: None,
            extensions: None,
        }
        .to_bytes();
        let mut msg = authenticator_data.clone();
        msg.extend_from_slice(&Sha256::digest(&client_data_json));
        let mut rnd = [0u8; 32];
        rng.fill(&mut rnd);
        Ok(AuthenticationResponse {
            id: base64url::encode(&cred.id),
            raw_id: cred.id.clone(),
            client_data_json,
            signature: cred.key.sign(&msg, &rnd),
            authenticator_data,
            user_handle: Some(cred.user_handle.clone()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::rp_id_valid_for;

    #[test]
    fn rp_id_rules() {
        assert!(rp_id_valid_for("example.com", "https://example.com"));
        assert!(rp_id_valid_for(
            "example.com",
            "https://login.example.com:8443"
        ));
        assert!(rp_id_valid_for("localhost", "http://localhost:3000"));
        assert!(!rp_id_valid_for("example.com", "http://example.com"));
        assert!(!rp_id_valid_for("example.com", "https://badexample.com"));
        assert!(!rp_id_valid_for(
            "example.com",
            "https://example.com.evil.net"
        ));
        assert!(!rp_id_valid_for("example.com", "example.com"));
    }
}
