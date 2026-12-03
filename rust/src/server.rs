//! Relying party verification (WebAuthn L3 §7.1 and §7.2).

use crate::alg::{self, Alg};
use crate::authdata::{AuthDataError, AuthenticatorData, UP, UV};
use crate::base64url;
use crate::cbor::{self, Value};
use crate::clientdata::{self, CeremonyType};
use crate::cose::{CoseKeyError, CredentialPublicKey};
use crate::ct::ct_eq;
use crate::error::{Error, ErrorCode};
use crate::response::{AuthenticationResponse, RegistrationResponse};
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// What the relying party expects of a ceremony.
#[derive(Debug, Clone, Copy)]
pub struct Expectations<'a> {
    /// The raw challenge bytes you issued.
    pub challenge: &'a [u8],
    pub origins: &'a [&'a str],
    pub rp_id: &'a str,
    pub require_user_verification: bool,
}

/// What to store per credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential {
    pub id: Vec<u8>,
    pub alg: Alg,
    /// COSE_Key bytes as registered.
    pub cose_key: Vec<u8>,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationFormat {
    None,
    /// "packed" self attestation: signed by the credential key, no certificate.
    PackedSelf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub credential: StoredCredential,
    pub user_verified: bool,
    pub aaguid: [u8; 16],
    pub attestation: AttestationFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authentication {
    pub new_sign_count: u32,
    pub user_verified: bool,
    pub backed_up: bool,
}

fn parse_auth_data(b: &[u8]) -> Result<AuthenticatorData, Error> {
    AuthenticatorData::parse(b).map_err(|e| match e {
        AuthDataError::BadKey(CoseKeyError::UnsupportedAlg) => {
            Error::new(ErrorCode::Algorithm, "unsupported COSE alg")
        }
        AuthDataError::BadKey(_) => {
            Error::new(ErrorCode::Algorithm, "invalid credential public key")
        }
        _ => Error::new(ErrorCode::BadEncoding, "malformed authenticator data"),
    })
}

fn check_auth_data(a: &AuthenticatorData, exp: &Expectations) -> Result<(), Error> {
    let expected: [u8; 32] = Sha256::digest(exp.rp_id.as_bytes()).into();
    if !ct_eq(&a.rp_id_hash, &expected) {
        return Err(Error::new(ErrorCode::RpId, "rpIdHash does not match"));
    }
    if !a.has(UP) {
        return Err(Error::new(ErrorCode::UserPresence, "UP flag not set"));
    }
    if exp.require_user_verification && !a.has(UV) {
        return Err(Error::new(ErrorCode::UserVerification, "UV flag not set"));
    }
    Ok(())
}

fn signed_data(auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(auth_data.len() + 32);
    m.extend_from_slice(auth_data);
    m.extend_from_slice(&Sha256::digest(client_data_json));
    m
}

pub fn verify_registration(
    resp: &RegistrationResponse,
    exp: &Expectations,
    allowed: &[Alg],
) -> Result<Registration, Error> {
    if resp.id != base64url::encode(&resp.raw_id) {
        return Err(Error::new(ErrorCode::CredentialId, "id and rawId differ"));
    }
    clientdata::check(
        &resp.client_data_json,
        CeremonyType::Create,
        exp.challenge,
        exp.origins,
    )?;

    let bad = Error::new(ErrorCode::BadEncoding, "malformed attestation object");
    let att = cbor::decode(&resp.attestation_object).map_err(|_| bad)?;
    let (Some(Value::Text(fmt)), Some(Value::Map(stmt)), Some(Value::Bytes(auth_bytes))) = (
        att.get_text("fmt"),
        att.get_text("attStmt"),
        att.get_text("authData"),
    ) else {
        return Err(bad);
    };

    let auth = parse_auth_data(auth_bytes)?;
    check_auth_data(&auth, exp)?;
    let acd = auth.attested.as_ref().ok_or(Error::new(
        ErrorCode::BadEncoding,
        "no attested credential data",
    ))?;
    if acd.credential_id != resp.raw_id {
        return Err(Error::new(
            ErrorCode::CredentialId,
            "credential id does not match rawId",
        ));
    }
    if !allowed.contains(&acd.public_key.alg) {
        return Err(Error::new(
            ErrorCode::Algorithm,
            "algorithm was not requested",
        ));
    }

    let attestation = match fmt.as_str() {
        "none" if stmt.is_empty() => AttestationFormat::None,
        "none" => {
            return Err(Error::new(
                ErrorCode::Attestation,
                "\"none\" attStmt must be empty",
            ));
        }
        "packed" => {
            verify_packed_self(
                att.get_text("attStmt").unwrap(),
                &acd.public_key,
                auth_bytes,
                &resp.client_data_json,
            )?;
            AttestationFormat::PackedSelf
        }
        _ => {
            return Err(Error::new(
                ErrorCode::Attestation,
                "unsupported attestation format",
            ));
        }
    };

    Ok(Registration {
        credential: StoredCredential {
            id: acd.credential_id.clone(),
            alg: acd.public_key.alg,
            cose_key: acd.public_key_bytes.clone(),
            sign_count: auth.sign_count,
            transports: resp.transports.clone(),
            backup_eligible: auth.has(crate::authdata::BE),
            backed_up: auth.has(crate::authdata::BS),
        },
        user_verified: auth.has(UV),
        aaguid: acd.aaguid,
        attestation,
    })
}

fn verify_packed_self(
    stmt: &Value,
    key: &CredentialPublicKey,
    auth_data: &[u8],
    client_data_json: &[u8],
) -> Result<(), Error> {
    if stmt.get_text("x5c").is_some() {
        return Err(Error::new(
            ErrorCode::Attestation,
            "packed attestation with x5c is not supported",
        ));
    }
    let (Some(Value::Int(a)), Some(Value::Bytes(sig))) =
        (stmt.get_text("alg"), stmt.get_text("sig"))
    else {
        return Err(Error::new(
            ErrorCode::Attestation,
            "packed attStmt needs alg and sig",
        ));
    };
    if *a != key.alg.cose_id() {
        return Err(Error::new(
            ErrorCode::Attestation,
            "attStmt alg does not match the credential",
        ));
    }
    if !alg::verify(
        key.alg,
        &key.public_key,
        &signed_data(auth_data, client_data_json),
        sig,
    ) {
        return Err(Error::new(
            ErrorCode::Attestation,
            "self attestation signature is invalid",
        ));
    }
    Ok(())
}

pub fn verify_authentication(
    resp: &AuthenticationResponse,
    cred: &StoredCredential,
    exp: &Expectations,
    expected_user_handle: Option<&[u8]>,
) -> Result<Authentication, Error> {
    if resp.id != base64url::encode(&resp.raw_id) || resp.raw_id != cred.id {
        return Err(Error::new(
            ErrorCode::CredentialId,
            "response is for a different credential",
        ));
    }
    clientdata::check(
        &resp.client_data_json,
        CeremonyType::Get,
        exp.challenge,
        exp.origins,
    )?;
    let auth = parse_auth_data(&resp.authenticator_data)?;
    check_auth_data(&auth, exp)?;
    if auth.attested.is_some() {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "assertion carries attested credential data",
        ));
    }
    if let (Some(expected), Some(got)) = (expected_user_handle, &resp.user_handle) {
        if expected != got.as_slice() {
            return Err(Error::new(
                ErrorCode::UserHandle,
                "userHandle does not match",
            ));
        }
    }
    let key = CredentialPublicKey::from_cose_bytes(&cred.cose_key)
        .map_err(|_| Error::new(ErrorCode::Algorithm, "stored public key is unusable"))?;
    if key.alg != cred.alg {
        return Err(Error::new(ErrorCode::Algorithm, "stored alg mismatch"));
    }
    if !alg::verify(
        key.alg,
        &key.public_key,
        &signed_data(&resp.authenticator_data, &resp.client_data_json),
        &resp.signature,
    ) {
        return Err(Error::new(ErrorCode::Signature, "signature is invalid"));
    }
    // §7.2 step 22: a counter that doesn't move forward suggests a cloned authenticator.
    if (auth.sign_count != 0 || cred.sign_count != 0) && auth.sign_count <= cred.sign_count {
        return Err(Error::new(
            ErrorCode::SignCount,
            "signCount did not increase; possible clone",
        ));
    }
    Ok(Authentication {
        new_sign_count: auth.sign_count,
        user_verified: auth.has(UV),
        backed_up: auth.has(crate::authdata::BS),
    })
}

/// Hybrid sign-in: one ES256 and one ML-DSA credential must both sign the same challenge.
/// This is a policy over two ordinary passkeys, not a composite COSE algorithm.
pub fn verify_hybrid(
    responses: [&AuthenticationResponse; 2],
    creds: [&StoredCredential; 2],
    exp: &Expectations,
    expected_user_handle: Option<&[u8]>,
) -> Result<[Authentication; 2], Error> {
    if creds[0].id == creds[1].id {
        return Err(Error::new(
            ErrorCode::Hybrid,
            "hybrid needs two distinct credentials",
        ));
    }
    if creds.iter().filter(|c| c.alg.is_ml_dsa()).count() != 1 {
        return Err(Error::new(
            ErrorCode::Hybrid,
            "hybrid needs one ML-DSA and one ES256 credential",
        ));
    }
    Ok([
        verify_authentication(responses[0], creds[0], exp, expected_user_handle)?,
        verify_authentication(responses[1], creds[1], exp, expected_user_handle)?,
    ])
}
