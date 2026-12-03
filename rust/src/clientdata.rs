//! clientDataJSON (WebAuthn L3 §5.8.1).

use crate::ct::ct_eq;
use crate::error::{Error, ErrorCode};
use crate::json::{self, Json};
use crate::{base64url, json::Json as J};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyType {
    Create,
    Get,
}

impl CeremonyType {
    pub fn as_str(self) -> &'static str {
        match self {
            CeremonyType::Create => "webauthn.create",
            CeremonyType::Get => "webauthn.get",
        }
    }
}

/// Check type, challenge (as bytes, constant time), origin, and crossOrigin.
pub fn check(
    client_data_json: &[u8],
    ty: CeremonyType,
    challenge: &[u8],
    origins: &[&str],
) -> Result<(), Error> {
    let c = json::parse(client_data_json)
        .filter(|v| matches!(v, Json::Object(_)))
        .ok_or(Error::new(
            ErrorCode::ClientData,
            "clientDataJSON is not a JSON object",
        ))?;
    let field = |k| c.get(k).and_then(Json::as_str);
    let (Some(t), Some(ch), Some(origin)) = (field("type"), field("challenge"), field("origin"))
    else {
        return Err(Error::new(
            ErrorCode::ClientData,
            "missing type, challenge or origin",
        ));
    };
    if t != ty.as_str() {
        return Err(Error::new(ErrorCode::ClientData, "wrong ceremony type"));
    }
    let got = base64url::decode(ch).ok_or(Error::new(
        ErrorCode::Challenge,
        "challenge is not base64url",
    ))?;
    if !ct_eq(&got, challenge) {
        return Err(Error::new(ErrorCode::Challenge, "challenge does not match"));
    }
    if !origins.contains(&origin) {
        return Err(Error::new(ErrorCode::Origin, "unexpected origin"));
    }
    match c.get("crossOrigin") {
        None | Some(J::Bool(false)) => Ok(()),
        Some(J::Bool(true)) => Err(Error::new(
            ErrorCode::CrossOrigin,
            "cross-origin ceremonies are not accepted",
        )),
        Some(_) => Err(Error::new(
            ErrorCode::ClientData,
            "crossOrigin must be a boolean",
        )),
    }
}

/// What a browser would produce: `{"type","challenge","origin","crossOrigin":false}`.
pub fn build(ty: CeremonyType, challenge: &[u8], origin: &str) -> Vec<u8> {
    Json::Object(alloc::vec![
        (String::from("type"), Json::String(ty.as_str().into())),
        (
            String::from("challenge"),
            Json::String(base64url::encode(challenge))
        ),
        (String::from("origin"), Json::String(origin.into())),
        (String::from("crossOrigin"), Json::Bool(false)),
    ])
    .to_string()
    .into_bytes()
}
