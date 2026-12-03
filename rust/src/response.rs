//! The JSON shapes browsers return from `credential.toJSON()`, decoded to bytes.

use crate::base64url;
use crate::error::{Error, ErrorCode};
use crate::json::{self, Json};
use alloc::string::String;
use alloc::vec::Vec;

const BAD: Error = Error::new(ErrorCode::BadEncoding, "malformed response JSON");

fn b64_field(obj: &Json, key: &'static str) -> Result<Vec<u8>, Error> {
    obj.get(key)
        .and_then(Json::as_str)
        .and_then(base64url::decode)
        .ok_or(BAD)
}

fn s(v: &str) -> Json {
    Json::String(v.into())
}

fn b(v: &[u8]) -> Json {
    Json::String(base64url::encode(v))
}

fn obj(entries: Vec<(&str, Json)>) -> Json {
    Json::Object(
        entries
            .into_iter()
            .map(|(k, v)| (String::from(k), v))
            .collect(),
    )
}

fn header(v: &Json) -> Result<(String, Vec<u8>, &Json), Error> {
    if v.get("type").and_then(Json::as_str) != Some("public-key") {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "type must be public-key",
        ));
    }
    let id = v.get("id").and_then(Json::as_str).ok_or(BAD)?;
    let raw_id = b64_field(v, "rawId")?;
    let response = v
        .get("response")
        .filter(|r| matches!(r, Json::Object(_)))
        .ok_or(BAD)?;
    Ok((id.into(), raw_id, response))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationResponse {
    /// `id` as sent; must equal base64url(rawId).
    pub id: String,
    pub raw_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub transports: Vec<String>,
}

impl RegistrationResponse {
    pub fn from_json(text: &[u8]) -> Result<Self, Error> {
        Self::from_value(&json::parse(text).ok_or(BAD)?)
    }

    pub fn from_value(v: &Json) -> Result<Self, Error> {
        let (id, raw_id, r) = header(v)?;
        let transports = match r.get("transports") {
            Some(Json::Array(a)) => a
                .iter()
                .filter_map(Json::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        };
        Ok(Self {
            id,
            raw_id,
            client_data_json: b64_field(r, "clientDataJSON")?,
            attestation_object: b64_field(r, "attestationObject")?,
            transports,
        })
    }

    pub fn to_json(&self) -> Json {
        obj(alloc::vec![
            ("id", s(&self.id)),
            ("rawId", b(&self.raw_id)),
            ("type", s("public-key")),
            (
                "response",
                obj(alloc::vec![
                    ("clientDataJSON", b(&self.client_data_json)),
                    ("attestationObject", b(&self.attestation_object)),
                    (
                        "transports",
                        Json::Array(self.transports.iter().map(|t| s(t)).collect())
                    ),
                ])
            ),
            ("authenticatorAttachment", s("platform")),
            ("clientExtensionResults", Json::Object(Vec::new())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResponse {
    pub id: String,
    pub raw_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

impl AuthenticationResponse {
    pub fn from_json(text: &[u8]) -> Result<Self, Error> {
        Self::from_value(&json::parse(text).ok_or(BAD)?)
    }

    pub fn from_value(v: &Json) -> Result<Self, Error> {
        let (id, raw_id, r) = header(v)?;
        let user_handle = match r.get("userHandle") {
            None | Some(Json::Null) => None,
            Some(Json::String(u)) => Some(base64url::decode(u).ok_or(BAD)?),
            Some(_) => return Err(BAD),
        };
        Ok(Self {
            id,
            raw_id,
            client_data_json: b64_field(r, "clientDataJSON")?,
            authenticator_data: b64_field(r, "authenticatorData")?,
            signature: b64_field(r, "signature")?,
            user_handle,
        })
    }

    pub fn to_json(&self) -> Json {
        let mut resp = alloc::vec![
            ("clientDataJSON", b(&self.client_data_json)),
            ("authenticatorData", b(&self.authenticator_data)),
            ("signature", b(&self.signature)),
        ];
        if let Some(u) = &self.user_handle {
            resp.push(("userHandle", b(u)));
        }
        obj(alloc::vec![
            ("id", s(&self.id)),
            ("rawId", b(&self.raw_id)),
            ("type", s("public-key")),
            ("response", obj(resp)),
            ("authenticatorAttachment", s("platform")),
            ("clientExtensionResults", Json::Object(Vec::new())),
        ])
    }
}
