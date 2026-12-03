/// Why a registration or authentication response was rejected. Mirrors the TypeScript codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    BadEncoding,
    ClientData,
    Challenge,
    Origin,
    CrossOrigin,
    RpId,
    UserPresence,
    UserVerification,
    Algorithm,
    Attestation,
    CredentialId,
    UserHandle,
    Signature,
    SignCount,
    Hybrid,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        use ErrorCode::*;
        match self {
            BadEncoding => "bad-encoding",
            ClientData => "client-data",
            Challenge => "challenge",
            Origin => "origin",
            CrossOrigin => "cross-origin",
            RpId => "rp-id",
            UserPresence => "user-presence",
            UserVerification => "user-verification",
            Algorithm => "algorithm",
            Attestation => "attestation",
            CredentialId => "credential-id",
            UserHandle => "user-handle",
            Signature => "signature",
            SignCount => "sign-count",
            Hybrid => "hybrid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub detail: &'static str,
}

impl Error {
    pub const fn new(code: ErrorCode, detail: &'static str) -> Self {
        Self { code, detail }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl core::error::Error for Error {}
