//! Ceremonies between the software authenticator and the verifier, and every rejection path.

use mldsa_passkeys::authenticator::{
    CreationOptions, OsRandom, RequestOptions, SoftwareAuthenticator,
};
use mldsa_passkeys::cbor::{self, Value};
use mldsa_passkeys::response::{AuthenticationResponse, RegistrationResponse};
use mldsa_passkeys::server::{
    AttestationFormat, Expectations, StoredCredential, verify_authentication, verify_hybrid,
    verify_registration,
};
use mldsa_passkeys::{Alg, ErrorCode, authdata, base64url, json};

type Entries = Vec<(Value, Value)>;

const RP: &str = "example.com";
const ORIGIN: &str = "https://example.com";
const USER: &[u8] = b"user-1234";
const CHALLENGE: &[u8] = &[7u8; 32];

fn exp(challenge: &[u8]) -> Expectations<'_> {
    Expectations {
        challenge,
        origins: &[ORIGIN],
        rp_id: RP,
        require_user_verification: true,
    }
}

fn register(auth: &mut SoftwareAuthenticator, alg: Alg) -> RegistrationResponse {
    let opts = CreationOptions {
        rp_id: RP,
        user_id: USER,
        challenge: CHALLENGE,
        algorithms: &[alg],
        exclude_credentials: &[],
        user_verification_required: true,
    };
    auth.create_credential(&mut OsRandom, &opts, ORIGIN)
        .unwrap()
}

fn enrol(alg: Alg) -> (SoftwareAuthenticator, StoredCredential) {
    let mut auth = SoftwareAuthenticator::default();
    let r = register(&mut auth, alg);
    let cred = verify_registration(&r, &exp(CHALLENGE), &[alg])
        .unwrap()
        .credential;
    (auth, cred)
}

fn assert_(auth: &mut SoftwareAuthenticator, challenge: &[u8]) -> AuthenticationResponse {
    let opts = RequestOptions {
        rp_id: RP,
        challenge,
        allow_credentials: &[],
        user_verification_required: true,
    };
    auth.get_assertion(&mut OsRandom, &opts, ORIGIN).unwrap()
}

fn code<T: std::fmt::Debug>(r: Result<T, mldsa_passkeys::Error>) -> ErrorCode {
    r.unwrap_err().code
}

fn rewrite_client_data(cdj: &[u8], key: &str, value: json::Json) -> Vec<u8> {
    let json::Json::Object(mut m) = json::parse(cdj).unwrap() else {
        panic!()
    };
    match m.iter_mut().find(|(k, _)| k == key) {
        Some(e) => e.1 = value,
        None => m.push((key.into(), value)),
    }
    json::Json::Object(m).to_string().into_bytes()
}

#[test]
fn register_and_sign_in_with_every_algorithm() {
    for alg in Alg::ALL {
        let (mut auth, cred) = enrol(alg);
        assert_eq!(cred.alg, alg);
        let a = assert_(&mut auth, &[9u8; 32]);
        if let Some(p) = alg.ml_dsa_params() {
            assert_eq!(a.signature.len(), p.signature_bytes());
        }
        let r = verify_authentication(&a, &cred, &exp(&[9u8; 32]), Some(USER)).unwrap();
        assert_eq!(r.new_sign_count, 1);
        assert!(r.user_verified);
    }
}

#[test]
fn packed_self_attestation() {
    let mut auth = SoftwareAuthenticator {
        attestation: AttestationFormat::PackedSelf,
        ..Default::default()
    };
    let r = register(&mut auth, Alg::MlDsa65);
    assert_eq!(
        verify_registration(&r, &exp(CHALLENGE), &[Alg::MlDsa65])
            .unwrap()
            .attestation,
        AttestationFormat::PackedSelf
    );
}

#[test]
fn json_round_trip_of_responses() {
    let mut auth = SoftwareAuthenticator::default();
    let r = register(&mut auth, Alg::MlDsa44);
    assert_eq!(
        RegistrationResponse::from_json(r.to_json().to_string().as_bytes()).unwrap(),
        r
    );
    let a = assert_(&mut auth, CHALLENGE);
    assert_eq!(
        AuthenticationResponse::from_json(a.to_json().to_string().as_bytes()).unwrap(),
        a
    );
}

#[test]
fn registration_rejections() {
    let mut auth = SoftwareAuthenticator::default();
    let r = register(&mut auth, Alg::MlDsa44);
    let ok = |r: &RegistrationResponse| verify_registration(r, &exp(CHALLENGE), &[Alg::MlDsa44]);
    assert!(ok(&r).is_ok());

    assert_eq!(
        code(verify_registration(&r, &exp(&[0u8; 32]), &[Alg::MlDsa44])),
        ErrorCode::Challenge
    );
    assert_eq!(
        code(verify_registration(&r, &exp(CHALLENGE), &[Alg::MlDsa87])),
        ErrorCode::Algorithm
    );
    let other_rp = Expectations {
        rp_id: "other.com",
        ..exp(CHALLENGE)
    };
    assert_eq!(
        code(verify_registration(&r, &other_rp, &[Alg::MlDsa44])),
        ErrorCode::RpId
    );

    let with = |key: &str, v: json::Json| RegistrationResponse {
        client_data_json: rewrite_client_data(&r.client_data_json, key, v),
        ..r.clone()
    };
    assert_eq!(
        code(ok(&with(
            "origin",
            json::Json::String("https://evil.example".into())
        ))),
        ErrorCode::Origin
    );
    assert_eq!(
        code(ok(&with("type", json::Json::String("webauthn.get".into())))),
        ErrorCode::ClientData
    );
    assert_eq!(
        code(ok(&with("crossOrigin", json::Json::Bool(true)))),
        ErrorCode::CrossOrigin
    );

    let other_id = RegistrationResponse {
        id: base64url::encode(&[1; 16]),
        raw_id: vec![1; 16],
        ..r.clone()
    };
    assert_eq!(code(ok(&other_id)), ErrorCode::CredentialId);

    // Edit the attestation object.
    let att = cbor::decode(&r.attestation_object).unwrap();
    let Value::Map(entries) = att else { panic!() };
    let edit = |f: &dyn Fn(&mut Entries)| {
        let mut m = entries.clone();
        f(&mut m);
        RegistrationResponse {
            attestation_object: cbor::encode(&Value::Map(m)),
            ..r.clone()
        }
    };
    let set = |m: &mut Vec<(Value, Value)>, k: &str, v: Value| {
        m.iter_mut()
            .find(|(key, _)| *key == Value::Text(k.into()))
            .unwrap()
            .1 = v;
    };
    assert_eq!(
        code(ok(&edit(&|m| set(m, "fmt", Value::Text("tpm".into()))))),
        ErrorCode::Attestation
    );
    assert_eq!(
        code(ok(&edit(&|m| set(
            m,
            "attStmt",
            Value::Map(vec![(Value::Text("sig".into()), Value::Bytes(vec![0; 4]))])
        )))),
        ErrorCode::Attestation
    );
    let auth_bytes = match att_get(&entries, "authData") {
        Value::Bytes(b) => b,
        _ => panic!(),
    };
    let mut trailing = auth_bytes.clone();
    trailing.push(0);
    assert_eq!(
        code(ok(&edit(&|m| set(
            m,
            "authData",
            Value::Bytes(trailing.clone())
        )))),
        ErrorCode::BadEncoding
    );

    // A COSE key with private material, wrong kty, or wrong length.
    let parsed = authdata::AuthenticatorData::parse(&auth_bytes).unwrap();
    let key_bytes = parsed.attested.as_ref().unwrap().public_key_bytes.clone();
    let prefix = &auth_bytes[..auth_bytes.len() - key_bytes.len()];
    for (label, value) in [
        (-2, Value::Bytes(vec![0; 32])),
        (1, Value::Int(2)),
        (-1, Value::Bytes(vec![0; 1311])),
    ] {
        let Value::Map(mut k) = cbor::decode(&key_bytes).unwrap() else {
            panic!()
        };
        match k.iter_mut().find(|(l, _)| *l == Value::Int(label)) {
            Some(e) => e.1 = value,
            None => k.push((Value::Int(label), value)),
        }
        let mut ad = prefix.to_vec();
        ad.extend_from_slice(&cbor::encode(&Value::Map(k)));
        assert_eq!(
            code(ok(&edit(&|m| set(m, "authData", Value::Bytes(ad.clone()))))),
            ErrorCode::Algorithm,
            "label {label}"
        );
    }

    // UV missing.
    let mut no_uv = SoftwareAuthenticator {
        user_verification: false,
        ..Default::default()
    };
    let opts = CreationOptions {
        rp_id: RP,
        user_id: USER,
        challenge: CHALLENGE,
        algorithms: &[Alg::MlDsa44],
        exclude_credentials: &[],
        user_verification_required: false,
    };
    let r = no_uv
        .create_credential(&mut OsRandom, &opts, ORIGIN)
        .unwrap();
    assert_eq!(code(ok(&r)), ErrorCode::UserVerification);
    let relaxed = Expectations {
        require_user_verification: false,
        ..exp(CHALLENGE)
    };
    assert!(verify_registration(&r, &relaxed, &[Alg::MlDsa44]).is_ok());
}

fn att_get(m: &[(Value, Value)], k: &str) -> Value {
    m.iter()
        .find(|(key, _)| *key == Value::Text(k.into()))
        .unwrap()
        .1
        .clone()
}

#[test]
fn authentication_rejections() {
    let (mut auth, cred) = enrol(Alg::MlDsa65);
    let a = assert_(&mut auth, CHALLENGE);
    let v =
        |a: &AuthenticationResponse| verify_authentication(a, &cred, &exp(CHALLENGE), Some(USER));
    assert!(v(&a).is_ok());

    let mut bad = a.clone();
    bad.signature[10] ^= 0x80;
    assert_eq!(code(v(&bad)), ErrorCode::Signature);
    let mut bad = a.clone();
    bad.signature.pop();
    assert_eq!(code(v(&bad)), ErrorCode::Signature);
    let mut bad = a.clone();
    bad.authenticator_data[36] += 1;
    assert_eq!(code(v(&bad)), ErrorCode::Signature);

    assert_eq!(
        code(verify_authentication(&a, &cred, &exp(&[1u8; 32]), None)),
        ErrorCode::Challenge
    );
    let other = Expectations {
        rp_id: "example.org",
        ..exp(CHALLENGE)
    };
    assert_eq!(
        code(verify_authentication(&a, &cred, &other, None)),
        ErrorCode::RpId
    );
    assert_eq!(
        code(verify_authentication(
            &a,
            &cred,
            &exp(CHALLENGE),
            Some(b"someone-else")
        )),
        ErrorCode::UserHandle
    );

    let with = |key: &str, val: json::Json| AuthenticationResponse {
        client_data_json: rewrite_client_data(&a.client_data_json, key, val),
        ..a.clone()
    };
    assert_eq!(
        code(v(&with(
            "origin",
            json::Json::String("https://evil.example".into())
        ))),
        ErrorCode::Origin
    );
    assert_eq!(
        code(v(&with(
            "type",
            json::Json::String("webauthn.create".into())
        ))),
        ErrorCode::ClientData
    );

    // Counter regression: replaying against a credential that already saw count 1.
    let seen = StoredCredential {
        sign_count: 1,
        ..cred.clone()
    };
    assert_eq!(
        code(verify_authentication(&a, &seen, &exp(CHALLENGE), None)),
        ErrorCode::SignCount
    );

    // Signed by a different credential.
    let (mut other_auth, _) = enrol(Alg::MlDsa65);
    let mut forged = assert_(&mut other_auth, CHALLENGE);
    forged.id = a.id.clone();
    forged.raw_id = a.raw_id.clone();
    assert_eq!(code(v(&forged)), ErrorCode::Signature);

    // UP cleared but correctly signed.
    let mut ad = a.authenticator_data.clone();
    ad[32] &= !authdata::UP;
    let sc = &auth.credentials[0];
    let mut msg = ad.clone();
    use sha2::Digest;
    msg.extend_from_slice(&sha2::Sha256::digest(&a.client_data_json));
    let resigned = AuthenticationResponse {
        authenticator_data: ad,
        signature: sc.key.sign(&msg, &[0; 32]),
        ..a.clone()
    };
    assert_eq!(code(v(&resigned)), ErrorCode::UserPresence);
}

#[test]
fn zero_counter_is_allowed() {
    let mut auth = SoftwareAuthenticator {
        counter: false,
        ..Default::default()
    };
    let r = register(&mut auth, Alg::MlDsa44);
    let cred = verify_registration(&r, &exp(CHALLENGE), &[Alg::MlDsa44])
        .unwrap()
        .credential;
    let a = assert_(&mut auth, CHALLENGE);
    assert_eq!(
        verify_authentication(&a, &cred, &exp(CHALLENGE), None)
            .unwrap()
            .new_sign_count,
        0
    );
}

#[test]
fn hybrid_needs_both() {
    let mut auth = SoftwareAuthenticator::default();
    let c1 = verify_registration(
        &register(&mut auth, Alg::Es256),
        &exp(CHALLENGE),
        &[Alg::Es256],
    )
    .unwrap()
    .credential;
    let c2 = verify_registration(
        &register(&mut auth, Alg::MlDsa65),
        &exp(CHALLENGE),
        &[Alg::MlDsa65],
    )
    .unwrap()
    .credential;
    let sign = |auth: &mut SoftwareAuthenticator, id: &Vec<u8>| {
        let allow = [id.clone()];
        let opts = RequestOptions {
            rp_id: RP,
            challenge: CHALLENGE,
            allow_credentials: &allow,
            user_verification_required: true,
        };
        auth.get_assertion(&mut OsRandom, &opts, ORIGIN).unwrap()
    };
    let a1 = sign(&mut auth, &c1.id);
    let mut a2 = sign(&mut auth, &c2.id);
    assert!(verify_hybrid([&a1, &a2], [&c1, &c2], &exp(CHALLENGE), None).is_ok());
    assert_eq!(
        code(verify_hybrid([&a1, &a1], [&c1, &c1], &exp(CHALLENGE), None)),
        ErrorCode::Hybrid
    );
    a2.signature[0] ^= 1;
    assert_eq!(
        code(verify_hybrid([&a1, &a2], [&c1, &c2], &exp(CHALLENGE), None)),
        ErrorCode::Signature
    );
}

#[test]
fn authenticator_acts_like_a_browser() {
    let mut auth = SoftwareAuthenticator {
        supported: vec![Alg::MlDsa87, Alg::Es256],
        ..Default::default()
    };
    let mut opts = CreationOptions {
        rp_id: "bank.com",
        user_id: USER,
        challenge: CHALLENGE,
        algorithms: &[Alg::MlDsa65, Alg::MlDsa87],
        exclude_credentials: &[],
        user_verification_required: true,
    };
    assert!(
        auth.create_credential(&mut OsRandom, &opts, ORIGIN)
            .is_err()
    );
    opts.rp_id = RP;
    let r = auth
        .create_credential(&mut OsRandom, &opts, ORIGIN)
        .unwrap();
    let reg = verify_registration(&r, &exp(CHALLENGE), &[Alg::MlDsa65, Alg::MlDsa87]).unwrap();
    assert_eq!(reg.credential.alg, Alg::MlDsa87);
    let excl = [reg.credential.id.clone()];
    opts.exclude_credentials = &excl;
    assert_eq!(
        auth.create_credential(&mut OsRandom, &opts, ORIGIN).err(),
        Some(mldsa_passkeys::authenticator::AuthenticatorError::InvalidState)
    );
}
