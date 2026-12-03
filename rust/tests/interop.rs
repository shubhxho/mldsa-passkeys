//! Responses produced elsewhere (TypeScript, C++, Chrome) must verify here, and fail with a
//! flipped signature bit.

mod common;
use common::load;
use mldsa_passkeys::response::{AuthenticationResponse, RegistrationResponse};
use mldsa_passkeys::server::{Expectations, verify_authentication, verify_registration};
use mldsa_passkeys::{Alg, ErrorCode, base64url, json};

fn to_json(v: &serde_json::Value) -> json::Json {
    json::parse(v.to_string().as_bytes()).unwrap()
}

/// Verify one registration + authentication pair; returns the error code if tampering is applied.
fn run(origin: &str, rp_id: &str, v: &serde_json::Value, flip_sig: bool) -> Result<(), ErrorCode> {
    let alg = Alg::from_name(v["alg"].as_str().unwrap()).unwrap();
    let reg = RegistrationResponse::from_value(&to_json(&v["registration"]["response"])).unwrap();
    let reg_challenge =
        base64url::decode(v["registration"]["challenge"].as_str().unwrap()).unwrap();
    let exp = Expectations {
        challenge: &reg_challenge,
        origins: &[origin],
        rp_id,
        require_user_verification: true,
    };
    let registered = verify_registration(&reg, &exp, &[alg]).map_err(|e| e.code)?;
    assert_eq!(registered.credential.alg, alg);

    let mut auth =
        AuthenticationResponse::from_value(&to_json(&v["authentication"]["response"])).unwrap();
    if flip_sig {
        let mid = auth.signature.len() / 2;
        auth.signature[mid] ^= 1;
    }
    let auth_challenge =
        base64url::decode(v["authentication"]["challenge"].as_str().unwrap()).unwrap();
    let exp = Expectations {
        challenge: &auth_challenge,
        ..exp
    };
    let user_handle = v["userHandle"]
        .as_str()
        .map(|u| base64url::decode(u).unwrap());
    let result = verify_authentication(&auth, &registered.credential, &exp, user_handle.as_deref())
        .map_err(|e| e.code)?;
    assert!(result.new_sign_count > registered.credential.sign_count);
    Ok(())
}

fn check_file(name: &str, list_key: &str) -> usize {
    let f = load(name);
    let origin = f["origin"].as_str().unwrap();
    let rp_id = f["rpId"].as_str().unwrap();
    let list = f[list_key].as_array().unwrap();
    for v in list {
        run(origin, rp_id, v, false).unwrap_or_else(|e| panic!("{name} {}: {e:?}", v["alg"]));
        assert_eq!(
            run(origin, rp_id, v, true),
            Err(ErrorCode::Signature),
            "{name} {}",
            v["alg"]
        );
    }
    list.len()
}

#[test]
fn chrome_virtual_authenticator() {
    assert_eq!(
        check_file("chrome-virtual-authenticator.json", "vectors"),
        3
    );
}

#[test]
fn other_implementations() {
    let mut generators = Vec::new();
    for entry in std::fs::read_dir(common::vectors_dir().join("interop")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name == "rust.json" {
            continue; // our own output; covered by the round-trip tests
        }
        assert_eq!(
            check_file(&format!("interop/{name}"), "ceremonies"),
            4,
            "{name}"
        );
        generators.push(name);
    }
    for expected in ["typescript.json", "cpp.json"] {
        assert!(
            generators.iter().any(|g| g == expected),
            "missing {expected}"
        );
    }
}
