//! RFC 9964 Appendix A examples (extracted to test/vectors/rfc9964.json).

mod common;
use common::{hex, load};
use mldsa_passkeys::mldsa::{self, ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};

fn params(alg: &str) -> Params {
    match alg {
        "ML-DSA-44" => ML_DSA_44,
        "ML-DSA-65" => ML_DSA_65,
        "ML-DSA-87" => ML_DSA_87,
        _ => panic!("{alg}"),
    }
}

fn each_vector(f: impl Fn(&serde_json::Value)) {
    let v = load("rfc9964.json");
    for kind in ["jose", "cose"] {
        for vec in v[kind].as_array().unwrap() {
            f(vec);
        }
    }
}

#[test]
fn zero_seed_derives_published_public_key() {
    each_vector(|v| {
        let p = params(v["alg"].as_str().unwrap());
        let seed: [u8; 32] = hex(v["seed"].as_str().unwrap()).try_into().unwrap();
        let (_, pk) = mldsa::keygen(&p, &seed);
        assert_eq!(pk, hex(v["publicKey"].as_str().unwrap()), "{}", p.name);
    });
}

#[test]
fn published_signatures_verify_and_tampering_fails() {
    each_vector(|v| {
        let p = params(v["alg"].as_str().unwrap());
        let pk = hex(v["publicKey"].as_str().unwrap());
        let msg = hex(v["toBeSigned"].as_str().unwrap());
        let sig = hex(v["signature"].as_str().unwrap());
        assert!(mldsa::verify(&p, &pk, &msg, b"", &sig), "{}", p.name);

        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!mldsa::verify(&p, &pk, &msg, b"", &bad));
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 1;
        assert!(!mldsa::verify(&p, &pk, &bad_msg, b"", &sig));
        // Flip a bit in the hint section too.
        let mut bad_hint = sig.clone();
        let n = bad_hint.len();
        bad_hint[n - 1] ^= 1;
        assert!(!mldsa::verify(&p, &pk, &msg, b"", &bad_hint));
    });
}

#[test]
fn cose_key_examples_and_thumbprints() {
    use mldsa_passkeys::Alg;
    use mldsa_passkeys::cbor::{self, Value};
    use mldsa_passkeys::cose::{CoseKeyError, CredentialPublicKey};
    let v = load("rfc9964.json");
    for vec in v["cose"].as_array().unwrap() {
        let alg = Alg::from_name(vec["alg"].as_str().unwrap()).unwrap();
        let key = cbor::decode(&hex(vec["coseKey"].as_str().unwrap())).unwrap();
        assert_eq!(key.get_int(1), Some(&Value::Int(7)));
        assert_eq!(key.get_int(3), Some(&Value::Int(alg.cose_id())));
        // The example is a private key, which a credential must never carry.
        assert_eq!(
            CredentialPublicKey::from_cose(&key),
            Err(CoseKeyError::PrivateKeyMaterial)
        );
        let public = CredentialPublicKey {
            alg,
            public_key: hex(vec["publicKey"].as_str().unwrap()),
        };
        assert_eq!(
            Some(&Value::Bytes(public.thumbprint().to_vec())),
            key.get_int(2)
        );
        assert_eq!(
            CredentialPublicKey::from_cose_bytes(&public.to_cose()).unwrap(),
            public
        );
    }
}
