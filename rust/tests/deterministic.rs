//! Deterministic signatures (rnd = 0^32) must match other implementations byte for byte.

mod common;
use common::{hex, load};
use mldsa_passkeys::mldsa::{self, ML_DSA_44, ML_DSA_65, ML_DSA_87};

#[test]
fn matches_every_generator() {
    let mut checked = 0;
    for entry in std::fs::read_dir(common::vectors_dir().join("interop")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let f = load(&format!("interop/{name}"));
        for v in f["deterministic"].as_array().unwrap() {
            let p = match v["alg"].as_str().unwrap() {
                "ML-DSA-44" => ML_DSA_44,
                "ML-DSA-65" => ML_DSA_65,
                _ => ML_DSA_87,
            };
            let seed: [u8; 32] = hex(v["seed"].as_str().unwrap()).try_into().unwrap();
            let msg = hex(v["message"].as_str().unwrap());
            let (sk, pk) = mldsa::keygen(&p, &seed);
            assert_eq!(
                pk,
                hex(v["publicKey"].as_str().unwrap()),
                "{name} {}",
                p.name
            );
            let sig = sk.sign(&msg, b"", &[0u8; 32]).unwrap();
            assert_eq!(
                sig,
                hex(v["signature"].as_str().unwrap()),
                "{name} {}",
                p.name
            );
            assert!(mldsa::verify(&p, &pk, &msg, b"", &sig));
            checked += 1;
        }
    }
    assert!(checked >= 3);
}
