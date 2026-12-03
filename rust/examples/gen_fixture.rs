//! Writes ../test/vectors/interop/rust.json: ceremonies from this crate's software
//! authenticator plus deterministic ML-DSA signatures, for the other implementations to check.
//!
//!     cargo run --example gen_fixture

use mldsa_passkeys::authenticator::{
    CreationOptions, OsRandom, RandomSource, RequestOptions, SoftwareAuthenticator,
};
use mldsa_passkeys::json::Json;
use mldsa_passkeys::{Alg, base64url, mldsa};

fn s(v: impl Into<String>) -> Json {
    Json::String(v.into())
}

fn obj(e: Vec<(&str, Json)>) -> Json {
    Json::Object(e.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let (rp_id, origin) = ("example.com", "https://example.com");
    let mut ceremonies = Vec::new();
    for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87, Alg::Es256] {
        let mut auth = SoftwareAuthenticator {
            supported: vec![alg],
            ..Default::default()
        };
        let user = format!("rust-user-{}", alg.name()).into_bytes();
        let (mut c1, mut c2) = ([0u8; 32], [0u8; 32]);
        OsRandom.fill(&mut c1);
        OsRandom.fill(&mut c2);
        let reg = auth
            .create_credential(
                &mut OsRandom,
                &CreationOptions {
                    rp_id,
                    user_id: &user,
                    challenge: &c1,
                    algorithms: &[alg],
                    exclude_credentials: &[],
                    user_verification_required: true,
                },
                origin,
            )
            .unwrap();
        let login = auth
            .get_assertion(
                &mut OsRandom,
                &RequestOptions {
                    rp_id,
                    challenge: &c2,
                    allow_credentials: &[],
                    user_verification_required: true,
                },
                origin,
            )
            .unwrap();
        ceremonies.push(obj(vec![
            ("alg", s(alg.name())),
            ("userHandle", s(base64url::encode(&user))),
            (
                "registration",
                obj(vec![
                    ("challenge", s(base64url::encode(&c1))),
                    ("response", reg.to_json()),
                ]),
            ),
            (
                "authentication",
                obj(vec![
                    ("challenge", s(base64url::encode(&c2))),
                    ("response", login.to_json()),
                ]),
            ),
        ]));
    }

    let deterministic = [mldsa::ML_DSA_44, mldsa::ML_DSA_65, mldsa::ML_DSA_87]
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let seed: [u8; 32] = core::array::from_fn(|j| (j * 13 + i + 1) as u8);
            let msg = format!("rust interop message for {}", p.name).into_bytes();
            let (sk, pk) = mldsa::keygen(p, &seed);
            let sig = sk.sign(&msg, b"", &[0; 32]).unwrap();
            obj(vec![
                ("alg", s(p.name)),
                ("seed", s(hex(&seed))),
                ("message", s(hex(&msg))),
                ("publicKey", s(hex(&pk))),
                ("signature", s(hex(&sig))),
            ])
        })
        .collect();

    let out = obj(vec![
        ("generator", s("rust")),
        ("rpId", s(rp_id)),
        ("origin", s(origin)),
        ("ceremonies", Json::Array(ceremonies)),
        ("deterministic", Json::Array(deterministic)),
    ]);
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test/vectors/interop/rust.json"
    );
    std::fs::write(path, out.to_string() + "\n").unwrap();
    println!("wrote {path}");
}
