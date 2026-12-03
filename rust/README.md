# mldsa-passkeys (Rust)

WebAuthn passkeys with ML-DSA (FIPS 204) credentials. The Rust port of the TypeScript library in the repo root, with the same checks and error codes.

- **ML-DSA written from scratch** (`src/mldsa/`) following FIPS 204: key generation from a 32-byte seed, pure ML-DSA signing (hedged or deterministic) and verification for ML-DSA-44/65/87. Keccak-f[1600] and SHAKE are also written here (`src/keccak.rs`).
- **Strict CBOR and JSON** parsers, COSE keys (AKP for ML-DSA, EC2 for ES256) with RFC 9679 thumbprints, authenticator data and `clientDataJSON` parsing.
- **Relying party verification** for registration, authentication and the hybrid ES256 + ML-DSA policy.
- **Software authenticator** that writes real WebAuthn bytes.

`no_std` + `alloc`. The `std` feature (on by default) only adds `OsRandom`, an OS random source via `getrandom`. Without it you pass your own `RandomSource`.

## What comes from crates

| Part                                                  | Source                                            |
| ----------------------------------------------------- | ------------------------------------------------- |
| ML-DSA, Keccak/SHAKE, CBOR, JSON, base64url, WebAuthn | this crate                                        |
| SHA-256                                               | [`sha2`](https://crates.io/crates/sha2)           |
| ES256 (P-256 ECDSA)                                   | [`p256`](https://crates.io/crates/p256)           |
| OS randomness (`std` only)                            | [`getrandom`](https://crates.io/crates/getrandom) |

## Example

```rust
use mldsa_passkeys::Alg;
use mldsa_passkeys::authenticator::{CreationOptions, OsRandom, RequestOptions, SoftwareAuthenticator};
use mldsa_passkeys::server::{Expectations, verify_authentication, verify_registration};

let mut authenticator = SoftwareAuthenticator::default();
let challenge = [7u8; 32]; // use 32 random bytes per ceremony
let exp = Expectations {
    challenge: &challenge,
    origins: &["https://example.com"],
    rp_id: "example.com",
    require_user_verification: true,
};

// Registration
let response = authenticator
    .create_credential(
        &mut OsRandom,
        &CreationOptions {
            rp_id: "example.com",
            user_id: b"user-1234",
            challenge: &challenge,
            algorithms: &[Alg::MlDsa65],
            exclude_credentials: &[],
            user_verification_required: true,
        },
        "https://example.com",
    )
    .unwrap();
let mut credential = verify_registration(&response, &exp, &[Alg::MlDsa65]).unwrap().credential;

// Sign-in
let assertion = authenticator
    .get_assertion(
        &mut OsRandom,
        &RequestOptions {
            rp_id: "example.com",
            challenge: &challenge,
            allow_credentials: &[],
            user_verification_required: true,
        },
        "https://example.com",
    )
    .unwrap();
let result = verify_authentication(&assertion, &credential, &exp, None).unwrap();
credential.sign_count = result.new_sign_count;
```

Responses from a browser come in as `credential.toJSON()`. Parse them with `json::parse` and `RegistrationResponse::from_value` / `AuthenticationResponse::from_value`. Every failure is an `Error` with an `ErrorCode` (`Challenge`, `Origin`, `RpId`, `Signature`, `SignCount`, ...).

The raw ML-DSA API is in `mldsa`: `keygen(&ML_DSA_65, &seed)`, `SigningKey::sign(msg, ctx, &rnd)`, `verify(&p, pk, msg, ctx, sig)`.

## Side channels

Secret-dependent ML-DSA arithmetic (NTT, reductions, `Power2Round`, `Decompose`, `MakeHint`, the norm checks) has no secret-dependent branches or table lookups. Challenge comparison uses a constant-time byte compare. The signing rejection loop does leak how many attempts it took, which is true of every ML-DSA implementation and allowed by FIPS 204. I haven't run this through a constant-time checker such as `dudect` or `ctgrind`, so treat "branch-free" as a design goal, not a verified property. Signing keys are zeroed on drop.

## Commands

```sh
cargo test                       # unit + integration tests, including the shared vectors in ../test/vectors
cargo clippy --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf   # no_std check
cargo run --release --example bench
cargo run --example gen_fixture  # rewrites ../test/vectors/interop/rust.json
```
