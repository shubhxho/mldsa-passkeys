# mldsa-passkeys (C++)

WebAuthn passkeys with ML-DSA (FIPS 204) credentials, in C++20. Same scope and error codes as the TypeScript and Rust versions.

- **ML-DSA written from scratch** (`src/mldsa.cpp`) following FIPS 204: key generation from a 32-byte seed, pure ML-DSA signing (hedged or deterministic) and verification for ML-DSA-44/65/87.
- **Keccak/SHAKE and SHA-256** written from the specs (`src/hash.cpp`).
- **Strict CBOR and JSON**, base64url, COSE keys (AKP and EC2) with RFC 9679 thumbprints, authenticator data and `clientDataJSON`.
- **Relying party verification** for registration, authentication and the hybrid ES256 + ML-DSA policy.
- **Software authenticator** that writes real WebAuthn bytes.

Low level by design. The API takes `std::span` views, the library is built with `-fno-exceptions`, and failures come back as `Result<T>` (a value or an `Error{code, detail}`) or as a `std::variant` holding an error enum. Secret buffers are wiped on destruction.

## Dependencies

| Part                                                           | Source                |
| -------------------------------------------------------------- | --------------------- |
| ML-DSA, Keccak/SHAKE, SHA-256, CBOR, JSON, base64url, WebAuthn | this directory        |
| ES256 (P-256 ECDSA) sign/verify, P-256 point multiplication    | OpenSSL 3 `libcrypto` |
| Random bytes                                                   | OpenSSL `RAND_bytes`  |

Only ES256 and randomness go through OpenSSL. ML-DSA never touches it.

## Build

Needs a C++20 compiler, CMake 3.20+ and OpenSSL 3 development headers (`libssl-dev` on Debian/Ubuntu).

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# AddressSanitizer + UndefinedBehaviorSanitizer
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DMLDSA_PK_SANITIZE=ON
cmake --build build-asan && ctest --test-dir build-asan

./build/bench 2000       # timings
./build/gen_fixture      # rewrites ../test/vectors/interop/cpp.json
```

Everything compiles with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror`.

## Example

```cpp
#include "mldsa_passkeys/webauthn.hpp"
using namespace mldsa_pk;

SoftwareAuthenticator authenticator;
Bytes challenge(32);
random_bytes(challenge);
Bytes user{'u', '1'};

auto created = authenticator.create({"example.com", user, challenge, {Alg::MlDsa65}, {}, true}, "https://example.com");
auto& response = std::get<RegistrationResponse>(created);

Expectations exp{challenge, {"https://example.com"}, "example.com", true};
Alg allowed[] = {Alg::MlDsa65};
auto reg = verify_registration(response, exp, allowed);
if (!reg) { /* reg.error().code, reg.error().detail */ }
StoredCredential cred = reg.value().credential;

auto got = authenticator.get({"example.com", challenge, {}, true}, "https://example.com");
auto login = verify_authentication(std::get<AuthenticationResponse>(got), cred, exp);
if (login) cred.sign_count = login.value().new_sign_count;
```

Browser responses (`credential.toJSON()`) parse with `json::parse` followed by `RegistrationResponse::from_json` / `AuthenticationResponse::from_json`. The raw ML-DSA API is `mldsa::keygen`, `SigningKey::sign` and `mldsa::verify` in `mldsa_passkeys/mldsa.hpp`.

## Tests

- `test_primitives`: SHA-256 (FIPS 180 examples, including a million `a`s), SHAKE, base64url (RFC 4648), CBOR rows from RFC 8949 Appendix A plus malformed input, JSON, the NTT round trip, and `Decompose` against the spec definition.
- `test_mldsa`: sizes, RFC 9964 zero-seed keys and signatures (verify, plus tampered signature and message), COSE key thumbprints, deterministic signatures from every `interop/*.json`, and contexts.
- `test_webauthn`: ceremonies for every algorithm, the ES256 key from RFC 6979 A.2.5, packed self attestation, JSON round trips, every rejection path, zero counters, hybrid, and the authenticator's origin checks.
- `test_interop`: the Chrome fixtures, plus the TypeScript and Rust fixtures, each verified and then rejected after a flipped signature bit.

## Side channels

ML-DSA arithmetic on secret values is branch-free, with no secret-indexed tables. The signing rejection loop leaks how many attempts it took, as with every ML-DSA implementation. None of this has been checked with a constant-time tool. `-O3` compilers are free to reintroduce branches, so treat it as a design goal, not a guarantee.
