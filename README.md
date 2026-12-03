# mldsa-passkeys

WebAuthn passkeys with ML-DSA (FIPS 204) credentials, in TypeScript.

- **Server side:** ceremony options, plus verification of registration and authentication responses for ML-DSA-44, ML-DSA-65 and ML-DSA-87 (and ES256, so you can keep a classical fallback).
- **Software authenticator:** creates ML-DSA credentials and assertions in the real WebAuthn byte formats. Use it for tests, or anywhere you don't have an authenticator that does ML-DSA.
- **Demo:** a small Hono server and a page that registers and signs in end to end.

The ML-DSA math comes from [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum). This repo handles the WebAuthn and COSE parts around it: CBOR, COSE keys, authenticator data, client data, and the checks a relying party has to make.

## Status

Experimental. Nobody has audited this code. Don't put it in front of real accounts without your own review.

Client support is early. Chrome's virtual authenticator creates ML-DSA passkeys, and this repo's tests verify credentials it produced (Chrome 156, see `test/vectors/chrome-virtual-authenticator.json`). [1Password announced](https://1password.com/blog/post-quantum-passkeys) ML-DSA passkey support in October 2026. Most platform authenticators and hardware keys still only do ES256, so in practice you'd offer ML-DSA alongside ES256 rather than instead of it.

The COSE identifiers are final: [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (published May 2026, formerly `draft-ietf-cose-dilithium`). How ML-DSA fits into WebAuthn attestation is still being worked out ([draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/)). This library accepts `none` and self-signed `packed` attestation only.

## Quick start

It isn't published to npm yet, so clone the repo:

```sh
npm install
npm test
npm run demo        # http://localhost:3000
```

The demo uses the software authenticator by default and keeps its keys in `localStorage`. Tick "Use the browser's WebAuthn instead" to go through `navigator.credentials` instead. In Chrome you can add a virtual authenticator under DevTools → More tools → WebAuthn.

## Usage

### Relying party

```ts
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from 'mldsa-passkeys';

// Registration
const options = generateRegistrationOptions({
  rpId: 'example.com',
  rpName: 'Example',
  userId: user.handle, // 1-64 random bytes, not an email
  userName: user.email,
  algorithms: ['ML-DSA-65', 'ML-DSA-44', 'ML-DSA-87', 'ES256'], // preference order
});
// Send options to the browser, keep options.challenge server-side.

const { credential } = verifyRegistrationResponse({
  response, // credential.toJSON() from the browser
  expectedChallenge: options.challenge,
  expectedOrigin: 'https://example.com',
  expectedRpId: 'example.com',
  allowedAlgorithms: ['ML-DSA-65', 'ML-DSA-44', 'ML-DSA-87', 'ES256'],
});
// Store credential: { id, alg, publicKey (COSE_Key bytes), signCount, ... }

// Sign-in
const req = generateAuthenticationOptions({ rpId: 'example.com' });
const result = verifyAuthenticationResponse({
  response,
  credential: storedCredential,
  expectedChallenge: req.challenge,
  expectedOrigin: 'https://example.com',
  expectedRpId: 'example.com',
});
storedCredential.signCount = result.newSignCount;
```

Every check that fails throws a `VerificationError` with a stable `code`, such as `challenge`, `origin`, `rp-id`, `signature` or `sign-count`.

### Software authenticator

```ts
import { SoftwareAuthenticator } from 'mldsa-passkeys';

const authenticator = new SoftwareAuthenticator(); // ML-DSA-44/65/87 and ES256
const response = authenticator.createCredential(options, 'https://example.com');
const assertion = authenticator.getAssertion(req, 'https://example.com');
```

It does the browser's part as well. It builds `clientDataJSON`, refuses an RP ID that doesn't match the origin, picks the first requested algorithm it supports, and respects `excludeCredentials`. Private keys are kept as the 32-byte seed, as RFC 9964 §4 specifies, and expanded only when signing. Keys stay in memory unless you call `exportCredentials()`.

### Hybrid (ES256 + ML-DSA)

`verifyHybridAuthentication` takes two assertions over the same challenge, one from an ES256 credential and one from an ML-DSA credential, and passes only if both verify. That way a break in either algorithm alone isn't enough. It's a policy built from two ordinary passkeys, not a composite COSE algorithm. Composite signatures are still being specified, so this repo doesn't make up an identifier for one.

## What gets checked

Registration (`verifyRegistrationResponse`):

- `clientDataJSON`: `type` is `webauthn.create`, the challenge matches (compared as bytes in constant time), the origin is in the allowed list, and `crossOrigin` isn't true.
- Authenticator data: `rpIdHash` is SHA-256 of the RP ID, UP is set, UV is set unless you turn that off, BS is never set without BE, and nothing trails the data.
- Credential: the ID matches `rawId`, the algorithm is one you offered, and the COSE key has the right `kty` for its `alg` (AKP for ML-DSA, EC2 for ES256), the exact key length, and no private parameters.
- Attestation: `none` with an empty statement, or `packed` self attestation verified with the credential key. Certificate chains (`x5c`) are rejected.

Authentication (`verifyAuthenticationResponse`) runs the same client data and authenticator data checks with `webauthn.get`. It then verifies the signature over `authenticatorData || SHA-256(clientDataJSON)`, rejects a `signCount` that doesn't increase unless both values are zero, and checks `userHandle` if you pass one.

ML-DSA verification is pure ML-DSA with an empty context string (RFC 9964 §5). HashML-DSA isn't used.

## Encodings

From RFC 9964:

|                        | COSE `alg` | COSE `kty` | Public key | Signature          |
| ---------------------- | ---------- | ---------- | ---------- | ------------------ |
| ML-DSA-44              | -48        | 7 (AKP)    | 1312 bytes | 2420 bytes         |
| ML-DSA-65              | -49        | 7 (AKP)    | 1952 bytes | 3309 bytes         |
| ML-DSA-87              | -50        | 7 (AKP)    | 2592 bytes | 4627 bytes         |
| ES256 (for comparison) | -7         | 2 (EC2)    | 64 bytes   | ~70-72 bytes (DER) |

An ML-DSA credential public key is a COSE_Key map `{1: 7, 3: alg, -1: pub}`, which adds 10 bytes of CBOR on top of the raw key. Plan your database columns and request size limits around these numbers. One ML-DSA-87 sign-in sends about 4.6 KB of signature alone.

## Tests

```sh
npm test
```

- **RFC 9964 Appendix A examples:** keys derived from the all-zero seed match the published public keys, the published signatures verify (and fail once altered), and the published COSE `kid` values match the RFC 9679 thumbprints this library computes. `scripts/extract-rfc9964-vectors.py` regenerates the fixture from the RFC text.
- **Chrome interop:** registrations and assertions made by Chrome's virtual authenticator, verified by the server code. Regenerate them with `npm run vectors:chrome`, which needs a local Chrome.
- **Ceremonies:** register and sign-in for all three parameter sets, plus rejection of a tampered signature, authenticator data, challenge, origin, RP ID, ceremony type, `crossOrigin`, algorithm, attestation statement or COSE key, a `signCount` that goes backwards, a wrong `userHandle`, and a missing UP or UV flag.
- **CBOR:** rows from RFC 8949 Appendix A, deterministic map ordering, and malformed input.
- **Demo:** the HTTP flow end to end.

## Layout

```
src/
  algorithms.ts     COSE alg ids, ML-DSA / ES256 sign + verify
  cbor.ts           minimal deterministic CBOR
  cose.ts           COSE_Key encode/parse (AKP, EC2), RFC 9679 thumbprints
  authdata.ts       authenticator data parse/build
  clientdata.ts     clientDataJSON parse/check
  server.ts         options + verifyRegistration/Authentication/Hybrid
  authenticator.ts  SoftwareAuthenticator
demo/               Hono relying party + static page
test/               vitest suites and fixtures
```

## References

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): Module-Lattice-Based Digital Signature Standard
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964): ML-DSA for JOSE and COSE (was draft-ietf-cose-dilithium)
- [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679): COSE Key Thumbprint
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) / [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053): COSE structures and algorithms
- [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949): CBOR
- [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/)
- [draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/): ML-DSA in WebAuthn (individual draft)

## License

MIT
