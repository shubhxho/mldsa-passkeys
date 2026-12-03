import { readFileSync, readdirSync } from 'node:fs';
import { hexToBytes } from '@noble/hashes/utils.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';
import {
  VerificationError,
  fromBase64Url,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AlgorithmName,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '../src/index.js';

// Fixtures written by the Rust and C++ implementations (rust/examples/gen_fixture.rs,
// cpp/tools/gen_fixture.cpp). Those suites check typescript.json in turn.
interface Fixture {
  generator: string;
  rpId: string;
  origin: string;
  ceremonies: {
    alg: AlgorithmName;
    userHandle: string;
    registration: { challenge: string; response: RegistrationResponseJSON };
    authentication: { challenge: string; response: AuthenticationResponseJSON };
  }[];
  deterministic: { alg: string; seed: string; message: string; publicKey: string; signature: string }[];
}

const dir = new URL('./vectors/interop/', import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith('.json') && f !== 'typescript.json');
const mldsa = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 } as const;

it('has fixtures from both other implementations', () => {
  expect(files.sort()).toEqual(['cpp.json', 'rust.json']);
});

for (const file of files) {
  const f = JSON.parse(readFileSync(new URL(file, dir), 'utf8')) as Fixture;
  const common = { expectedOrigin: f.origin, expectedRpId: f.rpId };

  describe(`responses from ${f.generator}`, () => {
    for (const c of f.ceremonies) {
      const register = () =>
        verifyRegistrationResponse({
          ...common,
          response: c.registration.response,
          expectedChallenge: c.registration.challenge,
          allowedAlgorithms: [c.alg],
        });

      it(`${c.alg}: registration and assertion verify`, () => {
        const reg = register();
        expect(reg.credential.alg).toBe(c.alg);
        const auth = verifyAuthenticationResponse({
          ...common,
          response: c.authentication.response,
          credential: reg.credential,
          expectedChallenge: c.authentication.challenge,
          expectedUserHandle: c.userHandle,
        });
        expect(auth.newSignCount).toBeGreaterThan(reg.credential.signCount);
      });

      it(`${c.alg}: a flipped signature bit is rejected`, () => {
        const reg = register();
        const sig = fromBase64Url(c.authentication.response.response.signature);
        sig[sig.length >> 1]! ^= 1;
        const r = structuredClone(c.authentication.response);
        r.response.signature = Buffer.from(sig).toString('base64url');
        let err: unknown;
        try {
          verifyAuthenticationResponse({
            ...common,
            response: r,
            credential: reg.credential,
            expectedChallenge: c.authentication.challenge,
          });
        } catch (e) {
          err = e;
        }
        expect(err).toBeInstanceOf(VerificationError);
        expect((err as VerificationError).code).toBe('signature');
      });
    }

    for (const d of f.deterministic) {
      it(`${d.alg}: deterministic keygen and signature match noble`, () => {
        const impl = mldsa[d.alg as keyof typeof mldsa];
        const { publicKey, secretKey } = impl.keygen(hexToBytes(d.seed));
        expect(Buffer.from(publicKey).toString('hex')).toBe(d.publicKey);
        const sig = impl.sign(hexToBytes(d.message), secretKey, { extraEntropy: false });
        expect(Buffer.from(sig).toString('hex')).toBe(d.signature);
        expect(impl.verify(hexToBytes(d.signature), hexToBytes(d.message), hexToBytes(d.publicKey))).toBe(
          true,
        );
      });
    }
  });
}
