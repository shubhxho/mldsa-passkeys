import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  VerificationError,
  decodeCbor,
  fromBase64Url,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AlgorithmName,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '../src/index.js';

// Captured from Chrome's built-in virtual authenticator (DevTools WebAuthn domain) running
// the demo page. These bytes were produced by Chrome, not by this library.
const fixture = JSON.parse(
  readFileSync(new URL('./vectors/chrome-virtual-authenticator.json', import.meta.url), 'utf8'),
) as {
  browser: string;
  origin: string;
  rpId: string;
  vectors: {
    alg: AlgorithmName;
    registration: { challenge: string; response: RegistrationResponseJSON };
    authentication: { challenge: string; response: AuthenticationResponseJSON };
  }[];
};

describe(`interop with Chrome ${fixture.browser} virtual authenticator`, () => {
  for (const v of fixture.vectors) {
    const common = { expectedOrigin: fixture.origin, expectedRpId: fixture.rpId };

    it(`${v.alg}: verifies Chrome's registration and assertion`, () => {
      const reg = verifyRegistrationResponse({
        ...common,
        response: v.registration.response,
        expectedChallenge: v.registration.challenge,
        allowedAlgorithms: [v.alg],
      });
      expect(reg.credential.alg).toBe(v.alg);
      expect(v.registration.response.response.publicKeyAlgorithm).toBe(
        (decodeCbor(reg.credential.publicKey) as Map<number, number>).get(3),
      );

      const auth = verifyAuthenticationResponse({
        ...common,
        response: v.authentication.response,
        credential: reg.credential,
        expectedChallenge: v.authentication.challenge,
      });
      expect(auth.newSignCount).toBeGreaterThan(reg.credential.signCount);
    });

    it(`${v.alg}: rejects Chrome's assertion once a bit is flipped`, () => {
      const reg = verifyRegistrationResponse({
        ...common,
        response: v.registration.response,
        expectedChallenge: v.registration.challenge,
        allowedAlgorithms: [v.alg],
      });
      const sig = fromBase64Url(v.authentication.response.response.signature);
      sig[sig.length >> 1]! ^= 1;
      const r = structuredClone(v.authentication.response);
      r.response.signature = Buffer.from(sig).toString('base64url');
      expect(() =>
        verifyAuthenticationResponse({
          ...common,
          response: r,
          credential: reg.credential,
          expectedChallenge: v.authentication.challenge,
        }),
      ).toThrow(VerificationError);
    });
  }
});
