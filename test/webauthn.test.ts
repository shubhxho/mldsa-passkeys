import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import {
  COSE_ALG,
  FLAGS,
  ML_DSA_ALGS,
  ML_DSA_SIZES,
  SoftwareAuthenticator,
  VerificationError,
  buildAuthenticatorData,
  decodeCbor,
  encodeCbor,
  fromBase64Url,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  parseAuthenticatorData,
  sign,
  toBase64Url,
  verifyAuthenticationResponse,
  verifyHybridAuthentication,
  verifyRegistrationResponse,
  type AlgorithmName,
  type AuthenticationResponseJSON,
  type CborValue,
  type RegistrationResponseJSON,
  type StoredCredential,
  type VerificationErrorCode,
} from '../src/index.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const userId = new TextEncoder().encode('user-1234');

function register(alg: AlgorithmName, auth = new SoftwareAuthenticator()) {
  const options = generateRegistrationOptions({
    rpId: RP_ID,
    rpName: 'Example',
    userId,
    userName: 'alice',
    algorithms: [alg],
  });
  const response = auth.createCredential(options, ORIGIN);
  return { auth, options, response };
}

function registerVerified(alg: AlgorithmName, auth = new SoftwareAuthenticator()) {
  const { options, response } = register(alg, auth);
  const result = verifyRegistrationResponse({
    response,
    expectedChallenge: options.challenge,
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    allowedAlgorithms: [alg],
  });
  return { auth, credential: result.credential, result };
}

function expectCode(fn: () => unknown, code: VerificationErrorCode) {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(VerificationError);
    expect((e as VerificationError).code).toBe(code);
    return;
  }
  throw new Error(`expected VerificationError(${code})`);
}

/** Re-encode a response field after mutating its bytes. */
function mutate<T extends RegistrationResponseJSON | AuthenticationResponseJSON>(
  r: T,
  field: keyof T['response'],
  f: (b: Uint8Array) => Uint8Array,
): T {
  const copy = structuredClone(r);
  const resp = copy.response as Record<string, string>;
  resp[field as string] = toBase64Url(f(fromBase64Url(resp[field as string]!)));
  return copy;
}

function rewriteClientData<T extends RegistrationResponseJSON | AuthenticationResponseJSON>(
  r: T,
  patch: Record<string, unknown>,
): T {
  return mutate(r, 'clientDataJSON' as keyof T['response'], (b) => {
    const c = JSON.parse(new TextDecoder().decode(b));
    return new TextEncoder().encode(JSON.stringify({ ...c, ...patch }));
  });
}

describe.each(ML_DSA_ALGS)('%s', (alg) => {
  it('registers with an AKP COSE key of the right size', () => {
    const { credential, result } = registerVerified(alg);
    expect(credential.alg).toBe(alg);
    expect(result.attestationFormat).toBe('none');
    expect(result.userVerified).toBe(true);
    const key = decodeCbor(credential.publicKey) as Map<number, CborValue>;
    expect(key.get(1)).toBe(7);
    expect(key.get(3)).toBe(COSE_ALG[alg]);
    expect((key.get(-1) as Uint8Array).length).toBe(ML_DSA_SIZES[alg].publicKey);
  });

  it('signs in, and the signature has the FIPS 204 size', () => {
    const { auth, credential } = registerVerified(alg);
    const options = generateAuthenticationOptions({ rpId: RP_ID, allowCredentialIds: [credential.id] });
    const response = auth.getAssertion(options, ORIGIN);
    expect(fromBase64Url(response.response.signature).length).toBe(ML_DSA_SIZES[alg].signature);
    const result = verifyAuthenticationResponse({
      response,
      credential,
      expectedChallenge: options.challenge,
      expectedOrigin: ORIGIN,
      expectedRpId: RP_ID,
      expectedUserHandle: toBase64Url(userId),
    });
    expect(result.newSignCount).toBe(1);
    expect(result.userVerified).toBe(true);
  });

  it('accepts packed self attestation', () => {
    const { result } = registerVerified(alg, new SoftwareAuthenticator({ attestation: 'packed' }));
    expect(result.attestationFormat).toBe('packed');
  });
});

describe('registration checks', () => {
  const alg = 'ML-DSA-44';
  const base = () => {
    const { options, response } = register(alg);
    return {
      options,
      response,
      verify: (
        r: RegistrationResponseJSON,
        extra: Partial<Parameters<typeof verifyRegistrationResponse>[0]> = {},
      ) =>
        verifyRegistrationResponse({
          response: r,
          expectedChallenge: options.challenge,
          expectedOrigin: ORIGIN,
          expectedRpId: RP_ID,
          allowedAlgorithms: [alg],
          ...extra,
        }),
    };
  };

  it('rejects a different challenge', () => {
    const { response, verify } = base();
    expectCode(() => verify(response, { expectedChallenge: toBase64Url(new Uint8Array(32)) }), 'challenge');
  });

  it('rejects a wrong origin', () => {
    const { response, verify } = base();
    expectCode(() => verify(rewriteClientData(response, { origin: 'https://evil.example' })), 'origin');
  });

  it('rejects the wrong ceremony type', () => {
    const { response, verify } = base();
    expectCode(() => verify(rewriteClientData(response, { type: 'webauthn.get' })), 'client-data');
  });

  it('rejects cross-origin client data', () => {
    const { response, verify } = base();
    expectCode(() => verify(rewriteClientData(response, { crossOrigin: true })), 'cross-origin');
  });

  it('rejects a different RP ID', () => {
    const { response, verify } = base();
    expectCode(() => verify(response, { expectedRpId: 'other.com' }), 'rp-id');
  });

  it('rejects an algorithm that was not offered', () => {
    const { response, verify } = base();
    expectCode(() => verify(response, { allowedAlgorithms: ['ML-DSA-87'] }), 'algorithm');
  });

  it('rejects missing UV when required, accepts it when not', () => {
    const auth = new SoftwareAuthenticator({ userVerification: false });
    const options = generateRegistrationOptions({
      rpId: RP_ID,
      rpName: 'Example',
      userId,
      userName: 'alice',
      algorithms: [alg],
      userVerification: 'preferred',
    });
    const response = auth.createCredential(options, ORIGIN);
    const exp = { expectedChallenge: options.challenge, expectedOrigin: ORIGIN, expectedRpId: RP_ID };
    expectCode(
      () => verifyRegistrationResponse({ response, ...exp, allowedAlgorithms: [alg] }),
      'user-verification',
    );
    const ok = verifyRegistrationResponse({
      response,
      ...exp,
      allowedAlgorithms: [alg],
      requireUserVerification: false,
    });
    expect(ok.userVerified).toBe(false);
  });

  it('rejects mismatched rawId', () => {
    const { response, verify } = base();
    const other = toBase64Url(new Uint8Array(16).fill(7));
    expectCode(() => verify({ ...response, id: other, rawId: other }), 'credential-id');
  });

  it('rejects attestation formats it does not understand, and non-empty "none" statements', () => {
    const { response, verify } = base();
    const swap = (fmt: string, attStmt: Map<CborValue, CborValue>) =>
      mutate(response, 'attestationObject', (b) => {
        const m = decodeCbor(b) as Map<CborValue, CborValue>;
        m.set('fmt', fmt);
        m.set('attStmt', attStmt);
        return encodeCbor(m);
      });
    expectCode(() => verify(swap('tpm', new Map())), 'attestation');
    expectCode(() => verify(swap('none', new Map([['sig', new Uint8Array(4)]]))), 'attestation');
    expectCode(
      () =>
        verify(
          swap(
            'packed',
            new Map<CborValue, CborValue>([
              ['alg', -48],
              ['sig', new Uint8Array(2420)],
            ]),
          ),
        ),
      'attestation',
    );
  });

  it('rejects a COSE key with the wrong key type or length', () => {
    const { response, verify } = base();
    const editKey = (edit: (k: Map<CborValue, CborValue>) => void) =>
      mutate(response, 'attestationObject', (b) => {
        const m = decodeCbor(b) as Map<CborValue, CborValue>;
        const auth = parseAuthenticatorData(m.get('authData') as Uint8Array);
        const acd = auth.attestedCredentialData!;
        const key = decodeCbor(acd.publicKeyBytes) as Map<CborValue, CborValue>;
        edit(key);
        const keyBytes = encodeCbor(key);
        const raw = m.get('authData') as Uint8Array;
        const prefixLen = raw.length - acd.publicKeyBytes.length;
        const next = new Uint8Array(prefixLen + keyBytes.length);
        next.set(raw.subarray(0, prefixLen));
        next.set(keyBytes, prefixLen);
        m.set('authData', next);
        return encodeCbor(m);
      });
    expectCode(() => verify(editKey((k) => k.set(1, 2))), 'algorithm');
    expectCode(() => verify(editKey((k) => k.set(-1, new Uint8Array(1311)))), 'algorithm');
    expectCode(() => verify(editKey((k) => k.set(-2, new Uint8Array(32)))), 'algorithm');
  });

  it('rejects trailing bytes in authenticator data', () => {
    const { response, verify } = base();
    const r = mutate(response, 'attestationObject', (b) => {
      const m = decodeCbor(b) as Map<CborValue, CborValue>;
      const raw = m.get('authData') as Uint8Array;
      m.set('authData', Uint8Array.from([...raw, 0]));
      return encodeCbor(m);
    });
    expectCode(() => verify(r), 'bad-encoding');
  });
});

describe('authentication checks', () => {
  function setup(alg: AlgorithmName = 'ML-DSA-65', auth?: SoftwareAuthenticator) {
    const { auth: a, credential } = registerVerified(alg, auth);
    const options = generateAuthenticationOptions({ rpId: RP_ID, allowCredentialIds: [credential.id] });
    const response = a.getAssertion(options, ORIGIN);
    const verify = (
      r: AuthenticationResponseJSON,
      extra: Partial<Parameters<typeof verifyAuthenticationResponse>[0]> = {},
    ) =>
      verifyAuthenticationResponse({
        response: r,
        credential,
        expectedChallenge: options.challenge,
        expectedOrigin: ORIGIN,
        expectedRpId: RP_ID,
        ...extra,
      });
    return { auth: a, credential, options, response, verify };
  }

  it('rejects a tampered signature', () => {
    const { response, verify } = setup();
    expectCode(
      () =>
        verify(
          mutate(response, 'signature', (b) => {
            b[10]! ^= 0x80;
            return b;
          }),
        ),
      'signature',
    );
  });

  it('rejects a truncated signature', () => {
    const { response, verify } = setup();
    expectCode(() => verify(mutate(response, 'signature', (b) => b.subarray(0, b.length - 1))), 'signature');
  });

  it('rejects tampered authenticator data (signCount bumped)', () => {
    const { response, verify } = setup();
    expectCode(
      () =>
        verify(
          mutate(response, 'authenticatorData', (b) => {
            b[36]! += 1;
            return b;
          }),
        ),
      'signature',
    );
  });

  it('rejects a replayed assertion for a new challenge', () => {
    const { response, verify } = setup();
    expectCode(
      () => verify(response, { expectedChallenge: toBase64Url(new Uint8Array(32).fill(1)) }),
      'challenge',
    );
  });

  it('rejects a wrong origin even if the signature would match the edited client data', () => {
    const { response, verify } = setup();
    expectCode(() => verify(rewriteClientData(response, { origin: 'https://evil.example' })), 'origin');
  });

  it('rejects an assertion for another RP ID', () => {
    const { response, verify } = setup();
    expectCode(() => verify(response, { expectedRpId: 'example.org' }), 'rp-id');
  });

  it('rejects a webauthn.create client data in an assertion', () => {
    const { response, verify } = setup();
    expectCode(() => verify(rewriteClientData(response, { type: 'webauthn.create' })), 'client-data');
  });

  it('rejects signCount regression (possible clone)', () => {
    const { response, credential, verify } = setup();
    const first = verify(response);
    expect(first.newSignCount).toBe(1);
    expectCode(
      () => verify(response, { credential: { ...credential, signCount: first.newSignCount } }),
      'sign-count',
    );
  });

  it('allows a counter that stays at zero', () => {
    const { response, verify } = setup('ML-DSA-44', new SoftwareAuthenticator({ counter: false }));
    expect(verify(response).newSignCount).toBe(0);
  });

  it('rejects a mismatched userHandle', () => {
    const { response, verify } = setup();
    expectCode(
      () => verify(response, { expectedUserHandle: toBase64Url(new Uint8Array([9])) }),
      'user-handle',
    );
  });

  it('rejects an assertion signed by a different credential', () => {
    const a = setup();
    const b = setup();
    const forged = b.auth.getAssertion({ ...a.options, allowCredentials: [] }, ORIGIN);
    expectCode(() => a.verify({ ...forged, id: a.credential.id, rawId: a.credential.id }), 'signature');
  });

  it('rejects a missing UP flag', () => {
    const { auth, credential, options, verify } = setup();
    // Hand-build an assertion with UP cleared, correctly signed, to isolate the flag check.
    const sc = auth.credentials[0]!;
    const clientDataJSON = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin: ORIGIN }),
    );
    const authData = buildAuthenticatorData({
      rpIdHash: sha256(new TextEncoder().encode(RP_ID)),
      flags: FLAGS.UV,
      signCount: 5,
    });
    const sig = sign(sc.key, Uint8Array.from([...authData, ...sha256(clientDataJSON)]));
    expectCode(
      () =>
        verify({
          id: credential.id,
          rawId: credential.id,
          type: 'public-key',
          response: {
            clientDataJSON: toBase64Url(clientDataJSON),
            authenticatorData: toBase64Url(authData),
            signature: toBase64Url(sig),
          },
          clientExtensionResults: {},
        }),
      'user-presence',
    );
  });
});

describe('software authenticator behaves like a browser', () => {
  it('refuses an RP ID that does not match the origin', () => {
    const auth = new SoftwareAuthenticator();
    const options = generateRegistrationOptions({ rpId: 'bank.com', rpName: 'x', userId, userName: 'a' });
    expect(() => auth.createCredential(options, ORIGIN)).toThrow(/not valid for origin/);
    expect(() => auth.createCredential(options, 'http://bank.com')).toThrow(/not valid for origin/);
    expect(() => auth.createCredential(options, 'https://login.bank.com')).not.toThrow();
  });

  it('picks the first requested algorithm it supports', () => {
    const auth = new SoftwareAuthenticator({ algorithms: ['ML-DSA-87', 'ES256'] });
    const options = generateRegistrationOptions({
      rpId: RP_ID,
      rpName: 'x',
      userId,
      userName: 'a',
      algorithms: ['ML-DSA-65', 'ML-DSA-87', 'ES256'],
    });
    const r = auth.createCredential(options, ORIGIN);
    const v = verifyRegistrationResponse({
      response: r,
      expectedChallenge: options.challenge,
      expectedOrigin: ORIGIN,
      expectedRpId: RP_ID,
      allowedAlgorithms: ['ML-DSA-65', 'ML-DSA-87', 'ES256'],
    });
    expect(v.credential.alg).toBe('ML-DSA-87');
  });

  it('honours excludeCredentials', () => {
    const { auth, credential } = registerVerified('ML-DSA-44');
    const options = generateRegistrationOptions({
      rpId: RP_ID,
      rpName: 'x',
      userId,
      userName: 'a',
      algorithms: ['ML-DSA-44'],
      excludeCredentialIds: [credential.id],
    });
    expect(() => auth.createCredential(options, ORIGIN)).toThrow(/already exists/);
  });

  it('round-trips credentials through export/import', () => {
    const { auth, credential } = registerVerified('ML-DSA-65');
    const restored = new SoftwareAuthenticator();
    restored.importCredentials(JSON.parse(JSON.stringify(auth.exportCredentials())));
    const options = generateAuthenticationOptions({ rpId: RP_ID });
    const response = restored.getAssertion(options, ORIGIN);
    expect(
      verifyAuthenticationResponse({
        response,
        credential,
        expectedChallenge: options.challenge,
        expectedOrigin: ORIGIN,
        expectedRpId: RP_ID,
      }).credentialId,
    ).toBe(credential.id);
  });
});

describe('hybrid ES256 + ML-DSA', () => {
  function enrol() {
    const auth = new SoftwareAuthenticator();
    const classical = registerVerified('ES256', auth).credential;
    const pq = registerVerified('ML-DSA-65', auth).credential;
    return { auth, classical, pq };
  }

  function signBoth(auth: SoftwareAuthenticator, creds: StoredCredential[], challenge?: string) {
    const options = generateAuthenticationOptions({ rpId: RP_ID, ...(challenge ? { challenge } : {}) });
    const responses = creds.map((c) =>
      auth.getAssertion({ ...options, allowCredentials: [{ type: 'public-key', id: c.id }] }, ORIGIN),
    ) as [AuthenticationResponseJSON, AuthenticationResponseJSON];
    return { options, responses };
  }

  it('needs both signatures over the same challenge', () => {
    const { auth, classical, pq } = enrol();
    const { options, responses } = signBoth(auth, [classical, pq]);
    const [r1, r2] = verifyHybridAuthentication({
      responses,
      credentials: [classical, pq],
      expectedChallenge: options.challenge,
      expectedOrigin: ORIGIN,
      expectedRpId: RP_ID,
    });
    expect(r1.credentialId).toBe(classical.id);
    expect(r2.credentialId).toBe(pq.id);
  });

  it('fails if either half is bad', () => {
    const { auth, classical, pq } = enrol();
    const { options, responses } = signBoth(auth, [classical, pq]);
    const broken = mutate(responses[1], 'signature', (b) => {
      b[0]! ^= 1;
      return b;
    });
    expectCode(
      () =>
        verifyHybridAuthentication({
          responses: [responses[0], broken],
          credentials: [classical, pq],
          expectedChallenge: options.challenge,
          expectedOrigin: ORIGIN,
          expectedRpId: RP_ID,
        }),
      'signature',
    );
  });

  it('refuses two credentials of the same family', () => {
    const auth = new SoftwareAuthenticator();
    const a = registerVerified('ML-DSA-44', auth).credential;
    const b = registerVerified('ML-DSA-65', auth).credential;
    const { options, responses } = signBoth(auth, [a, b]);
    expectCode(
      () =>
        verifyHybridAuthentication({
          responses,
          credentials: [a, b],
          expectedChallenge: options.challenge,
          expectedOrigin: ORIGIN,
          expectedRpId: RP_ID,
        }),
      'hybrid',
    );
  });
});
