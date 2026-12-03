/**
 * A software authenticator that speaks the real WebAuthn byte formats.
 *
 * It stands in for the browser + authenticator pair: it builds clientDataJSON, checks the
 * RP ID against the origin the way a browser would, and returns the same JSON a page gets
 * from `credential.toJSON()`. Use it for tests, demos and environments where no ML-DSA
 * capable authenticator is around.
 *
 * Keys live in memory. ML-DSA private keys are kept as their 32-byte seed (RFC 9964 §4).
 * This is not a secure key store; don't use it to protect real accounts.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  COSE_ALG,
  algorithmName,
  generateKeyPair,
  sign,
  type AlgorithmName,
  type KeyPair,
} from './algorithms.js';
import { FLAGS, buildAuthenticatorData } from './authdata.js';
import { concat, fromBase64Url, randomBytes, toBase64Url, utf8 } from './bytes.js';
import { encode, type CborValue } from './cbor.js';
import { buildClientDataJSON } from './clientdata.js';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from './types.js';

/** All-zero AAGUID, which is what "none" attestation conveys anyway. */
const ZERO_AAGUID = new Uint8Array(16);

export class AuthenticatorError extends Error {
  constructor(
    /** DOMException-style name a browser would reject with. */
    override readonly name: 'NotAllowedError' | 'NotSupportedError' | 'InvalidStateError' | 'SecurityError',
    message: string,
  ) {
    super(message);
  }
}

export interface SoftwareCredential {
  id: Uint8Array;
  rpId: string;
  userHandle: Uint8Array;
  userName: string;
  key: KeyPair;
  signCount: number;
}

/** Serializable form, for keeping credentials between runs (demo/test use only). */
export interface ExportedCredential {
  id: string;
  rpId: string;
  userHandle: string;
  userName: string;
  alg: AlgorithmName;
  secret: string;
  signCount: number;
}

export interface SoftwareAuthenticatorOptions {
  /** Algorithms this authenticator will create. Default: all supported. */
  algorithms?: readonly AlgorithmName[];
  /** Whether to report user verification (UV). Default true. */
  userVerification?: boolean;
  /** Attestation format to return. Default "none". */
  attestation?: 'none' | 'packed';
  /** Increment signCount on every assertion. Default true; false always reports 0. */
  counter?: boolean;
}

function isRegistrableFor(rpId: string, origin: string): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  const secure = url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost');
  if (!secure) return false;
  return url.hostname === rpId || url.hostname.endsWith(`.${rpId}`);
}

export class SoftwareAuthenticator {
  private readonly creds: SoftwareCredential[] = [];
  private readonly algorithms: readonly AlgorithmName[];
  private readonly uv: boolean;
  private readonly attestation: 'none' | 'packed';
  private readonly counter: boolean;

  constructor(opts: SoftwareAuthenticatorOptions = {}) {
    this.algorithms = opts.algorithms ?? ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ES256'];
    this.uv = opts.userVerification ?? true;
    this.attestation = opts.attestation ?? 'none';
    this.counter = opts.counter ?? true;
  }

  get credentials(): readonly SoftwareCredential[] {
    return this.creds;
  }

  /** Equivalent of `navigator.credentials.create({ publicKey })` followed by `toJSON()`. */
  createCredential(
    options: PublicKeyCredentialCreationOptionsJSON,
    origin: string,
  ): RegistrationResponseJSON {
    const rpId = options.rp.id;
    if (!isRegistrableFor(rpId, origin)) {
      throw new AuthenticatorError('SecurityError', `RP ID ${rpId} is not valid for origin ${origin}`);
    }
    const alg = options.pubKeyCredParams
      .map((p) => algorithmName(p.alg))
      .find((a): a is AlgorithmName => a !== undefined && this.algorithms.includes(a));
    if (!alg) throw new AuthenticatorError('NotSupportedError', 'no requested algorithm is supported');
    if (options.authenticatorSelection?.userVerification === 'required' && !this.uv) {
      throw new AuthenticatorError('NotAllowedError', 'user verification required but unavailable');
    }
    const excluded = new Set((options.excludeCredentials ?? []).map((c) => c.id));
    if (this.creds.some((c) => c.rpId === rpId && excluded.has(toBase64Url(c.id)))) {
      throw new AuthenticatorError('InvalidStateError', 'a credential for this account already exists');
    }

    const key = generateKeyPair(alg);
    const cred: SoftwareCredential = {
      id: randomBytes(16),
      rpId,
      userHandle: fromBase64Url(options.user.id),
      userName: options.user.name,
      key,
      signCount: 0,
    };

    const clientDataJSON = buildClientDataJSON('webauthn.create', options.challenge, origin);
    const authData = buildAuthenticatorData({
      rpIdHash: sha256(utf8(rpId)),
      flags: FLAGS.UP | (this.uv ? FLAGS.UV : 0),
      signCount: cred.signCount,
      attested: { aaguid: ZERO_AAGUID, credentialId: cred.id, publicKey: key },
    });

    let attStmt = new Map<CborValue, CborValue>();
    if (this.attestation === 'packed') {
      attStmt = new Map<CborValue, CborValue>([
        ['alg', COSE_ALG[alg]],
        ['sig', sign(key, concat(authData, sha256(clientDataJSON)))],
      ]);
    }
    const attestationObject = encode(
      new Map<CborValue, CborValue>([
        ['fmt', this.attestation],
        ['attStmt', attStmt],
        ['authData', authData],
      ]),
    );

    this.creds.push(cred);

    const id = toBase64Url(cred.id);
    return {
      id,
      rawId: id,
      type: 'public-key',
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        attestationObject: toBase64Url(attestationObject),
        transports: ['internal'],
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
    };
  }

  /**
   * Equivalent of `navigator.credentials.get({ publicKey })` followed by `toJSON()`.
   * With several matching credentials, `pick` chooses one (default: the newest).
   */
  getAssertion(
    options: PublicKeyCredentialRequestOptionsJSON,
    origin: string,
    pick?: (candidates: readonly SoftwareCredential[]) => SoftwareCredential | undefined,
  ): AuthenticationResponseJSON {
    const { rpId } = options;
    if (!isRegistrableFor(rpId, origin)) {
      throw new AuthenticatorError('SecurityError', `RP ID ${rpId} is not valid for origin ${origin}`);
    }
    if (options.userVerification === 'required' && !this.uv) {
      throw new AuthenticatorError('NotAllowedError', 'user verification required but unavailable');
    }
    const allow = new Set((options.allowCredentials ?? []).map((c) => c.id));
    const candidates = this.creds.filter(
      (c) => c.rpId === rpId && (allow.size === 0 || allow.has(toBase64Url(c.id))),
    );
    const cred = pick ? pick(candidates) : candidates[candidates.length - 1];
    if (!cred) throw new AuthenticatorError('NotAllowedError', 'no matching credential');

    if (this.counter) cred.signCount += 1;
    const clientDataJSON = buildClientDataJSON('webauthn.get', options.challenge, origin);
    const authData = buildAuthenticatorData({
      rpIdHash: sha256(utf8(rpId)),
      flags: FLAGS.UP | (this.uv ? FLAGS.UV : 0),
      signCount: this.counter ? cred.signCount : 0,
    });
    const signature = sign(cred.key, concat(authData, sha256(clientDataJSON)));

    const id = toBase64Url(cred.id);
    return {
      id,
      rawId: id,
      type: 'public-key',
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        authenticatorData: toBase64Url(authData),
        signature: toBase64Url(signature),
        userHandle: toBase64Url(cred.userHandle),
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
    };
  }

  exportCredentials(): ExportedCredential[] {
    return this.creds.map((c) => ({
      id: toBase64Url(c.id),
      rpId: c.rpId,
      userHandle: toBase64Url(c.userHandle),
      userName: c.userName,
      alg: c.key.alg,
      secret: toBase64Url(c.key.secret),
      signCount: c.signCount,
    }));
  }

  importCredentials(list: readonly ExportedCredential[]): void {
    for (const e of list) {
      this.creds.push({
        id: fromBase64Url(e.id),
        rpId: e.rpId,
        userHandle: fromBase64Url(e.userHandle),
        userName: e.userName,
        key: generateKeyPair(e.alg, fromBase64Url(e.secret)),
        signCount: e.signCount,
      });
    }
  }
}
