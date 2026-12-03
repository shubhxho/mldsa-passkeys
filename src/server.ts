/**
 * Relying party side: build ceremony options and verify what comes back.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { COSE_ALG, algorithmName, isMlDsa, verifySignature, type AlgorithmName } from './algorithms.js';
import { AuthenticatorDataError, parseAuthenticatorData, type AuthenticatorData } from './authdata.js';
import { concat, equalBytes, fromBase64Url, randomBytes, toBase64Url, utf8 } from './bytes.js';
import { CborError, decode } from './cbor.js';
import { checkClientData, parseClientDataJSON } from './clientdata.js';
import { CoseKeyError, parseCoseKey, type CredentialPublicKey } from './cose.js';
import { VerificationError } from './errors.js';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  UserVerificationRequirement,
} from './types.js';

/** ML-DSA-65 first: NIST security category 3 with moderate sizes. Order is a preference list. */
export const DEFAULT_ALGORITHMS: readonly AlgorithmName[] = ['ML-DSA-65', 'ML-DSA-44', 'ML-DSA-87'];

export function generateChallenge(bytes = 32): string {
  if (bytes < 16) throw new Error('challenges should be at least 16 bytes');
  return toBase64Url(randomBytes(bytes));
}

export interface RegistrationOptionsInput {
  rpId: string;
  rpName: string;
  /** Opaque user handle, at most 64 bytes. Don't put personal data in here. */
  userId: Uint8Array;
  userName: string;
  userDisplayName?: string;
  algorithms?: readonly AlgorithmName[];
  excludeCredentialIds?: string[];
  userVerification?: UserVerificationRequirement;
  residentKey?: 'discouraged' | 'preferred' | 'required';
  timeout?: number;
  challenge?: string;
}

export function generateRegistrationOptions(
  input: RegistrationOptionsInput,
): PublicKeyCredentialCreationOptionsJSON {
  if (input.userId.length < 1 || input.userId.length > 64) {
    throw new Error('userId must be 1-64 bytes');
  }
  const residentKey = input.residentKey ?? 'required';
  return {
    rp: { id: input.rpId, name: input.rpName },
    user: {
      id: toBase64Url(input.userId),
      name: input.userName,
      displayName: input.userDisplayName ?? input.userName,
    },
    challenge: input.challenge ?? generateChallenge(),
    pubKeyCredParams: (input.algorithms ?? DEFAULT_ALGORITHMS).map((a) => ({
      type: 'public-key' as const,
      alg: COSE_ALG[a],
    })),
    timeout: input.timeout ?? 120_000,
    excludeCredentials: (input.excludeCredentialIds ?? []).map((id) => ({ type: 'public-key', id })),
    authenticatorSelection: {
      residentKey,
      requireResidentKey: residentKey === 'required',
      userVerification: input.userVerification ?? 'required',
    },
    attestation: 'none',
  };
}

export interface AuthenticationOptionsInput {
  rpId: string;
  allowCredentialIds?: string[];
  userVerification?: UserVerificationRequirement;
  timeout?: number;
  challenge?: string;
}

export function generateAuthenticationOptions(
  input: AuthenticationOptionsInput,
): PublicKeyCredentialRequestOptionsJSON {
  return {
    challenge: input.challenge ?? generateChallenge(),
    rpId: input.rpId,
    timeout: input.timeout ?? 120_000,
    allowCredentials: (input.allowCredentialIds ?? []).map((id) => ({ type: 'public-key', id })),
    userVerification: input.userVerification ?? 'required',
  };
}

/** What a relying party should store per credential. */
export interface StoredCredential {
  /** base64url credential id */
  id: string;
  alg: AlgorithmName;
  /** COSE_Key bytes as registered. */
  publicKey: Uint8Array;
  signCount: number;
  transports?: string[];
  backupEligible: boolean;
  backedUp: boolean;
}

export interface CeremonyExpectations {
  expectedChallenge: string;
  expectedOrigin: string | string[];
  expectedRpId: string;
  /** Default true. */
  requireUserVerification?: boolean;
}

export interface RegistrationVerificationInput extends CeremonyExpectations {
  response: RegistrationResponseJSON;
  /** Algorithms you offered in pubKeyCredParams. Defaults to DEFAULT_ALGORITHMS. */
  allowedAlgorithms?: readonly AlgorithmName[];
}

export interface RegistrationVerificationResult {
  credential: StoredCredential;
  userVerified: boolean;
  aaguid: Uint8Array;
  attestationFormat: 'none' | 'packed';
}

function b64(field: string, s: unknown): Uint8Array {
  if (typeof s !== 'string') throw new VerificationError('bad-encoding', `${field} must be a string`);
  try {
    return fromBase64Url(s);
  } catch {
    throw new VerificationError('bad-encoding', `${field} is not valid base64url`);
  }
}

function parseAuthData(bytes: Uint8Array): AuthenticatorData {
  try {
    return parseAuthenticatorData(bytes);
  } catch (e) {
    if (e instanceof AuthenticatorDataError || e instanceof CoseKeyError || e instanceof CborError) {
      throw new VerificationError(e instanceof CoseKeyError ? 'algorithm' : 'bad-encoding', e.message);
    }
    throw e;
  }
}

function checkAuthData(auth: AuthenticatorData, exp: CeremonyExpectations): void {
  if (!equalBytes(auth.rpIdHash, sha256(utf8(exp.expectedRpId)))) {
    throw new VerificationError('rp-id', 'rpIdHash does not match the expected RP ID');
  }
  if (!auth.flags.userPresent) throw new VerificationError('user-presence', 'UP flag not set');
  if ((exp.requireUserVerification ?? true) && !auth.flags.userVerified) {
    throw new VerificationError('user-verification', 'UV flag not set');
  }
}

export function verifyRegistrationResponse(
  input: RegistrationVerificationInput,
): RegistrationVerificationResult {
  const { response } = input;
  if (response.type !== 'public-key') throw new VerificationError('bad-encoding', 'type must be public-key');
  const rawId = b64('rawId', response.rawId);
  if (response.id !== response.rawId) throw new VerificationError('credential-id', 'id and rawId differ');

  const clientDataBytes = b64('clientDataJSON', response.response.clientDataJSON);
  checkClientData(parseClientDataJSON(clientDataBytes), {
    type: 'webauthn.create',
    challenge: input.expectedChallenge,
    origin: input.expectedOrigin,
  });

  let att: unknown;
  try {
    att = decode(b64('attestationObject', response.response.attestationObject));
  } catch (e) {
    if (e instanceof VerificationError) throw e;
    throw new VerificationError('bad-encoding', `attestationObject: ${(e as Error).message}`);
  }
  if (!(att instanceof Map)) throw new VerificationError('bad-encoding', 'attestationObject is not a map');
  const fmt = att.get('fmt');
  const attStmt = att.get('attStmt');
  const authDataBytes = att.get('authData');
  if (typeof fmt !== 'string' || !(attStmt instanceof Map) || !(authDataBytes instanceof Uint8Array)) {
    throw new VerificationError('bad-encoding', 'attestationObject is missing fmt, attStmt or authData');
  }

  const auth = parseAuthData(authDataBytes);
  checkAuthData(auth, input);
  const acd = auth.attestedCredentialData;
  if (!acd) throw new VerificationError('bad-encoding', 'no attested credential data');
  if (!equalBytes(acd.credentialId, rawId)) {
    throw new VerificationError('credential-id', 'credential id in authData does not match rawId');
  }

  const allowed = input.allowedAlgorithms ?? DEFAULT_ALGORITHMS;
  if (!allowed.includes(acd.publicKey.alg)) {
    throw new VerificationError('algorithm', `${acd.publicKey.alg} was not requested`);
  }

  let attestationFormat: 'none' | 'packed';
  if (fmt === 'none') {
    if (attStmt.size !== 0) throw new VerificationError('attestation', '"none" attStmt must be empty');
    attestationFormat = 'none';
  } else if (fmt === 'packed') {
    verifyPackedSelfAttestation(attStmt, acd.publicKey, authDataBytes, clientDataBytes);
    attestationFormat = 'packed';
  } else {
    throw new VerificationError('attestation', `unsupported attestation format ${fmt}`);
  }

  return {
    credential: {
      id: toBase64Url(acd.credentialId),
      alg: acd.publicKey.alg,
      publicKey: acd.publicKeyBytes,
      signCount: auth.signCount,
      transports: response.response.transports,
      backupEligible: auth.flags.backupEligible,
      backedUp: auth.flags.backedUp,
    },
    userVerified: auth.flags.userVerified,
    aaguid: acd.aaguid,
    attestationFormat,
  };
}

/**
 * "packed" self attestation (WebAuthn L3 §8.2): no x5c, signed by the credential key itself.
 * It proves possession of the key but says nothing about the authenticator model.
 * Certificate-based attestation isn't supported here.
 */
function verifyPackedSelfAttestation(
  attStmt: Map<unknown, unknown>,
  key: CredentialPublicKey,
  authData: Uint8Array,
  clientDataJSON: Uint8Array,
): void {
  if (attStmt.has('x5c')) {
    throw new VerificationError('attestation', 'packed attestation with x5c is not supported');
  }
  const alg = attStmt.get('alg');
  const sig = attStmt.get('sig');
  if (typeof alg !== 'number' || !(sig instanceof Uint8Array)) {
    throw new VerificationError('attestation', 'packed attStmt needs alg and sig');
  }
  if (algorithmName(alg) !== key.alg) {
    throw new VerificationError('attestation', 'packed attStmt alg does not match the credential key');
  }
  const signed = concat(authData, sha256(clientDataJSON));
  if (!verifySignature(key.alg, key.publicKey, signed, sig)) {
    throw new VerificationError('attestation', 'packed self attestation signature is invalid');
  }
}

export interface AuthenticationVerificationInput extends CeremonyExpectations {
  response: AuthenticationResponseJSON;
  credential: StoredCredential;
  /** If set, the response's userHandle (when present) must match. base64url. */
  expectedUserHandle?: string;
}

export interface AuthenticationVerificationResult {
  credentialId: string;
  newSignCount: number;
  userVerified: boolean;
  backedUp: boolean;
}

export function verifyAuthenticationResponse(
  input: AuthenticationVerificationInput,
): AuthenticationVerificationResult {
  const { response, credential } = input;
  if (response.type !== 'public-key') throw new VerificationError('bad-encoding', 'type must be public-key');
  if (response.id !== response.rawId || response.rawId !== credential.id) {
    throw new VerificationError('credential-id', 'response is for a different credential');
  }

  const clientDataBytes = b64('clientDataJSON', response.response.clientDataJSON);
  checkClientData(parseClientDataJSON(clientDataBytes), {
    type: 'webauthn.get',
    challenge: input.expectedChallenge,
    origin: input.expectedOrigin,
  });

  const authDataBytes = b64('authenticatorData', response.response.authenticatorData);
  const auth = parseAuthData(authDataBytes);
  checkAuthData(auth, input);
  if (auth.attestedCredentialData) {
    throw new VerificationError('bad-encoding', 'assertion must not carry attested credential data');
  }

  if (input.expectedUserHandle !== undefined && response.response.userHandle !== undefined) {
    if (response.response.userHandle !== input.expectedUserHandle) {
      throw new VerificationError('user-handle', 'userHandle does not match');
    }
  }

  let key: CredentialPublicKey;
  try {
    key = parseCoseKey(decode(credential.publicKey));
  } catch (e) {
    throw new VerificationError('algorithm', `stored public key is unusable: ${(e as Error).message}`);
  }
  if (key.alg !== credential.alg) throw new VerificationError('algorithm', 'stored alg mismatch');

  const signature = b64('signature', response.response.signature);
  const signed = concat(authDataBytes, sha256(clientDataBytes));
  if (!verifySignature(key.alg, key.publicKey, signed, signature)) {
    throw new VerificationError('signature', 'signature is invalid');
  }

  // WebAuthn L3 §7.2 step 22: a counter that doesn't move forward may mean a cloned authenticator.
  if ((auth.signCount !== 0 || credential.signCount !== 0) && auth.signCount <= credential.signCount) {
    throw new VerificationError(
      'sign-count',
      `signCount went from ${credential.signCount} to ${auth.signCount}; possible cloned authenticator`,
    );
  }

  return {
    credentialId: credential.id,
    newSignCount: auth.signCount,
    userVerified: auth.flags.userVerified,
    backedUp: auth.flags.backedUp,
  };
}

export interface HybridAuthenticationInput extends CeremonyExpectations {
  /** Two assertions over the same challenge. */
  responses: [AuthenticationResponseJSON, AuthenticationResponseJSON];
  credentials: [StoredCredential, StoredCredential];
  expectedUserHandle?: string;
}

/**
 * Hybrid sign-in: the user holds one classical (ES256) and one ML-DSA credential, and
 * both must sign the same challenge. An attacker has to break both algorithms.
 *
 * This is an application-level policy built from two ordinary passkeys. It is not a
 * composite COSE algorithm; those are still being specified, so none is used here.
 */
export function verifyHybridAuthentication(
  input: HybridAuthenticationInput,
): [AuthenticationVerificationResult, AuthenticationVerificationResult] {
  const [c1, c2] = input.credentials;
  if (c1.id === c2.id) throw new VerificationError('hybrid', 'hybrid needs two distinct credentials');
  const pq = [c1, c2].filter((c) => isMlDsa(c.alg)).length;
  if (pq !== 1)
    throw new VerificationError('hybrid', 'hybrid needs exactly one ML-DSA and one ES256 credential');
  const { responses, credentials, ...rest } = input;
  return [
    verifyAuthenticationResponse({ ...rest, response: responses[0], credential: credentials[0] }),
    verifyAuthenticationResponse({ ...rest, response: responses[1], credential: credentials[1] }),
  ];
}
