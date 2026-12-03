/**
 * Authenticator data (WebAuthn L3 §6.1):
 *
 *   rpIdHash (32) | flags (1) | signCount (4, big-endian)
 *   [ aaguid (16) | credIdLen (2) | credId | credentialPublicKey (COSE, CBOR) ]   if AT
 *   [ extensions (CBOR map) ]                                                      if ED
 */

import { concat } from './bytes.js';
import { decodeFirst, encode, type CborValue } from './cbor.js';
import { encodeCoseKey, parseCoseKey, type CredentialPublicKey } from './cose.js';

export const FLAGS = {
  UP: 0x01,
  UV: 0x04,
  BE: 0x08,
  BS: 0x10,
  AT: 0x40,
  ED: 0x80,
} as const;

export interface AttestedCredentialData {
  aaguid: Uint8Array;
  credentialId: Uint8Array;
  publicKey: CredentialPublicKey;
  /** The COSE_Key bytes exactly as the authenticator sent them. */
  publicKeyBytes: Uint8Array;
}

export interface AuthenticatorData {
  rpIdHash: Uint8Array;
  flags: {
    userPresent: boolean;
    userVerified: boolean;
    backupEligible: boolean;
    backedUp: boolean;
    attestedCredentialData: boolean;
    extensionData: boolean;
  };
  signCount: number;
  attestedCredentialData?: AttestedCredentialData;
  extensions?: CborValue;
}

export class AuthenticatorDataError extends Error {
  override name = 'AuthenticatorDataError';
}

const MAX_CREDENTIAL_ID_LENGTH = 1023;

export function parseAuthenticatorData(buf: Uint8Array): AuthenticatorData {
  if (buf.length < 37) throw new AuthenticatorDataError('authenticator data too short');
  const rpIdHash = buf.slice(0, 32);
  const f = buf[32]!;
  const signCount = new DataView(buf.buffer, buf.byteOffset + 33, 4).getUint32(0);
  const flags = {
    userPresent: (f & FLAGS.UP) !== 0,
    userVerified: (f & FLAGS.UV) !== 0,
    backupEligible: (f & FLAGS.BE) !== 0,
    backedUp: (f & FLAGS.BS) !== 0,
    attestedCredentialData: (f & FLAGS.AT) !== 0,
    extensionData: (f & FLAGS.ED) !== 0,
  };
  if (flags.backedUp && !flags.backupEligible) {
    throw new AuthenticatorDataError('BS flag set without BE');
  }

  let pos = 37;
  const out: AuthenticatorData = { rpIdHash, flags, signCount };

  if (flags.attestedCredentialData) {
    if (buf.length < pos + 18) throw new AuthenticatorDataError('attested credential data truncated');
    const aaguid = buf.slice(pos, pos + 16);
    const idLen = (buf[pos + 16]! << 8) | buf[pos + 17]!;
    pos += 18;
    if (idLen > MAX_CREDENTIAL_ID_LENGTH) throw new AuthenticatorDataError('credential id too long');
    if (buf.length < pos + idLen) throw new AuthenticatorDataError('credential id truncated');
    const credentialId = buf.slice(pos, pos + idLen);
    pos += idLen;
    let decoded;
    try {
      decoded = decodeFirst(buf.subarray(pos));
    } catch (e) {
      throw new AuthenticatorDataError(`bad credential public key: ${(e as Error).message}`);
    }
    const publicKeyBytes = buf.slice(pos, pos + decoded.length);
    pos += decoded.length;
    out.attestedCredentialData = {
      aaguid,
      credentialId,
      publicKey: parseCoseKey(decoded.value),
      publicKeyBytes,
    };
  }

  if (flags.extensionData) {
    let decoded;
    try {
      decoded = decodeFirst(buf.subarray(pos));
    } catch (e) {
      throw new AuthenticatorDataError(`bad extension data: ${(e as Error).message}`);
    }
    if (!(decoded.value instanceof Map)) throw new AuthenticatorDataError('extensions must be a map');
    out.extensions = decoded.value;
    pos += decoded.length;
  }

  if (pos !== buf.length) throw new AuthenticatorDataError('trailing bytes in authenticator data');
  return out;
}

export interface BuildAuthenticatorDataInput {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  attested?: { aaguid: Uint8Array; credentialId: Uint8Array; publicKey: CredentialPublicKey };
  extensions?: Map<CborValue, CborValue>;
}

export function buildAuthenticatorData(input: BuildAuthenticatorDataInput): Uint8Array {
  let flags = input.flags & ~(FLAGS.AT | FLAGS.ED);
  const header = new Uint8Array(37);
  header.set(input.rpIdHash, 0);
  new DataView(header.buffer).setUint32(33, input.signCount >>> 0);
  const parts: Uint8Array[] = [header];
  if (input.attested) {
    flags |= FLAGS.AT;
    const { aaguid, credentialId, publicKey } = input.attested;
    const len = Uint8Array.of(credentialId.length >> 8, credentialId.length & 0xff);
    parts.push(aaguid, len, credentialId, encodeCoseKey(publicKey));
  }
  if (input.extensions) {
    flags |= FLAGS.ED;
    parts.push(encode(input.extensions));
  }
  header[32] = flags;
  return concat(...parts);
}
