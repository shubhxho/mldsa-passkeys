/**
 * COSE_Key encoding for credential public keys.
 *
 * ML-DSA keys use the AKP key type from RFC 9964 §3:
 *   { 1 (kty): 7 (AKP), 3 (alg): -48 | -49 | -50, -1 (pub): bstr }
 * ES256 keys use EC2 from RFC 9053 §7.1:
 *   { 1 (kty): 2 (EC2), 3 (alg): -7, -1 (crv): 1 (P-256), -2 (x): bstr, -3 (y): bstr }
 */

import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { COSE_ALG, ML_DSA_SIZES, algorithmName, isMlDsa, type AlgorithmName } from './algorithms.js';
import { concat } from './bytes.js';
import { encode, type CborValue } from './cbor.js';

export const COSE_KTY = { EC2: 2, AKP: 7 } as const;

const LABEL = { kty: 1, kid: 2, alg: 3, pub: -1, priv: -2, crv: -1, x: -2, y: -3 } as const;
const CRV_P256 = 1;

export interface CredentialPublicKey {
  alg: AlgorithmName;
  /** Raw public key: ML-DSA `pub`, or the uncompressed SEC1 P-256 point (0x04 || x || y). */
  publicKey: Uint8Array;
}

export class CoseKeyError extends Error {
  override name = 'CoseKeyError';
}

export function encodeCoseKey(key: CredentialPublicKey): Uint8Array {
  const alg = COSE_ALG[key.alg];
  if (isMlDsa(key.alg)) {
    if (key.publicKey.length !== ML_DSA_SIZES[key.alg].publicKey) {
      throw new CoseKeyError(`${key.alg} public key must be ${ML_DSA_SIZES[key.alg].publicKey} bytes`);
    }
    return encode(
      new Map<CborValue, CborValue>([
        [LABEL.kty, COSE_KTY.AKP],
        [LABEL.alg, alg],
        [LABEL.pub, key.publicKey],
      ]),
    );
  }
  if (key.publicKey.length !== 65 || key.publicKey[0] !== 0x04) {
    throw new CoseKeyError('ES256 key must be an uncompressed P-256 point');
  }
  return encode(
    new Map<CborValue, CborValue>([
      [LABEL.kty, COSE_KTY.EC2],
      [LABEL.alg, alg],
      [LABEL.crv, CRV_P256],
      [LABEL.x, key.publicKey.subarray(1, 33)],
      [LABEL.y, key.publicKey.subarray(33, 65)],
    ]),
  );
}

function bytesParam(m: Map<CborValue, CborValue>, label: number, what: string): Uint8Array {
  const v = m.get(label);
  if (!(v instanceof Uint8Array)) throw new CoseKeyError(`COSE key ${what} missing or not bytes`);
  return v;
}

/**
 * Validate a decoded COSE_Key map and pull out the algorithm and raw key.
 * Rejects private key material, mismatched kty/alg pairs and wrong key lengths
 * (RFC 9964 §7.3 and §7.4).
 */
export function parseCoseKey(value: CborValue): CredentialPublicKey {
  if (!(value instanceof Map)) throw new CoseKeyError('COSE key must be a map');
  const kty = value.get(LABEL.kty);
  const algId = value.get(LABEL.alg);
  if (typeof algId !== 'number') throw new CoseKeyError('COSE key has no alg');
  const alg = algorithmName(algId);
  if (!alg) throw new CoseKeyError(`unsupported COSE alg ${algId}`);

  if (isMlDsa(alg)) {
    if (kty !== COSE_KTY.AKP) throw new CoseKeyError(`${alg} requires kty AKP (7)`);
    if (value.has(LABEL.priv)) throw new CoseKeyError('COSE key contains private key material');
    const pub = bytesParam(value, LABEL.pub, 'pub');
    if (pub.length !== ML_DSA_SIZES[alg].publicKey) {
      throw new CoseKeyError(`${alg} public key must be ${ML_DSA_SIZES[alg].publicKey} bytes`);
    }
    return { alg, publicKey: pub };
  }

  if (kty !== COSE_KTY.EC2) throw new CoseKeyError('ES256 requires kty EC2 (2)');
  if (value.get(LABEL.crv) !== CRV_P256) throw new CoseKeyError('ES256 requires crv P-256');
  if (value.has(-4)) throw new CoseKeyError('COSE key contains private key material');
  const x = bytesParam(value, LABEL.x, 'x');
  const y = bytesParam(value, LABEL.y, 'y');
  if (x.length !== 32 || y.length !== 32) throw new CoseKeyError('P-256 coordinates must be 32 bytes');
  const publicKey = concat(Uint8Array.of(0x04), x, y);
  try {
    p256.Point.fromBytes(publicKey).assertValidity();
  } catch {
    throw new CoseKeyError('ES256 key is not a valid P-256 point');
  }
  return { alg, publicKey };
}

/**
 * COSE Key Thumbprint (RFC 9679) with SHA-256. For AKP keys the required members are
 * kty, alg and pub (RFC 9964 §6); for EC2 they are kty, crv, x, y.
 */
export function coseKeyThumbprint(key: CredentialPublicKey): Uint8Array {
  if (isMlDsa(key.alg)) return sha256(encodeCoseKey(key));
  return sha256(
    encode(
      new Map<CborValue, CborValue>([
        [LABEL.kty, COSE_KTY.EC2],
        [LABEL.crv, CRV_P256],
        [LABEL.x, key.publicKey.subarray(1, 33)],
        [LABEL.y, key.publicKey.subarray(33, 65)],
      ]),
    ),
  );
}
