/**
 * COSE algorithm identifiers and the sign/verify functions behind them.
 *
 * ML-DSA values come from RFC 9964 §8.1.1 (formerly draft-ietf-cose-dilithium),
 * ES256 from RFC 9053 / the IANA COSE Algorithms registry.
 */

import { p256 } from '@noble/curves/nist.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const COSE_ALG = {
  ES256: -7,
  'ML-DSA-44': -48,
  'ML-DSA-65': -49,
  'ML-DSA-87': -50,
} as const;

export type AlgorithmName = keyof typeof COSE_ALG;
export type CoseAlgorithm = (typeof COSE_ALG)[AlgorithmName];
export type MlDsaName = Exclude<AlgorithmName, 'ES256'>;

export const ML_DSA_ALGS: readonly MlDsaName[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

/** Byte sizes from FIPS 204 Table 2 (also RFC 9964 Table 1). */
export const ML_DSA_SIZES: Record<MlDsaName, { publicKey: number; signature: number }> = {
  'ML-DSA-44': { publicKey: 1312, signature: 2420 },
  'ML-DSA-65': { publicKey: 1952, signature: 3309 },
  'ML-DSA-87': { publicKey: 2592, signature: 4627 },
};

const ML_DSA_IMPL = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
} as const;

export function algorithmName(alg: number): AlgorithmName | undefined {
  for (const [name, id] of Object.entries(COSE_ALG)) if (id === alg) return name as AlgorithmName;
  return undefined;
}

export function isMlDsa(name: AlgorithmName): name is MlDsaName {
  return name !== 'ES256';
}

/**
 * Verify a signature over `message`.
 *
 * ML-DSA: pure ML-DSA (FIPS 204 Algorithm 3) with an empty context, as RFC 9964 §5 requires.
 * ES256: ECDSA P-256 over SHA-256(message), signature DER-encoded as WebAuthn uses it.
 * `publicKey` is the raw ML-DSA key, or the 65-byte uncompressed P-256 point.
 */
export function verifySignature(
  name: AlgorithmName,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    if (isMlDsa(name)) {
      const sizes = ML_DSA_SIZES[name];
      if (publicKey.length !== sizes.publicKey || signature.length !== sizes.signature) return false;
      return ML_DSA_IMPL[name].verify(signature, message, publicKey);
    }
    return p256.verify(signature, message, publicKey, {
      format: 'der',
      prehash: true,
      // WebAuthn authenticators are not required to produce low-S signatures.
      lowS: false,
    });
  } catch {
    return false;
  }
}

/** Key pair as stored by the software authenticator. For ML-DSA the secret is the 32-byte seed. */
export interface KeyPair {
  alg: AlgorithmName;
  /** ML-DSA: 32-byte seed (RFC 9964 §4). ES256: 32-byte scalar. */
  secret: Uint8Array;
  publicKey: Uint8Array;
}

export function generateKeyPair(name: AlgorithmName, seed?: Uint8Array): KeyPair {
  if (isMlDsa(name)) {
    const s = seed ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
    if (s.length !== 32) throw new Error('ML-DSA seed must be 32 bytes');
    const { publicKey } = ML_DSA_IMPL[name].keygen(s);
    return { alg: name, secret: s, publicKey };
  }
  const secret = seed ?? p256.utils.randomSecretKey();
  return { alg: name, secret, publicKey: p256.getPublicKey(secret, false) };
}

export function sign(key: KeyPair, message: Uint8Array): Uint8Array {
  if (isMlDsa(key.alg)) {
    // Re-expanding from the seed each time keeps only 32 bytes of secret material at rest.
    const { secretKey } = ML_DSA_IMPL[key.alg].keygen(key.secret);
    try {
      return ML_DSA_IMPL[key.alg].sign(message, secretKey);
    } finally {
      secretKey.fill(0);
    }
  }
  return p256.sign(message, key.secret, { format: 'der', prehash: true });
}
