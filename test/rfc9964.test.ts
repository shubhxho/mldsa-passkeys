import { readFileSync } from 'node:fs';
import { hexToBytes } from '@noble/hashes/utils.js';
import { describe, expect, it } from 'vitest';
import {
  COSE_ALG,
  CoseKeyError,
  ML_DSA_SIZES,
  coseKeyThumbprint,
  decodeCbor,
  encodeCoseKey,
  generateKeyPair,
  parseCoseKey,
  verifySignature,
  type MlDsaName,
} from '../src/index.js';

interface Vector {
  alg: MlDsaName;
  seed: string;
  publicKey: string;
  toBeSigned: string;
  signature: string;
  coseKey?: string;
}

// Examples from RFC 9964 Appendix A, extracted by scripts/extract-rfc9964-vectors.py.
const vectors = JSON.parse(readFileSync(new URL('./vectors/rfc9964.json', import.meta.url), 'utf8')) as {
  jose: Vector[];
  cose: Vector[];
};

describe('RFC 9964 Appendix A examples', () => {
  for (const v of [...vectors.jose, ...vectors.cose]) {
    const kind = v.coseKey ? 'COSE' : 'JOSE';

    it(`${v.alg} (${kind}): all-zero seed derives the published public key`, () => {
      const kp = generateKeyPair(v.alg, hexToBytes(v.seed));
      expect(kp.publicKey).toEqual(hexToBytes(v.publicKey));
      expect(kp.publicKey.length).toBe(ML_DSA_SIZES[v.alg].publicKey);
    });

    it(`${v.alg} (${kind}): published signature verifies, and fails when altered`, () => {
      const pk = hexToBytes(v.publicKey);
      const msg = hexToBytes(v.toBeSigned);
      const sig = hexToBytes(v.signature);
      expect(sig.length).toBe(ML_DSA_SIZES[v.alg].signature);
      expect(verifySignature(v.alg, pk, msg, sig)).toBe(true);
      const bad = sig.slice();
      bad[100]! ^= 1;
      expect(verifySignature(v.alg, pk, msg, bad)).toBe(false);
      const badMsg = msg.slice();
      badMsg[0]! ^= 1;
      expect(verifySignature(v.alg, pk, badMsg, sig)).toBe(false);
    });
  }

  for (const v of vectors.cose) {
    it(`${v.alg}: COSE_Key example matches our labels, kid is the RFC 9679 thumbprint`, () => {
      const m = decodeCbor(hexToBytes(v.coseKey!)) as Map<number, unknown>;
      expect(m.get(1)).toBe(7);
      expect(m.get(3)).toBe(COSE_ALG[v.alg]);
      expect(m.get(-1)).toEqual(hexToBytes(v.publicKey));
      expect(m.get(-2)).toEqual(hexToBytes(v.seed));

      // The example is a private key; a credential public key must never carry priv.
      expect(() => parseCoseKey(m as Map<never, never>)).toThrow(CoseKeyError);

      const pub = { alg: v.alg, publicKey: hexToBytes(v.publicKey) };
      expect(coseKeyThumbprint(pub)).toEqual(m.get(2));

      // Our public COSE_Key is the example minus kid and priv, in deterministic order.
      const ours = decodeCbor(encodeCoseKey(pub)) as Map<number, unknown>;
      expect([...ours.keys()]).toEqual([1, 3, -1]);
    });
  }
});
