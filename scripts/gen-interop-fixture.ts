/**
 * Writes test/vectors/interop/typescript.json: ceremonies made by the TypeScript software
 * authenticator, plus deterministic ML-DSA signatures. The Rust and C++ test suites verify
 * this file, and the TypeScript suite verifies the files they write.
 *
 *   npx tsx scripts/gen-interop-fixture.ts
 */

import { writeFileSync } from 'node:fs';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  SoftwareAuthenticator,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  toBase64Url,
  type AlgorithmName,
} from '../src/index.js';

const rpId = 'example.com';
const origin = 'https://example.com';
const ceremonies = [];

for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ES256'] as AlgorithmName[]) {
  const auth = new SoftwareAuthenticator({ algorithms: [alg] });
  const userId = new TextEncoder().encode(`ts-user-${alg}`);
  const reg = generateRegistrationOptions({
    rpId,
    rpName: 'Interop',
    userId,
    userName: 'interop',
    algorithms: [alg],
  });
  const registration = { challenge: reg.challenge, response: auth.createCredential(reg, origin) };
  const login = generateAuthenticationOptions({ rpId });
  const authentication = { challenge: login.challenge, response: auth.getAssertion(login, origin) };
  ceremonies.push({ alg, userHandle: toBase64Url(userId), registration, authentication });
}

// Deterministic (rnd = 0^32) pure ML-DSA, empty context. Every implementation must produce
// exactly these bytes from the same seed and message.
const impls = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 } as const;
const deterministic = Object.entries(impls).map(([alg, impl], i) => {
  const seed = Uint8Array.from({ length: 32 }, (_, j) => (j * 7 + i) & 0xff);
  const message = new TextEncoder().encode(`interop message for ${alg}`);
  const { secretKey, publicKey } = impl.keygen(seed);
  const signature = impl.sign(message, secretKey, { extraEntropy: false });
  return {
    alg,
    seed: bytesToHex(seed),
    message: bytesToHex(message),
    publicKey: bytesToHex(publicKey),
    signature: bytesToHex(signature),
  };
});

writeFileSync(
  'test/vectors/interop/typescript.json',
  JSON.stringify({ generator: 'typescript', rpId, origin, ceremonies, deterministic }, null, 2) + '\n',
);
console.log('wrote test/vectors/interop/typescript.json');
