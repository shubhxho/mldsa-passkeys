import { equalBytes, fromBase64Url, fromUtf8, utf8 } from './bytes.js';
import { VerificationError } from './errors.js';

export interface CollectedClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
  topOrigin?: string;
}

export function parseClientDataJSON(bytes: Uint8Array): CollectedClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(fromUtf8(bytes));
  } catch {
    throw new VerificationError('client-data', 'clientDataJSON is not valid UTF-8 JSON');
  }
  if (typeof parsed !== 'object' || parsed === null) {
    throw new VerificationError('client-data', 'clientDataJSON is not an object');
  }
  const c = parsed as Record<string, unknown>;
  if (typeof c.type !== 'string' || typeof c.challenge !== 'string' || typeof c.origin !== 'string') {
    throw new VerificationError('client-data', 'clientDataJSON is missing type, challenge or origin');
  }
  if (c.crossOrigin !== undefined && typeof c.crossOrigin !== 'boolean') {
    throw new VerificationError('client-data', 'clientDataJSON.crossOrigin must be a boolean');
  }
  return c as unknown as CollectedClientData;
}

export interface ClientDataExpectations {
  type: 'webauthn.create' | 'webauthn.get';
  challenge: string;
  origin: string | string[];
}

export function checkClientData(c: CollectedClientData, expected: ClientDataExpectations): void {
  if (c.type !== expected.type) {
    throw new VerificationError('client-data', `expected type ${expected.type}, got ${c.type}`);
  }
  // Compare decoded bytes so equivalent encodings can't slip through and timing doesn't leak.
  let got: Uint8Array;
  try {
    got = fromBase64Url(c.challenge);
  } catch {
    throw new VerificationError('challenge', 'challenge is not base64url');
  }
  if (!equalBytes(got, fromBase64Url(expected.challenge))) {
    throw new VerificationError('challenge', 'challenge does not match');
  }
  const origins = Array.isArray(expected.origin) ? expected.origin : [expected.origin];
  if (!origins.includes(c.origin)) {
    throw new VerificationError('origin', `unexpected origin ${c.origin}`);
  }
  if (c.crossOrigin === true) {
    throw new VerificationError('cross-origin', 'cross-origin ceremonies are not accepted');
  }
}

export function buildClientDataJSON(
  type: 'webauthn.create' | 'webauthn.get',
  challenge: string,
  origin: string,
): Uint8Array {
  return utf8(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
}
