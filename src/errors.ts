export type VerificationErrorCode =
  | 'bad-encoding'
  | 'client-data'
  | 'challenge'
  | 'origin'
  | 'cross-origin'
  | 'rp-id'
  | 'user-presence'
  | 'user-verification'
  | 'algorithm'
  | 'attestation'
  | 'credential-id'
  | 'user-handle'
  | 'signature'
  | 'sign-count'
  | 'hybrid';

/** Thrown by the verify* functions. `code` is stable; `message` is for humans and logs. */
export class VerificationError extends Error {
  override name = 'VerificationError';
  constructor(
    readonly code: VerificationErrorCode,
    message: string,
  ) {
    super(message);
  }
}
