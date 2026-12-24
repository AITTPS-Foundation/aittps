export type ErrorCode =
  | 'invalid_request'
  | 'invalid_scope'
  | 'unsupported_version'
  | 'invalid_identity'
  | 'invalid_signature'
  | 'stale_request'
  | 'replayed'
  | 'invalid_grant'
  | 'expired'
  | 'revoked'
  | 'insufficient_scope'
  | 'uses_exhausted'
  | 'forbidden'
  | 'not_found'
  | 'rate_limited';

const STATUS: Record<ErrorCode, number> = {
  invalid_request: 400,
  invalid_scope: 400,
  unsupported_version: 400,
  invalid_identity: 401,
  invalid_signature: 401,
  stale_request: 401,
  replayed: 401,
  invalid_grant: 401,
  expired: 401,
  revoked: 401,
  insufficient_scope: 403,
  uses_exhausted: 403,
  forbidden: 403,
  not_found: 404,
  rate_limited: 429,
};

/** Extra fields that are safe to show to the caller (section 7.3). */
export interface ErrorDetails {
  required?: string;
  action?: string;
  retryAfter?: number;
  supported?: string[];
}

/** The only error type the protocol code throws. `message` is always safe to return to a caller. */
export class AittpsError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly details: ErrorDetails;

  constructor(code: ErrorCode, message: string, details: ErrorDetails = {}) {
    super(message);
    this.name = 'AittpsError';
    this.code = code;
    this.status = STATUS[code];
    this.details = details;
  }
}

export function isAittpsError(value: unknown): value is AittpsError {
  return value instanceof AittpsError;
}
