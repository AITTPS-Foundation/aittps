import { AittpsError } from './errors.ts';
import { HASH_TAG, sha256Tag } from './hash.ts';
import { utf8 } from './encoding.ts';
import { isId } from './ids.ts';
import { isObject, onlyKeys, type JsonObject } from './json.ts';
import { signJwt, verifyJwt } from './jwt.ts';
import type { Jwks, SigningKey } from './keys.ts';

export const RECEIPT_TYP = 'aittps-receipt+jwt';

/** The claims of a receipt (section 8). */
export interface ReceiptClaims {
  iss: string;
  iat: number;
  jti: string;
  agent: string;
  grant: string;
  /** The `Agent-Scope` value that was used. */
  action: string;
  /** The full request URL. */
  target: string;
  status: number;
  /** `sha256:` + hash of the request's signature base. */
  req: string;
  community?: string;
  event?: string;
}

const CLAIMS = ['iss', 'iat', 'jti', 'agent', 'grant', 'action', 'target', 'status', 'req', 'community', 'event'];

export function validateReceiptClaims(value: unknown): ReceiptClaims {
  const fail = (): never => {
    throw new AittpsError('invalid_signature', 'Receipt claims are not valid.');
  };
  if (!isObject(value) || !onlyKeys(value, CLAIMS)) return fail();
  for (const name of ['iss', 'agent', 'action', 'target'] as const) {
    if (typeof value[name] !== 'string' || value[name] === '') fail();
  }
  if (!isId('rcp', value.jti) || !isId('grt', value.grant)) fail();
  if (!Number.isSafeInteger(value.iat) || !Number.isSafeInteger(value.status)) fail();
  if (typeof value.req !== 'string' || !HASH_TAG.test(value.req)) fail();
  if (value.community !== undefined && typeof value.community !== 'string') fail();
  if (value.event !== undefined && !isId('evt', value.event)) fail();
  return value as unknown as ReceiptClaims;
}

/** The value of a receipt's `req` claim for a request's signature base. */
export function requestHash(signatureBase: string): Promise<string> {
  return sha256Tag(utf8(signatureBase));
}

export async function issueReceipt(claims: ReceiptClaims, key: SigningKey): Promise<string> {
  validateReceiptClaims(claims);
  return signJwt(RECEIPT_TYP, claims as unknown as JsonObject, key);
}

/**
 * Verifies a receipt against the host's keys. Pass current and retired keys together to check
 * an old receipt. The caller still has to compare `req` with the request it sent.
 */
export async function verifyReceipt(jwt: string, hostKeys: Jwks): Promise<ReceiptClaims> {
  const { claims } = await verifyJwt(jwt, RECEIPT_TYP, hostKeys, 'invalid_signature');
  return validateReceiptClaims(claims);
}
