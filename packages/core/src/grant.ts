import { AittpsError } from './errors.ts';
import { isId } from './ids.ts';
import { isObject, onlyKeys, type JsonObject } from './json.ts';
import { signJwt, verifyJwt } from './jwt.ts';
import type { Jwks, SigningKey } from './keys.ts';
import { parseScope, type Scope } from './scope.ts';

export const GRANT_TYP = 'aittps-grant+jwt';
export const MAX_GRANT_LIFETIME = 90 * 24 * 60 * 60;
export const MAX_GRANT_BYTES = 6 * 1024;
export const COMMUNITY_ID = /^aittps:c:[a-z2-7]{52}$/;

export type Principal = 'human' | 'organization' | 'community';

/** The claims of a grant (section 6). */
export interface GrantClaims {
  iss: string;
  sub: string;
  aud: string;
  agent: string;
  scope: string[];
  iat: number;
  exp: number;
  jti: string;
  principal: Principal;
  community?: string;
  assurance?: string;
}

const CLAIMS = ['iss', 'sub', 'aud', 'agent', 'scope', 'iat', 'exp', 'jti', 'principal', 'community', 'assurance'];

function isUrl(value: unknown, originOnly: boolean): value is string {
  if (typeof value !== 'string' || value.length > 2048) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  if (url.username || url.password || url.hash) return false;
  return originOnly ? url.origin === value : url.href === value;
}

const isTime = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) > 0;

/** Checks the shape of grant claims. Fails closed on any unknown claim or value. */
export function validateGrantClaims(value: unknown): GrantClaims {
  const fail = (message: string): never => {
    throw new AittpsError('invalid_grant', message);
  };
  if (!isObject(value) || !onlyKeys(value, CLAIMS)) return fail('Grant has unknown claims.');
  if (!isUrl(value.iss, true)) fail('Grant issuer is not valid.');
  if (typeof value.sub !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(value.sub)) fail('Grant subject is not valid.');
  // A resource's address, or a site's bare origin (section 6).
  if (!isUrl(value.aud, false) && !isUrl(value.aud, true)) fail('Grant audience is not valid.');
  if (!isUrl(value.agent, false)) fail('Grant agent is not valid.');
  if (!isId('grt', value.jti)) fail('Grant ID is not valid.');
  if (!isTime(value.iat) || !isTime(value.exp)) return fail('Grant dates are not valid.');
  if (value.exp <= value.iat || value.exp - value.iat > MAX_GRANT_LIFETIME) fail('Grant lifetime is not valid.');
  if (value.principal !== 'human' && value.principal !== 'organization' && value.principal !== 'community') {
    fail('Grant principal is not valid.');
  }
  if (value.community !== undefined && (typeof value.community !== 'string' || !COMMUNITY_ID.test(value.community))) {
    fail('Grant community is not valid.');
  }
  if (value.assurance !== undefined && (typeof value.assurance !== 'string' || !/^[a-z0-9-]{1,64}$/.test(value.assurance))) {
    fail('Grant assurance is not valid.');
  }
  if (!Array.isArray(value.scope) || value.scope.length < 1 || value.scope.length > 32) {
    return fail('Grant must have 1 to 32 scopes.');
  }
  for (const entry of value.scope) {
    if (typeof entry !== 'string') return fail('Grant scope is not valid.');
    try {
      parseScope(entry);
    } catch {
      fail('Grant scope is not valid.');
    }
  }
  return value as unknown as GrantClaims;
}

export function grantScopes(claims: GrantClaims): Scope[] {
  return claims.scope.map(parseScope);
}

export async function issueGrant(claims: GrantClaims, key: SigningKey): Promise<string> {
  validateGrantClaims(claims);
  const jwt = await signJwt(GRANT_TYP, claims as unknown as JsonObject, key);
  if (jwt.length >= MAX_GRANT_BYTES) throw new AittpsError('invalid_grant', 'Grant is too large.');
  return jwt;
}

export interface VerifyGrantOptions {
  /** Unix seconds. */
  now: number;
  /** Issuer origins this verifier trusts. In version 1 a host trusts only itself. */
  trustedIssuers: readonly string[];
  /** The `Agent` header of the request carrying the grant. */
  agent: string;
  /** Seconds of clock difference to tolerate on `iat`. */
  skew?: number;
}

/**
 * Checks a grant's header, signature, issuer, agent and dates (section 7.2, step 6).
 * `aud` and `community` depend on the resource and are checked by the caller.
 * A valid result is not enough to act on: the stored grant must also be active (step 7).
 */
export async function verifyGrant(jwt: string, issuerKeys: Jwks, opts: VerifyGrantOptions): Promise<GrantClaims> {
  if (typeof jwt !== 'string' || jwt.length >= MAX_GRANT_BYTES) {
    throw new AittpsError('invalid_grant', 'Grant is too large.');
  }
  const { claims: raw } = await verifyJwt(jwt, GRANT_TYP, issuerKeys, 'invalid_grant');
  const claims = validateGrantClaims(raw);
  if (!opts.trustedIssuers.includes(claims.iss)) throw new AittpsError('invalid_grant', 'Grant issuer is not trusted.');
  if (claims.agent !== opts.agent) throw new AittpsError('invalid_grant', 'Grant was issued to a different agent.');
  if (claims.iat > opts.now + (opts.skew ?? 30)) throw new AittpsError('invalid_grant', 'Grant is not valid yet.');
  if (claims.exp <= opts.now) throw new AittpsError('expired', 'Grant has expired.');
  return claims;
}
