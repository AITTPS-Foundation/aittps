import { b64url, b64urlDecode, utf8, utf8Decode } from './encoding.ts';
import { AittpsError, type ErrorCode } from './errors.ts';
import { canonicalize, isObject, parseJson, type Json, type JsonObject } from './json.ts';
import { findKey, verifySignature, type Jwks, type SigningKey } from './keys.ts';

/**
 * Compact JWS for grants and receipts. The algorithm is fixed to EdDSA and the type is fixed by
 * the caller: nothing about how to verify is ever taken from the token itself.
 * Header and payload are written as canonical JSON so that a given set of claims always
 * produces the same token.
 */
export async function signJwt(typ: string, claims: JsonObject, key: SigningKey): Promise<string> {
  const header = b64url(utf8(canonicalize({ alg: 'EdDSA', kid: key.kid, typ })));
  const payload = b64url(utf8(canonicalize(claims)));
  const signature = await key.sign(utf8(`${header}.${payload}`));
  return `${header}.${payload}.${b64url(signature)}`;
}

export async function verifyJwt(
  jwt: string,
  typ: string,
  keys: Jwks,
  code: ErrorCode,
): Promise<{ kid: string; claims: JsonObject }> {
  const fail = (message: string): never => {
    throw new AittpsError(code, message);
  };
  if (typeof jwt !== 'string') return fail('Token is not valid.');
  const parts = jwt.split('.');
  if (parts.length !== 3) return fail('Token is not valid.');
  const [h, p, s] = parts as [string, string, string];

  let header: Json;
  let claims: Json;
  let signature: Uint8Array;
  try {
    header = parseJson(utf8Decode(b64urlDecode(h)));
    claims = parseJson(utf8Decode(b64urlDecode(p)));
    signature = b64urlDecode(s);
  } catch {
    return fail('Token is not valid.');
  }
  if (!isObject(header) || Object.keys(header).sort().join() !== 'alg,kid,typ') return fail('Token header is not valid.');
  if (header.alg !== 'EdDSA') return fail('Token algorithm is not supported.');
  if (header.typ !== typ) return fail('Token is the wrong type.');
  if (typeof header.kid !== 'string') return fail('Token header is not valid.');
  const jwk = findKey(keys, header.kid);
  if (!jwk) return fail('Token was signed with an unknown key.');
  if (!(await verifySignature(jwk, utf8(`${h}.${p}`), signature))) return fail('Token signature is not valid.');
  if (!isObject(claims)) return fail('Token claims are not valid.');
  return { kid: header.kid, claims: claims as JsonObject };
}

/** Reads a token's claims WITHOUT verifying it. Only for logging a `jti` or picking a cache key. */
export function peekJwtClaims(jwt: string): JsonObject | undefined {
  try {
    const claims = parseJson(utf8Decode(b64urlDecode(jwt.split('.')[1] ?? '')));
    return isObject(claims) ? (claims as JsonObject) : undefined;
  } catch {
    return undefined;
  }
}
