import { b64url, b64urlDecode, concatBytes, hexDecode, utf8 } from './encoding.ts';
import { AittpsError, type ErrorCode } from './errors.ts';
import { isObject, onlyKeys } from './json.ts';

/** An Ed25519 public key (section 4). */
export interface Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  kid: string;
  use?: 'sig';
  alg?: 'EdDSA';
}

export interface Jwks {
  keys: Jwk[];
}

/** A key that can sign. Production keys can stay in a KMS behind this interface. */
export interface SigningKey {
  kid: string;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

export const KID = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_KEYS = 16;
const ED25519 = { name: 'Ed25519' } as const;

export function parseJwk(value: unknown, code: ErrorCode = 'invalid_identity'): Jwk {
  const fail = (message: string): never => {
    throw new AittpsError(code, message);
  };
  if (!isObject(value)) return fail('Key is not an object.');
  if ('d' in value) fail('Key document contains a private key.');
  if (!onlyKeys(value, ['kty', 'crv', 'x', 'kid', 'use', 'alg'])) fail('Key has unknown members.');
  if (value.kty !== 'OKP' || value.crv !== 'Ed25519') fail('Only Ed25519 keys are supported.');
  if (typeof value.kid !== 'string' || !KID.test(value.kid)) fail('Key ID is not valid.');
  if (value.use !== undefined && value.use !== 'sig') fail('Key is not a signing key.');
  if (value.alg !== undefined && value.alg !== 'EdDSA') fail('Key algorithm is not supported.');
  if (typeof value.x !== 'string') return fail('Key is missing its public value.');
  let raw: Uint8Array;
  try {
    raw = b64urlDecode(value.x);
  } catch {
    return fail('Key public value is not valid.');
  }
  if (raw.length !== 32) fail('Key public value is not valid.');
  const jwk: Jwk = { kty: 'OKP', crv: 'Ed25519', x: value.x, kid: value.kid as string };
  if (value.use === 'sig') jwk.use = 'sig';
  if (value.alg === 'EdDSA') jwk.alg = 'EdDSA';
  return jwk;
}

export function parseJwks(value: unknown, code: ErrorCode = 'invalid_identity'): Jwks {
  if (!isObject(value) || !Array.isArray(value.keys) || !onlyKeys(value, ['keys'])) {
    throw new AittpsError(code, 'Key set is not valid.');
  }
  if (value.keys.length > MAX_KEYS) throw new AittpsError(code, 'Key set is too large.');
  const keys = value.keys.map((k) => parseJwk(k, code));
  if (new Set(keys.map((k) => k.kid)).size !== keys.length) {
    throw new AittpsError(code, 'Key set has a repeated key ID.');
  }
  return { keys };
}

export function findKey(jwks: Jwks, kid: string): Jwk | undefined {
  return jwks.keys.find((k) => k.kid === kid);
}

/** Verifies an Ed25519 signature. Returns false, never throws, for a bad key or signature. */
export async function verifySignature(jwk: Jwk, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      ED25519,
      false,
      ['verify'],
    );
    return await crypto.subtle.verify(ED25519, key, signature as BufferSource, data as BufferSource);
  } catch {
    return false;
  }
}

// PKCS #8 wrapper for a raw 32-byte Ed25519 seed (RFC 8410).
const PKCS8_PREFIX = hexDecode('302e020100300506032b657004220420');

/** Builds a signing key from a 32-byte seed. For tests, demos and small deployments. */
export async function signingKeyFromSeed(kid: string, seed: Uint8Array): Promise<{ key: SigningKey; jwk: Jwk }> {
  if (!KID.test(kid)) throw new AittpsError('invalid_request', 'Key ID is not valid.');
  if (seed.length !== 32) throw new AittpsError('invalid_request', 'Seed must be 32 bytes.');
  const pkcs8 = concatBytes(PKCS8_PREFIX, seed) as BufferSource;
  // The public key can only be read from an extractable import, so import twice.
  const extractable = await crypto.subtle.importKey('pkcs8', pkcs8, ED25519, true, ['sign']);
  const exported = await crypto.subtle.exportKey('jwk', extractable);
  const secret = await crypto.subtle.importKey('pkcs8', pkcs8, ED25519, false, ['sign']);
  return {
    key: {
      kid,
      async sign(data: Uint8Array): Promise<Uint8Array> {
        return new Uint8Array(await crypto.subtle.sign(ED25519, secret, data as BufferSource));
      },
    },
    jwk: { kty: 'OKP', crv: 'Ed25519', x: exported.x as string, kid, use: 'sig', alg: 'EdDSA' },
  };
}

/** Generates a new key pair. The seed is returned so the caller can store it; never log it. */
export async function generateSigningKey(kid: string): Promise<{ key: SigningKey; jwk: Jwk; seed: Uint8Array }> {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return { ...(await signingKeyFromSeed(kid, seed)), seed };
}

/** Signature domains (section 3): a signature made for one purpose can't be reused for another. */
export const DOMAINS = {
  genesis: 'aittps-genesis-v1',
  event: 'aittps-event-v1',
  move: 'aittps-move-v1',
  export: 'aittps-export-v1',
} as const;

export type Domain = keyof typeof DOMAINS;

export function domainBytes(domain: Domain, payload: string): Uint8Array {
  return utf8(DOMAINS[domain] + '\n' + payload);
}

export async function signDomain(domain: Domain, payload: string, key: SigningKey): Promise<string> {
  return b64url(await key.sign(domainBytes(domain, payload)));
}

export async function verifyDomain(domain: Domain, payload: string, signature: string, jwk: Jwk): Promise<boolean> {
  let sig: Uint8Array;
  try {
    sig = b64urlDecode(signature);
  } catch {
    return false;
  }
  return verifySignature(jwk, domainBytes(domain, payload), sig);
}
