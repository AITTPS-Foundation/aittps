import {
  AittpsError,
  b64urlDecode,
  base32,
  canonicalize,
  isObject,
  onlyKeys,
  parseJwk,
  randomToken,
  sha256,
  signDomain,
  utf8,
  verifyDomain,
  type Json,
  type Jwk,
  type SigningKey,
} from '@aittpsprotocol/core';
import { COMMUNITIES_VERSION, type Genesis, type KeySignature } from './types.ts';

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

/** Checks the shape of a genesis object. Anything unknown is rejected. */
export function validateGenesis(value: unknown): Genesis {
  if (!isObject(value) || !onlyKeys(value, ['type', 'version', 'name', 'created', 'nonce', 'owner_keys'])) {
    return bad('Genesis is not valid.');
  }
  if (value.type !== 'community.created') bad('Genesis type is not valid.');
  if (value.version !== COMMUNITIES_VERSION) {
    throw new AittpsError('unsupported_version', 'Genesis version is not supported.', { supported: [COMMUNITIES_VERSION] });
  }
  if (typeof value.name !== 'string' || value.name.trim() === '' || [...value.name].length > 100) bad('Community name is not valid.');
  if (!Number.isSafeInteger(value.created) || (value.created as number) <= 0) bad('Genesis time is not valid.');
  let nonce: Uint8Array;
  try {
    nonce = b64urlDecode(typeof value.nonce === 'string' ? value.nonce : '!');
  } catch {
    return bad('Genesis nonce is not valid.');
  }
  if (nonce.length !== 16) bad('Genesis nonce must be 16 bytes.');
  if (!Array.isArray(value.owner_keys) || value.owner_keys.length < 1 || value.owner_keys.length > 8) {
    return bad('Genesis needs 1 to 8 owner keys.');
  }
  const keys = value.owner_keys.map((k) => parseJwk(k, 'invalid_request'));
  if (new Set(keys.map((k) => k.kid)).size !== keys.length) bad('Genesis repeats an owner key ID.');
  return value as unknown as Genesis;
}

/** `aittps:c:` + lowercase base32 of SHA-256 of the canonical genesis (section 9.1). */
export async function communityId(genesis: Genesis): Promise<string> {
  return 'aittps:c:' + base32(await sha256(utf8(canonicalize(genesis as unknown as Json))));
}

export interface GenesisInput {
  name: string;
  /** Public keys. The first one signs the genesis; the rest are for recovery. */
  ownerKeys: Jwk[];
  /** Unix seconds. */
  created: number;
  /** 16 random bytes as b64url. Defaults to a fresh random value. */
  nonce?: string;
}

/**
 * Creates a community's genesis and signs it. This runs on the owner's device: the host is
 * only ever given the public keys.
 */
export async function createGenesis(
  input: GenesisInput,
  ownerKey: SigningKey,
): Promise<{ genesis: Genesis; id: string; ownerSig: string }> {
  const genesis = validateGenesis({
    type: 'community.created',
    version: COMMUNITIES_VERSION,
    name: input.name,
    created: input.created,
    nonce: input.nonce ?? randomToken(),
    owner_keys: input.ownerKeys,
  });
  if (genesis.owner_keys[0]?.kid !== ownerKey.kid) bad('The first owner key must be the one that signs.');
  const ownerSig = await signDomain('genesis', canonicalize(genesis as unknown as Json), ownerKey);
  return { genesis, id: await communityId(genesis), ownerSig };
}

/** The first owner key signs the genesis. */
export async function verifyGenesis(genesis: Genesis, ownerSig: KeySignature): Promise<boolean> {
  const first = genesis.owner_keys[0];
  if (!first || ownerSig.kid !== first.kid) return false;
  return verifyDomain('genesis', canonicalize(genesis as unknown as Json), ownerSig.sig, first);
}

export function validateKeySignature(value: unknown): KeySignature {
  if (!isObject(value) || !onlyKeys(value, ['kid', 'sig']) || typeof value.kid !== 'string' || typeof value.sig !== 'string') {
    return bad('Signature is not valid.');
  }
  return { kid: value.kid, sig: value.sig };
}
