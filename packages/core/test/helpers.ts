import { readFileSync } from 'node:fs';
import { hexDecode, signingKeyFromSeed, type Jwk, type Json, type SigningKey } from '../src/index.ts';

export interface ScopeCase {
  name: string;
  grant_scope: string[];
  request: string;
  required: { action: string; in?: string };
  allow: boolean;
  error?: string;
}

export interface VectorEvent {
  event: Record<string, Json> & {
    body: Json;
    body_salt: string;
    host_sig: { kid: string; sig: string };
    body_hash: string;
    seq: number;
    prev: string | null;
    id: string;
  };
  envelope_jcs: string;
  event_hash: string;
}

export interface Vectors {
  clock_now: number;
  keys: Record<'agent' | 'host' | 'owner' | 'recovery', { seed_hex: string; public_jwk: Jwk }>;
  jcs: { input: Json; output: string }[];
  genesis: { object: Json; jcs: string; community_id: string; owner_sig: string };
  events: VectorEvent[];
  grant: { claims: Record<string, Json>; jwt: string };
  signed_request: {
    method: string;
    url: string;
    body: string;
    headers: Record<string, string>;
    signature_base: string;
  };
  receipt: { claims: Record<string, Json>; jwt: string };
  scope_cases: ScopeCase[];
}

// The vectors are the contract. Never edit them to make a test pass.
export const vectors = JSON.parse(
  readFileSync(new URL('../../../test/vectors/vectors.json', import.meta.url), 'utf8'),
) as Vectors;

export async function vectorKey(name: keyof Vectors['keys']): Promise<{ key: SigningKey; jwk: Jwk }> {
  const entry = vectors.keys[name];
  return signingKeyFromSeed(entry.public_jwk.kid, hexDecode(entry.seed_hex));
}
