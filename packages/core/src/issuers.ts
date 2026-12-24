import { parseHostDocument } from './documents.ts';
import { AittpsError } from './errors.ts';
import { isId } from './ids.ts';
import { isObject, onlyKeys, parseJson } from './json.ts';
import type { Jwks } from './keys.ts';

export const GRANT_STATUS_MEDIA_TYPE = 'application/aittps-grant-status+json';

/** What an issuer says about one grant it issued for use on another site. */
export interface GrantStatus {
  jti: string;
  status: 'active' | 'revoked';
  exp: number;
}

/** Parses a grant status. Fails closed on anything it does not know. */
export function parseGrantStatus(text: string, jti: string): GrantStatus {
  const fail = (): never => {
    throw new AittpsError('invalid_grant', 'The issuer gave no usable answer about this grant.');
  };
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    return fail();
  }
  if (!isObject(value) || !onlyKeys(value, ['jti', 'status', 'exp'])) return fail();
  if (value.jti !== jti || !isId('grt', value.jti)) fail();
  if (value.status !== 'active' && value.status !== 'revoked') fail();
  if (!Number.isSafeInteger(value.exp)) fail();
  return value as unknown as GrantStatus;
}

/** Fetches one URL on an issuer the host chose to trust. It MUST refuse redirects. */
export type IssuerFetcher = (url: string) => Promise<{ status: number; body: string }>;

/**
 * What a host knows about the other issuers it accepts grants from: their keys, and whether a
 * grant of theirs is still active.
 */
export interface IssuerDirectory {
  /** The issuer's current keys. `refresh` asks again, at most once a minute per issuer. */
  keys(issuer: string, refresh?: boolean): Promise<Jwks>;
  /** Whether the issuer still stands behind this grant. Throws `invalid_grant` if it cannot be learned. */
  status(issuer: string, jti: string): Promise<'active' | 'revoked'>;
}

const DOCUMENT_TTL = 300;
const REFRESH_INTERVAL = 60;
const FAILURE_TTL = 30;
/** How long an "active" answer may be reused. This is the longest a revoked grant can keep working elsewhere. */
export const GRANT_STATUS_TTL = 60;
const REVOKED_TTL = 3600;
const MAX_ENTRIES = 10_000;

interface IssuerEntry {
  keys?: Jwks;
  statusUrl?: string;
  expires: number;
  failedUntil: number;
  lastFetch: number;
}

export function createIssuerDirectory(opts: { fetch: IssuerFetcher; clock?: () => number }): IssuerDirectory {
  const clock = opts.clock ?? ((): number => Math.floor(Date.now() / 1000));
  const issuers = new Map<string, IssuerEntry>();
  const statuses = new Map<string, { status: 'active' | 'revoked'; expires: number }>();
  const unreachable = (): never => {
    throw new AittpsError('invalid_grant', "This grant's issuer could not be reached.");
  };

  async function load(issuer: string, refresh: boolean): Promise<IssuerEntry> {
    let entry = issuers.get(issuer);
    if (!entry) {
      entry = { expires: 0, failedUntil: 0, lastFetch: -Infinity };
      issuers.set(issuer, entry);
    }
    const now = clock();
    const fresh = entry.keys !== undefined && entry.expires > now;
    if (fresh && !(refresh && now - entry.lastFetch >= REFRESH_INTERVAL)) return entry;
    if (entry.failedUntil > now) return unreachable();
    entry.lastFetch = now;
    try {
      const reply = await opts.fetch(issuer + '/.well-known/aittps');
      if (reply.status !== 200) throw new Error('not found');
      const doc = parseHostDocument(reply.body, issuer);
      if (doc.grant_status === undefined) throw new Error('issuer answers no status questions');
      entry.keys = doc.keys;
      entry.statusUrl = doc.grant_status;
      entry.expires = now + DOCUMENT_TTL;
    } catch {
      // Never keep trusting keys because a refetch failed.
      delete entry.keys;
      delete entry.statusUrl;
      entry.expires = 0;
      entry.failedUntil = now + FAILURE_TTL;
      return unreachable();
    }
    return entry;
  }

  return {
    async keys(issuer, refresh = false) {
      return (await load(issuer, refresh)).keys as Jwks;
    },
    async status(issuer, jti) {
      if (!isId('grt', jti)) throw new AittpsError('invalid_grant', 'Grant ID is not valid.');
      const key = `${issuer}\n${jti}`;
      const now = clock();
      const hit = statuses.get(key);
      if (hit && hit.expires > now) return hit.status;
      statuses.delete(key);
      const entry = await load(issuer, false);
      let answer: GrantStatus;
      try {
        const reply = await opts.fetch(`${entry.statusUrl}/${jti}`);
        if (reply.status !== 200) throw new Error('no answer');
        answer = parseGrantStatus(reply.body, jti);
      } catch {
        // Not knowing is not the same as active.
        return unreachable();
      }
      if (statuses.size >= MAX_ENTRIES) {
        const oldest = statuses.keys().next().value;
        if (oldest !== undefined) statuses.delete(oldest);
      }
      // A revoked grant stays revoked, so that answer can be kept for longer.
      statuses.set(key, { status: answer.status, expires: now + (answer.status === 'active' ? GRANT_STATUS_TTL : REVOKED_TTL) });
      return answer.status;
    },
  };
}

/**
 * Fetches from issuers over HTTPS with the platform's `fetch`. Issuer origins come from the
 * host's own configuration, never from a request, so this is not the agent-document fetcher.
 */
export function httpIssuerFetcher(send: typeof fetch = fetch): IssuerFetcher {
  return async (url) => {
    if (new URL(url).protocol !== 'https:') throw new Error('Issuers are reached over HTTPS only.');
    const response = await send(url, { redirect: 'error', signal: AbortSignal.timeout(5000), headers: { Accept: 'application/json' } });
    const body = await response.text();
    if (body.length > 64 * 1024) throw new Error('Answer is too large.');
    return { status: response.status, body };
  };
}
