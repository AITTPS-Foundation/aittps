import { parseAgentDocument, type AgentDocument } from './documents.ts';
import { AittpsError } from './errors.ts';
import { findKey, type Jwk } from './keys.ts';
import { parseAgentUri } from './net.ts';

/** Fetches the raw text of an agent document. It MUST apply the rules of section 4.3. */
export type DocumentFetcher = (uri: string) => Promise<{ body: string; maxAge?: number }>;

export interface AgentResolver {
  /** Returns the agent's document and the key named `kid`. Throws `invalid_identity`. */
  resolve(agent: string, kid: string): Promise<{ document: AgentDocument; key: Jwk }>;
  /** Returns the agent's document, for showing to an admin at install time. */
  document(agent: string): Promise<AgentDocument>;
}

const MAX_AGE = 300;
const FAILURE_TTL = 30;
const REFETCH_INTERVAL = 60;
const MAX_ENTRIES = 10_000;

interface Entry {
  document?: AgentDocument;
  expires: number;
  failedUntil: number;
  lastRefetch: number;
  pending?: Promise<AgentDocument>;
}

/**
 * Caches agent documents (section 4.3): `max-age` is honoured up to 300 seconds, a request
 * naming an unknown key triggers one refetch at most every 60 seconds per agent, failures are
 * cached for 30 seconds, and an expired document is never served because a refetch failed.
 */
export function createAgentResolver(opts: { fetch: DocumentFetcher; clock?: () => number }): AgentResolver {
  const clock = opts.clock ?? ((): number => Math.floor(Date.now() / 1000));
  const cache = new Map<string, Entry>();

  const entryFor = (agent: string): Entry => {
    let entry = cache.get(agent);
    if (!entry) {
      if (cache.size >= MAX_ENTRIES) {
        const oldest = cache.keys().next().value;
        if (oldest !== undefined) cache.delete(oldest);
      }
      entry = { expires: 0, failedUntil: 0, lastRefetch: -Infinity };
      cache.set(agent, entry);
    }
    return entry;
  };

  const load = (agent: string, entry: Entry): Promise<AgentDocument> => {
    if (entry.pending) return entry.pending;
    if (entry.failedUntil > clock()) {
      return Promise.reject(new AittpsError('invalid_identity', 'Agent document could not be fetched.'));
    }
    const pending = (async (): Promise<AgentDocument> => {
      try {
        const { body, maxAge } = await opts.fetch(agent);
        const document = parseAgentDocument(body, agent);
        entry.document = document;
        entry.expires = clock() + Math.min(Math.max(maxAge ?? MAX_AGE, 0), MAX_AGE);
        return document;
      } catch (error) {
        delete entry.document;
        entry.expires = 0;
        entry.failedUntil = clock() + FAILURE_TTL;
        if (error instanceof AittpsError && error.code === 'invalid_identity') throw error;
        throw new AittpsError('invalid_identity', 'Agent document could not be fetched.');
      } finally {
        delete entry.pending;
      }
    })();
    entry.pending = pending;
    return pending;
  };

  const current = (agent: string, entry: Entry): Promise<AgentDocument> => {
    if (entry.document && entry.expires > clock()) return Promise.resolve(entry.document);
    return load(agent, entry);
  };

  return {
    async document(agent: string): Promise<AgentDocument> {
      parseAgentUri(agent);
      return current(agent, entryFor(agent));
    },

    async resolve(agent: string, kid: string): Promise<{ document: AgentDocument; key: Jwk }> {
      parseAgentUri(agent);
      const entry = entryFor(agent);
      const wasCached = entry.document !== undefined && entry.expires > clock();
      let document = await current(agent, entry);
      let key = findKey(document.keys, kid);
      // The agent may have rotated its key since the document was cached.
      if (!key && wasCached && clock() - entry.lastRefetch >= REFETCH_INTERVAL) {
        entry.lastRefetch = clock();
        document = await load(agent, entry);
        key = findKey(document.keys, kid);
      }
      if (!key) throw new AittpsError('invalid_identity', 'Agent document does not list this key.');
      return { document, key };
    },
  };
}
