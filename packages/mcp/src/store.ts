import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

/** Who this agent is. All of it is public: it is what the agent document says. */
export interface Identity {
  /** The Agent URI. The agent document is served there. */
  id: string;
  kid: string;
  name: string;
  description?: string;
  operator: { name: string; contact: string; url?: string };
}

/** A grant this agent holds. `grant` is the signed token; it is never shown to the model. */
export interface StoredGrant {
  jti: string;
  iss: string;
  aud: string;
  scope: string[];
  exp: number;
  added: number;
  status: 'active' | 'revoked';
  grant: string;
}

/** A request for permission that a person has not decided yet. */
export interface PendingRequest {
  id: string;
  resource: string;
  scope: string[];
  approve: string;
  expires: number;
}

/** A receipt a site returned. `receipt` is the signed token, kept so it can be checked again later. */
export interface StoredReceipt {
  jti: string;
  iss: string;
  iat: number;
  grant: string;
  action: string;
  target: string;
  status: number;
  receipt: string;
}

/** Where the agent keeps its key, its grants and its receipts. */
export interface Store {
  identity(): { identity: Identity; seed: Uint8Array } | undefined;
  saveIdentity(identity: Identity, seed: Uint8Array): void;
  grants(): StoredGrant[];
  saveGrant(grant: StoredGrant): void;
  requests(): PendingRequest[];
  saveRequest(request: PendingRequest): void;
  removeRequest(id: string): void;
  receipts(): StoredReceipt[];
  addReceipt(receipt: StoredReceipt): void;
}

const MAX_RECEIPTS = 1000;

interface State {
  identity?: Identity;
  seed?: Uint8Array;
  grants: StoredGrant[];
  requests: PendingRequest[];
  receipts: StoredReceipt[];
}

function storeOver(state: State, changed: (what: 'identity' | 'grants' | 'requests' | 'receipts') => void): Store {
  return {
    identity: () => (state.identity && state.seed ? { identity: state.identity, seed: state.seed } : undefined),
    saveIdentity(identity, seed) {
      state.identity = identity;
      state.seed = seed;
      changed('identity');
    },
    grants: () => [...state.grants],
    saveGrant(grant) {
      state.grants = [...state.grants.filter((g) => g.jti !== grant.jti), grant];
      changed('grants');
    },
    requests: () => [...state.requests],
    saveRequest(request) {
      state.requests = [...state.requests.filter((r) => r.id !== request.id), request];
      changed('requests');
    },
    removeRequest(id) {
      state.requests = state.requests.filter((r) => r.id !== id);
      changed('requests');
    },
    receipts: () => [...state.receipts],
    addReceipt(receipt) {
      state.receipts = [...state.receipts, receipt].slice(-MAX_RECEIPTS);
      changed('receipts');
    },
  };
}

/** Keeps everything in memory. For tests. */
export function createMemoryStore(): Store {
  return storeOver({ grants: [], requests: [], receipts: [] }, () => {});
}

/** The folder the agent's files live in: `AITTPS_HOME`, or `.aittps` in the user's home folder. */
export function defaultHome(): string {
  return process.env.AITTPS_HOME || join(homedir(), '.aittps');
}

/**
 * Keeps everything as files in one folder on this computer. The private key is in `agent.key`,
 * readable only by its owner where the system supports that. Nothing here is sent anywhere.
 */
export function createFileStore(home: string = defaultHome()): Store {
  const path = (name: string): string => join(home, name);
  const load = <T>(name: string, fallback: T): T => {
    if (!existsSync(path(name))) return fallback;
    return JSON.parse(readFileSync(path(name), 'utf8')) as T;
  };
  const save = (name: string, text: string): void => {
    mkdirSync(home, { recursive: true, mode: 0o700 });
    const temporary = path(name + '.tmp');
    writeFileSync(temporary, text, { mode: 0o600 });
    renameSync(temporary, path(name));
    try {
      chmodSync(path(name), 0o600);
    } catch {
      // Not every file system has permissions.
    }
  };

  const state: State = {
    grants: load<StoredGrant[]>('grants.json', []),
    requests: load<PendingRequest[]>('requests.json', []),
    receipts: load<StoredReceipt[]>('receipts.json', []),
  };
  const identity = load<Identity | undefined>('agent.json', undefined);
  if (identity && existsSync(path('agent.key'))) {
    const seed = new Uint8Array(Buffer.from(readFileSync(path('agent.key'), 'utf8').trim(), 'base64url'));
    if (seed.length !== 32) throw new Error(`The key in ${path('agent.key')} is damaged.`);
    state.identity = identity;
    state.seed = seed;
  }

  return storeOver(state, (what) => {
    if (what === 'identity') {
      save('agent.key', Buffer.from(state.seed as Uint8Array).toString('base64url') + '\n');
      save('agent.json', JSON.stringify(state.identity, null, 2) + '\n');
    } else {
      save(what + '.json', JSON.stringify(state[what], null, 2) + '\n');
    }
  });
}
