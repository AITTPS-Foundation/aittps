import { AittpsError } from './errors.ts';
import { isObject, parseJson } from './json.ts';
import { parseJwks, type Jwks } from './keys.ts';
import { isAction, isActionName } from './scope.ts';

export const CORE_VERSION = 'aittps/1';
export const AGENT_MEDIA_TYPE = 'application/aittps+json';

/** What an agent publishes at its Agent URI (section 4.1). */
export interface AgentDocument {
  version: 'aittps/1';
  id: string;
  name: string;
  description?: string;
  operator: { name: string; contact: string; url?: string };
  keys: Jwks;
  /** Actions the agent would like. Shown to the admin. Grants nothing. */
  requests?: string[];
}

const isText = (value: unknown, max: number): value is string =>
  typeof value === 'string' && value.length > 0 && value.length <= max;

/** Parses an agent document. `fetched` is the URI it came from; `id` must equal it byte for byte. */
export function parseAgentDocument(text: string, fetched: string): AgentDocument {
  const fail = (message: string): never => {
    throw new AittpsError('invalid_identity', message);
  };
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    return fail('Agent document is not valid JSON.');
  }
  if (!isObject(value)) return fail('Agent document is not valid.');
  if (value.version !== CORE_VERSION) fail('Agent document version is not supported.');
  if (value.id !== fetched) fail('Agent document id does not match its address.');
  if (!isText(value.name, 100)) fail('Agent document needs a name.');
  const operator = value.operator;
  if (!isObject(operator) || !isText(operator.name, 100) || !isText(operator.contact, 320)) {
    return fail('Agent document needs an operator name and contact.');
  }
  if (operator.url !== undefined && !isText(operator.url, 2048)) fail('Agent document operator URL is not valid.');
  if (value.description !== undefined && !isText(value.description, 500)) fail('Agent document description is not valid.');
  const keys = parseJwks(value.keys, 'invalid_identity');
  if (keys.keys.length === 0) fail('Agent document has no keys.');

  const doc: AgentDocument = {
    version: CORE_VERSION,
    id: fetched,
    name: value.name as string,
    operator: { name: operator.name, contact: operator.contact },
    keys,
  };
  if (typeof operator.url === 'string') doc.operator.url = operator.url;
  if (typeof value.description === 'string') doc.description = value.description;
  if (value.requests !== undefined) {
    if (!Array.isArray(value.requests) || value.requests.length > 64 || !value.requests.every(isAction)) {
      return fail('Agent document requests are not valid.');
    }
    doc.requests = value.requests as string[];
  }
  return doc;
}

export interface HostEndpoint {
  method: string;
  path: string;
  action: string | null;
}

/** What a host publishes at `/.well-known/aittps` (section 4.2). */
export interface HostDocument {
  version: 'aittps/1';
  issuer: string;
  protocols: string[];
  contact: string;
  /** Signs new grants, events and receipts. */
  keys: Jwks;
  /** Only verifies old events and receipts. Never grants. */
  retired_keys: Jwks;
  trusted_issuers: string[];
  endpoints: HostEndpoint[];
  /** aittps/1.1: where an agent sends a grant request. Absent if the host takes none. */
  grant_requests?: string;
  /** Where another host asks whether a grant this host issued for it is still active. Absent if it issues none. */
  grant_status?: string;
  /** aittps/1.1: the actions this host understands, with a sentence a person can read. */
  actions?: HostAction[];
}

/** One action a host understands (aittps/1.1, section A2). */
export interface HostAction {
  name: string;
  /** Shown to a person deciding on a grant. Plain text. */
  description: string;
  /** True if an agent can never be granted it. */
  never_for_agents?: boolean;
}

/** Parses a host document. `origin` is where it was fetched from; `issuer` must equal it. */
export function parseHostDocument(text: string, origin: string): HostDocument {
  const fail = (message: string): never => {
    throw new AittpsError('invalid_identity', message);
  };
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    return fail('Host document is not valid JSON.');
  }
  if (!isObject(value)) return fail('Host document is not valid.');
  if (value.version !== CORE_VERSION) fail('Host document version is not supported.');
  if (value.issuer !== origin) fail('Host document issuer does not match its address.');
  if (!isText(value.contact, 320)) fail('Host document needs a contact.');
  const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((s) => typeof s === 'string');
  if (!strings(value.protocols) || !strings(value.trusted_issuers)) return fail('Host document is not valid.');
  if (!Array.isArray(value.endpoints)) return fail('Host document is not valid.');
  const endpoints: HostEndpoint[] = [];
  for (const entry of value.endpoints) {
    if (!isObject(entry) || typeof entry.method !== 'string' || typeof entry.path !== 'string') {
      return fail('Host document is not valid.');
    }
    if (entry.action !== null && entry.action !== undefined && typeof entry.action !== 'string') {
      return fail('Host document is not valid.');
    }
    endpoints.push({ method: entry.method, path: entry.path, action: (entry.action as string | undefined) ?? null });
  }
  const doc: HostDocument = {
    version: CORE_VERSION,
    issuer: origin,
    protocols: value.protocols,
    contact: value.contact as string,
    keys: parseJwks(value.keys, 'invalid_identity'),
    retired_keys: parseJwks(value.retired_keys ?? { keys: [] }, 'invalid_identity'),
    trusted_issuers: value.trusted_issuers,
    endpoints,
  };
  if (value.grant_requests !== undefined) {
    // It must be on the host itself: an agent signs for this address.
    if (typeof value.grant_requests !== 'string' || !value.grant_requests.startsWith(origin + '/')) {
      return fail('Host document is not valid.');
    }
    doc.grant_requests = value.grant_requests;
  }
  if (value.grant_status !== undefined) {
    // It must be on the host itself: only the issuer can speak for its own grants.
    if (typeof value.grant_status !== 'string' || !value.grant_status.startsWith(origin + '/')) {
      return fail('Host document is not valid.');
    }
    doc.grant_status = value.grant_status;
  }
  if (value.actions !== undefined) {
    if (!Array.isArray(value.actions) || value.actions.length > 256) return fail('Host document is not valid.');
    doc.actions = value.actions.map((entry: unknown): HostAction => {
      if (!isObject(entry) || !isActionName(entry.name) || !isText(entry.description, 280)) return fail('Host document is not valid.');
      const action: HostAction = { name: entry.name, description: entry.description };
      if (entry.never_for_agents !== undefined) {
        if (typeof entry.never_for_agents !== 'boolean') return fail('Host document is not valid.');
        action.never_for_agents = entry.never_for_agents;
      }
      return action;
    });
  }
  return doc;
}
