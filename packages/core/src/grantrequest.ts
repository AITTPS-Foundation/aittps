import { AittpsError } from './errors.ts';
import { MAX_GRANT_LIFETIME } from './grant.ts';
import { isId } from './ids.ts';
import { isObject, onlyKeys, parseJson } from './json.ts';
import { parseScope } from './scope.ts';

/**
 * Grant requests (aittps/1.1, section A1): how an agent asks a person for permission.
 *
 * The agent sends a signed request naming a resource and the scopes it wants. That grants
 * nothing. A person who can give that permission sees it on the host, with the agent's
 * document, and approves all of it, part of it, or none. The agent collects the grant by asking
 * again with a signed request.
 */

export const GRANT_REQUEST_MEDIA_TYPE = 'application/aittps-grant-request+json';
export const MAX_REASON_LENGTH = 280;
export const MAX_REQUEST_SCOPES = 32;
/** How long a host may leave a request waiting for a person. */
export const MAX_PENDING_SECONDS = 7 * 24 * 60 * 60;

/** What the agent sends. */
export interface GrantRequestInput {
  /** The address the grant would be for: a community's address, or the host's origin. */
  resource: string;
  /** What the agent asks for. A person may approve less, never more. */
  scope: string[];
  /** One plain sentence for the person deciding. It is the agent's claim, not a fact. */
  reason?: string;
  /** How long the agent would like the grant to last, in seconds. The person decides. */
  lifetime?: number;
}

export const GRANT_REQUEST_STATUSES = ['pending', 'approved', 'denied', 'expired'] as const;
export type GrantRequestStatus = (typeof GRANT_REQUEST_STATUSES)[number];

/** What the host answers, to the first request and to every later poll. */
export interface GrantRequestState {
  id: string;
  status: GrantRequestStatus;
  resource: string;
  /** The scopes the agent asked for. */
  scope: string[];
  /** Where a person goes on the host to decide. For the agent's operator to pass on. */
  approve: string;
  /** Unix seconds. After this the request is `expired` and a grant can no longer be collected. */
  expires: number;
  /** Seconds the agent must wait between polls. */
  interval: number;
  /** Present only when `status` is `approved`: the grant, and the scopes actually approved. */
  grant?: string;
  granted?: string[];
}

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

/** Validates the body of a grant request. Scopes are checked for grammar only: the host's layer decides which actions exist. */
export function parseGrantRequestInput(value: unknown, origin: string): GrantRequestInput {
  if (!isObject(value) || !onlyKeys(value, ['resource', 'scope', 'reason', 'lifetime'])) bad('Grant request is not valid.');
  const { resource, scope, reason, lifetime } = value;
  if (typeof resource !== 'string' || resource.length > 2048) bad('resource must be an address on this host.');
  if (resource !== origin && !resource.startsWith(origin + '/')) bad('resource must be an address on this host.');
  if (!Array.isArray(scope) || scope.length < 1 || scope.length > MAX_REQUEST_SCOPES) {
    bad(`A grant request needs 1 to ${MAX_REQUEST_SCOPES} scopes.`);
  }
  const seen = new Set<string>();
  for (const entry of scope) {
    if (typeof entry !== 'string') bad('Scope is not valid.');
    parseScope(entry);
    if (seen.has(entry)) bad('A scope is listed twice.');
    seen.add(entry);
  }
  const input: GrantRequestInput = { resource, scope: scope as string[] };
  if (reason !== undefined) {
    // No control characters: this text is shown to a person on a consent screen.
    if (typeof reason !== 'string' || reason.length < 1 || reason.length > MAX_REASON_LENGTH || /[\u0000-\u001f\u007f]/.test(reason)) {
      bad(`reason must be 1 to ${MAX_REASON_LENGTH} characters of plain text.`);
    }
    input.reason = reason;
  }
  if (lifetime !== undefined) {
    if (!Number.isSafeInteger(lifetime) || (lifetime as number) < 60 || (lifetime as number) > MAX_GRANT_LIFETIME) {
      bad('lifetime must be between 60 seconds and 90 days.');
    }
    input.lifetime = lifetime as number;
  }
  return input;
}

/** Parses a host's answer. Unknown statuses and members are refused: fail closed. */
export function parseGrantRequestState(text: string, origin: string): GrantRequestState {
  const fail = (): never => {
    throw new AittpsError('invalid_request', 'Grant request answer is not valid.');
  };
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    return fail();
  }
  if (!isObject(value) || !onlyKeys(value, ['id', 'status', 'resource', 'scope', 'approve', 'expires', 'interval', 'grant', 'granted'])) return fail();
  const strings = (v: unknown): v is string[] => Array.isArray(v) && v.length <= MAX_REQUEST_SCOPES && v.every((s) => typeof s === 'string');
  if (!isId('grq', value.id)) fail();
  if (!GRANT_REQUEST_STATUSES.includes(value.status as GrantRequestStatus)) fail();
  if (typeof value.resource !== 'string' || !strings(value.scope)) fail();
  if (typeof value.approve !== 'string' || !value.approve.startsWith(origin + '/')) fail();
  if (!Number.isSafeInteger(value.expires) || !Number.isSafeInteger(value.interval) || (value.interval as number) < 1) fail();
  const state: GrantRequestState = {
    id: value.id as string,
    status: value.status as GrantRequestStatus,
    resource: value.resource as string,
    scope: value.scope as string[],
    approve: value.approve as string,
    expires: value.expires as number,
    interval: value.interval as number,
  };
  const hasGrant = value.grant !== undefined || value.granted !== undefined;
  if (hasGrant !== (state.status === 'approved')) fail();
  if (hasGrant) {
    if (typeof value.grant !== 'string' || !strings(value.granted)) fail();
    state.grant = value.grant as string;
    state.granted = value.granted as string[];
  }
  return state;
}
