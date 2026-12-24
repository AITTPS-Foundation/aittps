import { AittpsError } from './errors.ts';

/** Money as an integer count of minor units. Never a float. */
export interface Amount {
  minor: number;
  currency: string;
}

export interface Scope {
  action: string;
  in?: string;
  max?: Amount;
  uses?: number;
  exp?: number;
}

/**
 * What the endpoint needs. `in` and `amount` MUST come from the host's own stored data,
 * never from the request body.
 */
export interface Required {
  action: string;
  in?: string | null;
  amount?: Amount;
}

const ACTION = /^[A-Za-z0-9.:_-]{1,64}$/;
const VALUE = /^[A-Za-z0-9._-]{1,64}$/;
const CHANNEL = /^[a-z0-9_-]{1,64}$/;
const AMOUNT = /^(0|[1-9]\d{0,11})(?:\.(\d{1,2}))?([A-Z]{3})$/;
const USES = /^[1-9]\d{0,6}$/;
const EXP = /^[1-9]\d{0,11}$/;
const MAX_SCOPE_LENGTH = 512;

function invalid(message: string): never {
  throw new AittpsError('invalid_scope', message);
}

export function parseAmount(text: string): Amount {
  const match = AMOUNT.exec(text);
  if (!match) invalid('Scope amount is not valid.');
  const fraction = match[2] ?? '';
  return { minor: Number(match[1]) * 100 + Number(fraction.padEnd(2, '0')), currency: match[3] as string };
}

export function formatAmount(amount: Amount): string {
  const whole = Math.floor(amount.minor / 100);
  const fraction = amount.minor % 100;
  return `${whole}${fraction === 0 ? '' : '.' + String(fraction).padStart(2, '0')}${amount.currency}`;
}

export function isChannelId(value: unknown): value is string {
  return typeof value === 'string' && CHANNEL.test(value);
}

export function isAction(value: unknown): value is string {
  return typeof value === 'string' && ACTION.test(value);
}

/** Parses a scope string (section 5). Anything outside the grammar is `invalid_scope`. */
export function parseScope(text: string): Scope {
  if (typeof text !== 'string' || text.length === 0 || text.length > MAX_SCOPE_LENGTH) invalid('Scope is not valid.');
  const [action, ...constraints] = text.split(';');
  if (action === undefined || !ACTION.test(action)) invalid('Scope action is not valid.');
  const scope: Scope = { action };
  const seen = new Set<string>();
  for (const constraint of constraints) {
    const eq = constraint.indexOf('=');
    if (eq < 0) invalid('Scope constraint is not valid.');
    const name = constraint.slice(0, eq);
    const value = constraint.slice(eq + 1);
    if (!VALUE.test(value)) invalid('Scope constraint value is not valid.');
    if (seen.has(name)) invalid('Scope repeats a constraint.');
    seen.add(name);
    switch (name) {
      case 'in':
        if (!CHANNEL.test(value)) invalid('Scope channel is not valid.');
        scope.in = value;
        break;
      case 'max':
        scope.max = parseAmount(value);
        break;
      case 'uses':
        if (!USES.test(value) || Number(value) > 1_000_000) invalid('Scope uses is not valid.');
        scope.uses = Number(value);
        break;
      case 'exp':
        if (!EXP.test(value)) invalid('Scope expiry is not valid.');
        scope.exp = Number(value);
        break;
      default:
        invalid('Scope has an unknown constraint.');
    }
  }
  return scope;
}

export function formatScope(scope: Scope): string {
  let out = scope.action;
  if (scope.in !== undefined) out += `;in=${scope.in}`;
  if (scope.max !== undefined) out += `;max=${formatAmount(scope.max)}`;
  if (scope.uses !== undefined) out += `;uses=${scope.uses}`;
  if (scope.exp !== undefined) out += `;exp=${scope.exp}`;
  return out;
}

/** The scope a caller would need for this endpoint, for error messages. */
export function formatRequired(required: Required): string {
  return required.in ? `${required.action};in=${required.in}` : required.action;
}

type Verdict = 'ok' | 'no' | 'expired';

function covers(grant: Scope, request: Scope, required: Required, now: number): Verdict {
  if (grant.action !== request.action) return 'no';

  // in
  if (grant.in !== undefined) {
    if (request.in !== grant.in) return 'no';
    if (required.in === undefined || required.in === null) return 'no';
  }
  if (request.in !== undefined && required.in !== request.in) return 'no';

  // max
  if (grant.max !== undefined) {
    if (request.max === undefined) return 'no';
    if (request.max.currency !== grant.max.currency || request.max.minor > grant.max.minor) return 'no';
    if (required.amount === undefined) return 'no';
  }
  if (request.max !== undefined && required.amount !== undefined) {
    if (required.amount.currency !== request.max.currency || required.amount.minor > request.max.minor) return 'no';
  }

  // uses
  if (grant.uses !== undefined && (request.uses ?? 1) > grant.uses) return 'no';

  // exp
  if (grant.exp !== undefined) {
    if (grant.exp <= now) return 'expired';
    if (request.exp !== undefined && request.exp > grant.exp) return 'no';
  }
  return 'ok';
}

/**
 * The scope check (section 5.1). Returns the index of the grant scope that covers the request
 * and the number of uses this request spends. Throws `insufficient_scope` or `expired`.
 */
export function checkScope(
  request: Scope,
  grant: Scope[],
  required: Required,
  now: number,
): { index: number; uses: number } {
  const refuse = (): never => {
    throw new AittpsError('insufficient_scope', `This grant does not allow ${describe(required)}.`, {
      required: formatRequired(required),
      action: required.action,
    });
  };
  if (request.action !== required.action) refuse();
  if (request.exp !== undefined && request.exp <= now) {
    throw new AittpsError('expired', 'This scope has expired.');
  }
  let expired = false;
  for (let index = 0; index < grant.length; index++) {
    const verdict = covers(grant[index] as Scope, request, required, now);
    if (verdict === 'ok') return { index, uses: request.uses ?? 1 };
    if (verdict === 'expired') expired = true;
  }
  if (expired) throw new AittpsError('expired', 'This grant scope has expired.');
  return refuse();
}

function describe(required: Required): string {
  return required.in ? `${required.action} in ${required.in}` : required.action;
}

/**
 * Whether `narrow` allows nothing that `wide` does not. Used when a person approves a grant
 * request: what they approve may be less than the agent asked for, never more.
 */
export function scopeWithin(narrow: Scope, wide: Scope): boolean {
  if (narrow.action !== wide.action) return false;
  if (wide.in !== undefined && narrow.in !== wide.in) return false;
  if (wide.max !== undefined) {
    if (narrow.max === undefined || narrow.max.currency !== wide.max.currency || narrow.max.minor > wide.max.minor) return false;
  }
  if (wide.uses !== undefined && (narrow.uses === undefined || narrow.uses > wide.uses)) return false;
  if (wide.exp !== undefined && (narrow.exp === undefined || narrow.exp > wide.exp)) return false;
  return true;
}

const LAYER_ACTION = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/;
const DNS_NAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface ActionName {
  /** The DNS name that defines an extension action, or null for an action defined by an aittps layer. */
  namespace: string | null;
  /** The action within that namespace, such as `order.cancel`. */
  name: string;
}

/**
 * Splits an action name (aittps/1.1, section A2). An action is either defined by a layer the
 * host lists in `protocols`, written `noun.verb`, or by whoever controls a DNS name, written
 * `dns.name:noun.verb`. Anything else is not a valid action name.
 */
export function parseActionName(action: string): ActionName {
  if (!isAction(action)) invalid('Action name is not valid.');
  const colon = action.indexOf(':');
  if (colon < 0) {
    if (!LAYER_ACTION.test(action)) invalid('Action name is not valid.');
    return { namespace: null, name: action };
  }
  const namespace = action.slice(0, colon);
  const name = action.slice(colon + 1);
  if (!DNS_NAME.test(namespace) || !LAYER_ACTION.test(name)) invalid('Action name is not valid.');
  return { namespace, name };
}

export function isActionName(action: unknown): action is string {
  try {
    parseActionName(action as string);
    return true;
  } catch {
    return false;
  }
}
