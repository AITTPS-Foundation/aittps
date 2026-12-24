import {
  AittpsError,
  b64urlDecode,
  canonicalize,
  concatBytes,
  findKey,
  HASH_TAG,
  isAction,
  isChannelId,
  isId,
  isObject,
  newId,
  onlyKeys,
  randomToken,
  sha256Tag,
  signDomain,
  utf8,
  verifyDomain,
  type Json,
  type JsonObject,
  type Jwks,
  type SigningKey,
} from '@aittpsprotocol/core';
import { communityId, validateGenesis, validateKeySignature, verifyGenesis } from './genesis.ts';
import type { Tx } from './store.ts';
import { EVENT_TYPES, type CommunityEvent, type Envelope, type EventRow, type EventType, type Stub } from './types.ts';

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

const text = (max: number) => (v: unknown): boolean => typeof v === 'string' && v.length > 0 && [...v].length <= max;
const eventId = (v: unknown): boolean => isId('evt', v);
const memberId = (v: unknown): boolean => isId('mem', v);
const time = (v: unknown): boolean => Number.isSafeInteger(v) && (v as number) > 0;
const bool = (v: unknown): boolean => typeof v === 'boolean';
const url = (v: unknown): boolean => typeof v === 'string' && v.length <= 2048 && URL.canParse(v);
const role = (v: unknown): boolean => v === 'admin' || v === 'moderator' || v === 'member';
const signature = (v: unknown): boolean => {
  try {
    validateKeySignature(v);
    return true;
  } catch {
    return false;
  }
};

type Field = { check: (v: unknown) => boolean; optional?: true };
const opt = (check: (v: unknown) => boolean): Field => ({ check, optional: true });
const req = (check: (v: unknown) => boolean): Field => ({ check });

/** The strict body schema of every event type (section 10.2). Unknown fields are rejected. */
const SCHEMAS: Record<EventType, Record<string, Field>> = {
  'community.created': { genesis: req(isObject), owner_sig: req(signature) },
  'post.created': { text: req(text(10_000)), reply_to: opt(eventId), for: opt(memberId) },
  'post.edited': { target: req(eventId), text: req(text(10_000)) },
  'post.hidden': { target: req(eventId), reason: req(text(500)), grant: opt((v) => isId('grt', v)) },
  'post.erased': { target: req(eventId) },
  'member.joined': { member: req(memberId) },
  'member.left': { member: req(memberId) },
  'member.muted': { member: req(memberId), until: req(time), reason: req(text(500)) },
  'member.removed': { member: req(memberId), reason: req(text(500)) },
  'channel.created': { channel: req(isChannelId), name: req(text(100)), archived: req(bool) },
  'channel.changed': { channel: req(isChannelId), name: req(text(100)), archived: req(bool) },
  'role.changed': { member: req(memberId), role: req(role) },
  'agent.granted': {
    agent: req(url),
    grant: req((v) => isId('grt', v)),
    scope: req((v) => Array.isArray(v) && v.length >= 1 && v.length <= 32 && v.every((s) => typeof s === 'string')),
    exp: req(time),
    for: opt(memberId),
  },
  'agent.revoked': { agent: req(url), grant: req((v) => isId('grt', v)) },
  'takedown.applied': { target: req(eventId), reason: req(text(500)) },
  'takedown.reversed': { target: req(eventId), reason: req(text(500)) },
  'community.moved': {
    move: req(
      (v) =>
        isObject(v) &&
        onlyKeys(v, ['community', 'from', 'to', 'time']) &&
        typeof v.community === 'string' &&
        url(v.from) &&
        url(v.to) &&
        time(v.time),
    ),
    owner_sig: req(signature),
  },
  'community.closed': { reason: req(text(500)) },
};

export function isEventType(value: unknown): value is EventType {
  return typeof value === 'string' && (EVENT_TYPES as readonly string[]).includes(value);
}

export function validateBody(type: EventType, body: unknown): JsonObject {
  const schema = SCHEMAS[type];
  if (!isObject(body) || !onlyKeys(body, Object.keys(schema))) return bad(`Body of ${type} has unknown fields.`);
  for (const [name, field] of Object.entries(schema)) {
    const value = body[name];
    if (value === undefined) {
      if (!field.optional) bad(`Body of ${type} is missing ${name}.`);
    } else if (!field.check(value)) {
      bad(`Body of ${type} has an invalid ${name}.`);
    }
  }
  if (type === 'community.created') validateGenesis(body.genesis);
  return body as JsonObject;
}

const NOT_ENVELOPE = ['body', 'body_salt', 'host_sig'];

/** The envelope is every field except `body`, `body_salt` and `host_sig`. */
export function envelopeOf(event: object): Envelope {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(event)) if (!NOT_ENVELOPE.includes(key)) out[key] = value;
  return out as unknown as Envelope;
}

/** SHA-256(salt bytes + JCS(body)). The salt stops a short body being guessed from its hash once erased. */
export function bodyHash(salt: string, body: JsonObject): Promise<string> {
  return sha256Tag(concatBytes(b64urlDecode(salt), utf8(canonicalize(body))));
}

export function eventHash(envelope: Envelope): Promise<string> {
  return sha256Tag(utf8(canonicalize(envelope as unknown as Json)));
}

export function rowToEvent(row: EventRow, withBody = true): CommunityEvent {
  const event: CommunityEvent = {
    id: row.id,
    community: row.community_id,
    seq: row.seq,
    prev: row.prev,
    type: row.type,
    channel: row.channel,
    author: row.author,
    author_kind: row.author_kind,
    time: row.time,
    body_hash: row.body_hash,
    host_sig: { kid: row.host_kid, sig: row.host_sig },
  };
  if (withBody && row.body !== null && row.body_salt !== null) {
    event.body = row.body;
    event.body_salt = row.body_salt;
  }
  return event;
}

export async function rowToStub(row: EventRow): Promise<Stub> {
  return { seq: row.seq, prev: row.prev, hash: await eventHash(envelopeOf(rowToEvent(row, false))) };
}

export interface NewEvent {
  community: string;
  type: EventType;
  /** Null for events that aren't in a channel. */
  channel: string | null;
  /** A member ID or an Agent URI. */
  author: string;
  authorKind: 'human' | 'agent';
  body: JsonObject;
  /** Unix seconds, from the host's clock. */
  time: number;
  /** The host key that signs the envelope. */
  key: SigningKey;
}

/**
 * Appends one event to a community's log (section 10.1). It locks the community first, so two
 * writers can never take the same `seq`.
 */
export async function appendEvent(tx: Tx, input: NewEvent): Promise<CommunityEvent> {
  const body = validateBody(input.type, input.body);
  const community = await tx.lockCommunity(input.community);
  if (!community) throw new AittpsError('not_found', 'Community not found.');

  const salt = randomToken();
  const envelope: Envelope = {
    id: newId('evt', input.time * 1000),
    community: community.id,
    seq: community.head_seq + 1,
    prev: community.head_seq < 0 ? null : community.head_hash,
    type: input.type,
    channel: input.channel,
    author: input.author,
    author_kind: input.authorKind,
    time: input.time,
    body_hash: await bodyHash(salt, body),
  };
  const sig = await signDomain('event', canonicalize(envelope as unknown as Json), input.key);
  await tx.createEvent({
    id: envelope.id,
    community_id: envelope.community,
    seq: envelope.seq,
    prev: envelope.prev,
    type: envelope.type,
    channel: envelope.channel,
    author: envelope.author,
    author_kind: envelope.author_kind,
    time: envelope.time,
    body_hash: envelope.body_hash,
    body,
    body_salt: salt,
    host_kid: input.key.kid,
    host_sig: sig,
    hidden: false,
    quarantined: false,
  });
  await tx.updateCommunity(community.id, { head_seq: envelope.seq, head_hash: await eventHash(envelope) });
  return { ...envelope, body, body_salt: salt, host_sig: { kid: input.key.kid, sig } };
}

export function isStub(entry: CommunityEvent | Stub): entry is Stub {
  return 'hash' in entry && !('id' in entry);
}

/**
 * Checks a run of events (section 10.4): `seq` has no gaps, each `prev` is the hash of the
 * event before it, every host signature is valid, and a body, where present, matches its hash.
 * Stubs are trusted for their hash only. Pass current and retired host keys together.
 * `brokenAt` is the `seq` of the first entry that fails.
 */
export async function verifyChain(
  events: readonly (CommunityEvent | Stub)[],
  hostKeys: Jwks,
): Promise<{ ok: boolean; brokenAt?: number }> {
  let previous: { seq: number; hash: string } | undefined;
  let community: string | undefined;

  for (const entry of events) {
    const broken = { ok: false, brokenAt: typeof entry.seq === 'number' ? entry.seq : (previous?.seq ?? -1) + 1 };
    if (!Number.isSafeInteger(entry.seq) || entry.seq < 0) return broken;
    if (previous ? entry.seq !== previous.seq + 1 || entry.prev !== previous.hash : entry.seq === 0 && entry.prev !== null) {
      return broken;
    }
    if (entry.seq > 0 && (typeof entry.prev !== 'string' || !HASH_TAG.test(entry.prev))) return broken;

    let hash: string;
    if (isStub(entry)) {
      if (typeof entry.hash !== 'string' || !HASH_TAG.test(entry.hash)) return broken;
      hash = entry.hash;
    } else {
      const envelope = envelopeOf(entry);
      try {
        hash = await eventHash(envelope);
      } catch {
        return broken;
      }
      if (community !== undefined && entry.community !== community) return broken;
      community = entry.community;

      const key = isObject(entry.host_sig) ? findKey(hostKeys, entry.host_sig.kid) : undefined;
      if (!key) return broken;
      if (!(await verifyDomain('event', canonicalize(envelope as unknown as Json), entry.host_sig.sig, key))) return broken;

      if ((entry.body === undefined) !== (entry.body_salt === undefined)) return broken;
      if (entry.body !== undefined && entry.body_salt !== undefined) {
        try {
          if ((await bodyHash(entry.body_salt, entry.body)) !== entry.body_hash) return broken;
        } catch {
          return broken;
        }
      }
      if (entry.seq === 0) {
        // The genesis can never be erased, and the community ID is its hash.
        if (entry.type !== 'community.created' || entry.body === undefined) return broken;
        try {
          const body = validateBody('community.created', entry.body);
          const genesis = validateGenesis(body.genesis);
          if ((await communityId(genesis)) !== entry.community) return broken;
          if (!(await verifyGenesis(genesis, validateKeySignature(body.owner_sig)))) return broken;
        } catch {
          return broken;
        }
      }
    }
    previous = { seq: entry.seq, hash };
  }
  return { ok: true };
}
