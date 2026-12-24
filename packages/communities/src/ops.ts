import {
  AittpsError,
  isChannelId,
  isId,
  isObject,
  issueGrant,
  MAX_GRANT_LIFETIME,
  newId,
  newMemberId,
  parseAgentUri,
  parseScope,
  randomToken,
  type AgentDocument,
  type GrantClaims,
  type JsonObject,
  type SigningKey,
} from '@aittpsprotocol/core';
import { appendEvent, rowToEvent, rowToStub } from './events.ts';
import { communityId, validateGenesis, validateKeySignature, verifyGenesis } from './genesis.ts';
import { authorize, isCommunityAction, isNeverForAgents, PERSONAL_ACTIONS, rank, roleAllows, type Actor } from './roles.ts';
import type { Tx } from './store.ts';
import type {
  ChannelRow,
  CommunityEvent,
  CommunityRow,
  EventRow,
  EventType,
  GrantRow,
  MemberRow,
  Role,
  Stub,
} from './types.ts';

/** What every operation needs from the host. */
export interface Env {
  /** The host's current signing key. */
  hostKey: SigningKey;
  /** The host's public origin, such as `https://host.example`. */
  origin: string;
  /** Unix seconds. */
  clock: () => number;
  /** Tells a community's admins something they need to know. Never given private data. */
  notifyAdmins?: (communityId: string, message: string) => void;
}

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}
function notFound(what: string): never {
  throw new AittpsError('not_found', `${what} not found.`);
}

const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const cleanName = (value: unknown, max: number, what: string): string => {
  if (typeof value !== 'string' || value.trim() === '' || [...value].length > max) bad(`${what} is not valid.`);
  return value.trim();
};

export function communityAddress(env: Env, slug: string): string {
  return `${env.origin}/c/${slug}`;
}

export function humanActor(member: MemberRow, now: number): Actor {
  return { kind: 'human', member: member.id, role: member.role, muted: member.muted_until !== null && member.muted_until > now };
}

function authorOf(actor: Actor): { author: string; authorKind: 'human' | 'agent' } {
  return actor.kind === 'human'
    ? { author: actor.member, authorKind: 'human' }
    : { author: actor.agent, authorKind: 'agent' };
}

async function append(
  env: Env,
  tx: Tx,
  community: CommunityRow,
  actor: Actor,
  type: EventType,
  channel: string | null,
  body: JsonObject,
): Promise<CommunityEvent> {
  return appendEvent(tx, { community: community.id, type, channel, body, time: env.clock(), key: env.hostKey, ...authorOf(actor) });
}

// ---- Communities and members ----

export async function createCommunity(
  env: Env,
  tx: Tx,
  input: { accountId: string; slug: unknown; displayName: unknown; genesis: unknown; ownerSig: unknown; private?: boolean },
): Promise<{ community: CommunityRow; member: MemberRow; event: CommunityEvent }> {
  if (typeof input.slug !== 'string' || !SLUG.test(input.slug)) bad('Community address is not valid.');
  const displayName = cleanName(input.displayName, 50, 'Display name');
  const genesis = validateGenesis(input.genesis);
  const ownerSig = validateKeySignature(input.ownerSig);
  if (!(await verifyGenesis(genesis, ownerSig))) bad('Genesis is not signed by its first owner key.');
  if (genesis.created > env.clock() + 300) bad('Genesis time is in the future.');

  const id = await communityId(genesis);
  if (await tx.community(id)) bad('This community already exists.');
  if (await tx.communityBySlug(input.slug)) bad('This community address is taken.');

  const community: CommunityRow = {
    id,
    slug: input.slug,
    name: genesis.name,
    genesis,
    owner_keys: { keys: genesis.owner_keys },
    private: input.private ?? false,
    head_seq: -1,
    head_hash: '',
    status: 'active',
    moved_to: null,
  };
  const member: MemberRow = {
    id: newMemberId(),
    community_id: id,
    account_id: input.accountId,
    display_name: displayName,
    role: 'owner',
    muted_until: null,
    status: 'active',
  };
  await tx.createCommunity(community);
  await tx.createMember(member);
  const event = await appendEvent(tx, {
    community: id,
    type: 'community.created',
    channel: null,
    author: member.id,
    authorKind: 'human',
    body: { genesis: genesis as unknown as JsonObject, owner_sig: { ...ownerSig } },
    time: env.clock(),
    key: env.hostKey,
  });
  return { community: (await tx.community(id)) as CommunityRow, member, event };
}

export async function joinCommunity(
  env: Env,
  tx: Tx,
  community: CommunityRow,
  input: { accountId: string; displayName: unknown },
): Promise<MemberRow> {
  if (community.status !== 'active') throw new AittpsError('forbidden', 'This community is read-only.');
  const displayName = cleanName(input.displayName, 50, 'Display name');
  const existing = await tx.memberByAccount(community.id, input.accountId);
  if (existing?.status === 'active') return existing;
  if (existing?.status === 'removed') throw new AittpsError('forbidden', 'You were removed from this community.');
  let member: MemberRow;
  if (existing) {
    await tx.updateMember(existing.id, { status: 'active', display_name: displayName });
    member = { ...existing, status: 'active', display_name: displayName };
  } else {
    member = {
      id: newMemberId(),
      community_id: community.id,
      account_id: input.accountId,
      display_name: displayName,
      role: 'member',
      muted_until: null,
      status: 'active',
    };
    await tx.createMember(member);
  }
  await appendEvent(tx, {
    community: community.id,
    type: 'member.joined',
    channel: null,
    author: member.id,
    authorKind: 'human',
    body: { member: member.id },
    time: env.clock(),
    key: env.hostKey,
  });
  return member;
}

async function targetMember(tx: Tx, community: CommunityRow, memberId: string): Promise<MemberRow> {
  const member = isId('mem', memberId) ? await tx.member(memberId) : undefined;
  if (!member || member.community_id !== community.id || member.status !== 'active') notFound('Member');
  return member;
}

export async function muteMember(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  memberId: string,
  input: { until: unknown; reason: unknown },
): Promise<CommunityEvent> {
  const member = await targetMember(tx, community, memberId);
  authorize(actor, 'member.mute', { community, channel: null, target: member.role });
  const until = input.until;
  if (!Number.isSafeInteger(until) || (until as number) <= env.clock()) bad('Mute end time is not valid.');
  const reason = cleanName(input.reason, 500, 'Reason');
  await tx.updateMember(member.id, { muted_until: until as number });
  return append(env, tx, community, actor, 'member.muted', null, { member: member.id, until: until as number, reason });
}

export async function removeMember(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  memberId: string,
  input: { reason: unknown },
): Promise<CommunityEvent> {
  const member = await targetMember(tx, community, memberId);
  authorize(actor, 'member.remove', { community, channel: null, target: member.role });
  const reason = cleanName(input.reason, 500, 'Reason');
  await tx.updateMember(member.id, { status: 'removed' });
  // Their personal agents go with them.
  for (const grant of await tx.grants(community.id)) {
    if (grant.for_member === member.id && grant.status === 'active') await tx.setGrantStatus(grant.jti, 'revoked');
  }
  await tellAdminsAboutOrphanedGrants(env, tx, community, member, 'member');
  return append(env, tx, community, actor, 'member.removed', null, { member: member.id, reason });
}

export async function changeRole(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  memberId: string,
  input: { role: unknown },
): Promise<CommunityEvent> {
  const member = await targetMember(tx, community, memberId);
  const role = input.role;
  if (role !== 'admin' && role !== 'moderator' && role !== 'member') bad('Role is not valid.');
  authorize(actor, 'role.manage', { community, channel: null, target: member.role, newRole: role });
  await tx.updateMember(member.id, { role });
  await tellAdminsAboutOrphanedGrants(env, tx, community, member, role);
  return append(env, tx, community, actor, 'role.changed', null, { member: member.id, role });
}

/** A grant outlives its issuer's role (section 9.3). The remaining admins are told. */
async function tellAdminsAboutOrphanedGrants(
  env: Env,
  tx: Tx,
  community: CommunityRow,
  member: MemberRow,
  newRole: Role,
): Promise<void> {
  if (!env.notifyAdmins || !roleAllows(member.role, 'agent.grant') || roleAllows(newRole, 'agent.grant')) return;
  const now = env.clock();
  const live = (await tx.grants(community.id)).filter(
    (g) => g.issued_by === member.id && g.status === 'active' && g.exp > now,
  );
  for (const grant of live) {
    env.notifyAdmins(community.id, `The grant ${grant.jti} for ${grant.agent_name} is still active, but the person who issued it can no longer manage agents.`);
  }
}

// ---- Channels and posts ----

export async function createChannel(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  input: { id: unknown; name: unknown },
): Promise<CommunityEvent> {
  authorize(actor, 'channel.manage', { community, channel: null });
  if (!isChannelId(input.id)) bad('Channel ID is not valid.');
  const name = cleanName(input.name, 100, 'Channel name');
  if (await tx.channel(community.id, input.id)) bad('This channel already exists.');
  await tx.putChannel({ community_id: community.id, id: input.id, name, archived: false });
  return append(env, tx, community, actor, 'channel.created', null, { channel: input.id, name, archived: false });
}

export async function requireChannel(tx: Tx, community: CommunityRow, channelId: string): Promise<ChannelRow> {
  const channel = isChannelId(channelId) ? await tx.channel(community.id, channelId) : undefined;
  if (!channel) notFound('Channel');
  return channel;
}

/** Finds a post by event ID. Anything else, or a post in another community, is `not_found`. */
export async function requirePost(tx: Tx, community: CommunityRow, eventId: string): Promise<EventRow> {
  const row = isId('evt', eventId) ? await tx.event(eventId) : undefined;
  if (!row || row.community_id !== community.id || row.type !== 'post.created') notFound('Post');
  return row;
}

export async function createPost(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  channelId: string,
  input: { text: unknown; reply_to?: unknown },
): Promise<CommunityEvent> {
  const channel = await requireChannel(tx, community, channelId);
  authorize(actor, 'post.create', { community, channel });
  if (typeof input.text !== 'string') bad('Post text is not valid.');
  const body: JsonObject = { text: input.text };
  if (input.reply_to !== undefined) {
    if (typeof input.reply_to !== 'string') bad('reply_to is not valid.');
    const parent = await requirePost(tx, community, input.reply_to);
    if (parent.channel !== channel.id) bad('A reply must be in the same channel.');
    body.reply_to = parent.id;
  }
  // A personal agent's post always says whose agent it is.
  if (actor.kind === 'agent' && actor.for !== undefined) body.for = actor.for;
  return append(env, tx, community, actor, 'post.created', channel.id, body);
}

async function authorRole(tx: Tx, post: EventRow): Promise<Role | 'agent'> {
  if (post.author_kind === 'agent') return 'agent';
  return (await tx.member(post.author))?.role ?? 'member';
}

const isAuthor = (actor: Actor, post: EventRow): boolean =>
  actor.kind === 'human' ? post.author === actor.member : post.author === actor.agent;

export async function editPost(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  eventId: string,
  input: { text: unknown },
): Promise<CommunityEvent> {
  const post = await requirePost(tx, community, eventId);
  const channel = post.channel === null ? null : await tx.channel(community.id, post.channel);
  authorize(actor, 'post.create', { community, channel: channel ?? null });
  if (!isAuthor(actor, post)) throw new AittpsError('forbidden', 'Only the author can edit a post.');
  if (post.body === null) bad('This post was erased.');
  if (typeof input.text !== 'string') bad('Post text is not valid.');
  return append(env, tx, community, actor, 'post.edited', post.channel, { target: post.id, text: input.text });
}

/** Hide (section 10.3): the body stays stored but is returned only to moderators. */
export async function hidePost(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  eventId: string,
  input: { reason: unknown },
): Promise<CommunityEvent> {
  const post = await requirePost(tx, community, eventId);
  const channel = post.channel === null ? null : await tx.channel(community.id, post.channel);
  const resource = { community, channel: channel ?? null };
  authorize(actor, 'post.hide', isAuthor(actor, post) ? resource : { ...resource, target: await authorRole(tx, post) });
  const reason = cleanName(input.reason, 500, 'Reason');
  if (post.body === null) bad('This post was erased.');
  if (post.hidden) bad('This post is already hidden.');
  await tx.updateEvent(post.id, { hidden: true });
  const body: JsonObject = { target: post.id, reason };
  if (actor.kind === 'agent') body.grant = actor.grant;
  return append(env, tx, community, actor, 'post.hidden', post.channel, body);
}

/** Deletes the body of a post and of every earlier edit of it. The envelopes stay. */
export async function eraseBodies(tx: Tx, community: CommunityRow, post: EventRow): Promise<void> {
  await tx.updateEvent(post.id, { body: null, body_salt: null });
  for (const edit of await tx.editsOf(community.id, post.id)) {
    await tx.updateEvent(edit.id, { body: null, body_salt: null });
  }
}

/** Erase (section 10.3). The author may erase their own post; so may anyone who could hide it. */
export async function erasePost(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  eventId: string,
): Promise<CommunityEvent> {
  const post = await requirePost(tx, community, eventId);
  if (actor.kind === 'agent') throw new AittpsError('forbidden', 'An agent cannot erase a post.');
  if (community.status !== 'active') throw new AittpsError('forbidden', 'This community is read-only.');
  if (!isAuthor(actor, post)) {
    authorize(actor, 'post.hide', { community, channel: null, target: await authorRole(tx, post) });
  }
  if (post.body === null) bad('This post was already erased.');
  await eraseBodies(tx, community, post);
  return append(env, tx, community, actor, 'post.erased', post.channel, { target: post.id });
}

// ---- Reading (section 10.4) ----

export type Viewer =
  | { kind: 'human'; member: string; role: Role }
  /** `channel` is the one channel the agent's grant lets it read, or null if it is not limited. */
  | { kind: 'agent'; agent: string; channel: string | null };

/** Moderation reasons and grant details are shown only to moderators and the person affected. */
const RESTRICTED: readonly EventType[] = [
  'post.hidden',
  'member.muted',
  'member.removed',
  'agent.granted',
  'agent.revoked',
  'takedown.applied',
  'takedown.reversed',
];

async function maySeeBody(tx: Tx, viewer: Viewer, row: EventRow): Promise<boolean> {
  if (row.quarantined) return false;
  const moderator = viewer.kind === 'human' && rank(viewer.role) >= rank('moderator');
  if (row.hidden) return moderator;
  if (!RESTRICTED.includes(row.type) || moderator) return true;
  const me = viewer.kind === 'human' ? viewer.member : viewer.agent;
  if (row.author === me) return true;
  const body = row.body;
  if (!isObject(body)) return false;
  if (body.member === me || body.agent === me) return true;
  if (typeof body.target === 'string') return (await tx.event(body.target))?.author === me;
  return false;
}

export async function readEvents(
  tx: Tx,
  viewer: Viewer,
  community: CommunityRow,
  query: { after?: number; limit?: number; channel?: string | null },
): Promise<{ events: (CommunityEvent | Stub)[]; next: number | null }> {
  const after = query.after ?? -1;
  const limit = query.limit ?? 50;
  if (!Number.isSafeInteger(after) || after < -1) bad('after is not valid.');
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) bad('limit must be 1 to 200.');
  const filter = query.channel ?? null;
  if (filter !== null && !isChannelId(filter)) bad('channel is not valid.');
  if (viewer.kind === 'agent' && viewer.channel !== null && filter !== viewer.channel) {
    throw new AittpsError('insufficient_scope', 'This grant can read one channel and the request must name it.');
  }

  const rows = await tx.events(community.id, after, limit + 1);
  const page = rows.slice(0, limit);
  const events: (CommunityEvent | Stub)[] = [];
  for (const row of page) {
    // An agent limited to a channel learns nothing about what happens outside it.
    const readable = filter === null ? true : row.channel === filter;
    if (!readable) events.push(await rowToStub(row));
    else events.push(rowToEvent(row, await maySeeBody(tx, viewer, row)));
  }
  const last = page[page.length - 1];
  return { events, next: rows.length > limit && last ? last.seq : null };
}

// ---- Agents (section 11.1) ----

/** Checks the scopes an admin picked, against the rules of sections 6 and 9.3. */
export async function validateGrantScopes(
  tx: Tx,
  community: CommunityRow,
  issuer: Role,
  scope: unknown,
): Promise<string[]> {
  if (!Array.isArray(scope) || scope.length < 1 || scope.length > 32) return bad('A grant needs 1 to 32 scopes.');
  const seen = new Set<string>();
  for (const entry of scope) {
    if (typeof entry !== 'string') return bad('Scope is not valid.');
    const parsed = parseScope(entry);
    if (!isCommunityAction(parsed.action)) bad(`Unknown action: ${parsed.action}.`);
    if (isNeverForAgents(parsed.action)) {
      throw new AittpsError('forbidden', `An agent can never be granted ${parsed.action}.`);
    }
    if (!roleAllows(issuer, parsed.action)) {
      throw new AittpsError('forbidden', `You cannot grant ${parsed.action} because you do not hold it.`);
    }
    if (parsed.max !== undefined) bad('Community actions have no amount, so max cannot be used.');
    if (parsed.in !== undefined && !(await tx.channel(community.id, parsed.in))) bad(`Unknown channel: ${parsed.in}.`);
    if (seen.has(entry)) bad('A scope is listed twice.');
    seen.add(entry);
  }
  return scope as string[];
}

/**
 * Installs an agent: stores the grant, appends `agent.granted` and returns the JWT. The JWT is
 * shown once and is not stored. `document` is the agent document the host fetched and the admin
 * was shown.
 */
export async function issueAgentGrant(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  input: { document: AgentDocument; scope: unknown; exp: unknown },
): Promise<{ jwt: string; grant: GrantRow; event: CommunityEvent }> {
  authorize(actor, 'agent.grant', { community, channel: null });
  if (actor.kind !== 'human') throw new AittpsError('forbidden', 'Only a person can install an agent.');
  parseAgentUri(input.document.id);
  const scope = await validateGrantScopes(tx, community, actor.role, input.scope);
  const now = env.clock();
  const exp = input.exp;
  if (!Number.isSafeInteger(exp) || (exp as number) <= now) bad('The end date must be in the future.');
  if ((exp as number) - now > MAX_GRANT_LIFETIME) bad('A grant can last at most 90 days.');

  const claims: GrantClaims = {
    iss: env.origin,
    // A fresh random ID per grant: it stands for the permission-giver without naming them.
    sub: 'pri_' + randomToken(),
    aud: communityAddress(env, community.slug),
    agent: input.document.id,
    scope,
    iat: now,
    exp: exp as number,
    jti: newId('grt', now * 1000),
    principal: 'community',
    community: community.id,
  };
  const jwt = await issueGrant(claims, env.hostKey);
  const grant: GrantRow = {
    jti: claims.jti,
    community_id: community.id,
    agent: claims.agent,
    scope,
    issued_by: actor.member,
    for_member: null,
    iat: claims.iat,
    exp: claims.exp,
    status: 'active',
    agent_name: input.document.name,
    agent_operator: input.document.operator.name,
  };
  await tx.createGrant(grant);
  const event = await append(env, tx, community, actor, 'agent.granted', null, {
    agent: claims.agent,
    grant: claims.jti,
    scope,
    exp: claims.exp,
  });
  return { jwt, grant, event };
}

/** Removes an agent. It takes effect on the agent's next request. */
export async function revokeAgentGrant(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  jti: string,
): Promise<CommunityEvent> {
  authorize(actor, 'agent.grant', { community, channel: null });
  const grant = isId('grt', jti) ? await tx.grant(jti) : undefined;
  if (!grant || grant.community_id !== community.id) notFound('Grant');
  if (grant.status !== 'active') bad('This grant is already revoked.');
  await tx.setGrantStatus(grant.jti, 'revoked');
  return append(env, tx, community, actor, 'agent.revoked', null, { agent: grant.agent, grant: grant.jti });
}

export interface InstalledAgent {
  kind: 'agent';
  /** For a personal agent: the member it acts for. */
  for?: string;
  name: string;
  agent: string;
  operator: string;
  grant: string;
  actions: string[];
  channels: string[];
  exp: number;
}

/** The public list of a community's agents. It never includes a JWT. */
export async function listAgents(env: Env, tx: Tx, community: CommunityRow): Promise<InstalledAgent[]> {
  const now = env.clock();
  return (await tx.grants(community.id))
    .filter((g) => g.status === 'active' && g.exp > now)
    .map((g) => {
      const scopes = g.scope.map(parseScope);
      return {
        kind: 'agent' as const,
        name: g.agent_name,
        agent: g.agent,
        operator: g.agent_operator,
        grant: g.jti,
        actions: [...new Set(scopes.map((s) => s.action))],
        channels: [...new Set(scopes.flatMap((s) => (s.in === undefined ? [] : [s.in])))],
        exp: g.exp,
        ...(g.for_member === null ? {} : { for: g.for_member }),
      };
    });
}

// ---- Personal agents (aittps/1.2, section B1) ----

/**
 * A member lets their own agent act for them. The agent can read and post where the member can,
 * and nothing else: it can never do more than the member, and it stops when the member leaves,
 * is removed, or (for posting) is muted. Its posts carry the member's ID.
 */
export async function issuePersonalGrant(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  input: { document: AgentDocument; scope: unknown; exp: unknown },
  maxPerMember: number,
): Promise<{ jwt: string; grant: GrantRow; event: CommunityEvent }> {
  if (actor.kind !== 'human') throw new AittpsError('forbidden', 'Only a person can add a personal agent.');
  if (community.status !== 'active') throw new AittpsError('forbidden', 'This community is read-only.');
  parseAgentUri(input.document.id);
  if (!Array.isArray(input.scope) || input.scope.length < 1 || input.scope.length > 32) bad('A grant needs 1 to 32 scopes.');
  const seen = new Set<string>();
  for (const entry of input.scope as unknown[]) {
    if (typeof entry !== 'string') bad('Scope is not valid.');
    const parsed = parseScope(entry as string);
    if (!isCommunityAction(parsed.action)) bad(`Unknown action: ${parsed.action}.`);
    if (!PERSONAL_ACTIONS.includes(parsed.action)) {
      throw new AittpsError('forbidden', `A personal agent can never be granted ${parsed.action}.`);
    }
    if (parsed.max !== undefined) bad('Community actions have no amount, so max cannot be used.');
    if (parsed.in !== undefined && !(await tx.channel(community.id, parsed.in))) bad(`Unknown channel: ${parsed.in}.`);
    if (seen.has(entry as string)) bad('A scope is listed twice.');
    seen.add(entry as string);
  }
  const scope = input.scope as string[];
  const now = env.clock();
  const exp = input.exp;
  if (!Number.isSafeInteger(exp) || (exp as number) <= now) bad('The end date must be in the future.');
  if ((exp as number) - now > MAX_GRANT_LIFETIME) bad('A grant can last at most 90 days.');

  const mine = (await tx.grants(community.id)).filter(
    (g) => g.for_member === actor.member && g.status === 'active' && g.exp > now,
  );
  if (mine.length >= maxPerMember) throw new AittpsError('forbidden', `You can have at most ${maxPerMember} personal agents here.`);
  if (mine.some((g) => g.agent === input.document.id)) bad('This agent already acts for you here. Remove it first.');

  const claims: GrantClaims = {
    iss: env.origin,
    sub: 'pri_' + randomToken(),
    aud: communityAddress(env, community.slug),
    agent: input.document.id,
    scope,
    iat: now,
    exp: exp as number,
    jti: newId('grt', now * 1000),
    principal: 'human',
    community: community.id,
  };
  const jwt = await issueGrant(claims, env.hostKey);
  const grant: GrantRow = {
    jti: claims.jti,
    community_id: community.id,
    agent: claims.agent,
    scope,
    issued_by: actor.member,
    for_member: actor.member,
    iat: claims.iat,
    exp: claims.exp,
    status: 'active',
    agent_name: input.document.name,
    agent_operator: input.document.operator.name,
  };
  await tx.createGrant(grant);
  const event = await append(env, tx, community, actor, 'agent.granted', null, {
    agent: claims.agent,
    grant: claims.jti,
    scope,
    exp: claims.exp,
    for: actor.member,
  });
  return { jwt, grant, event };
}

/** A member removes their own agent. It takes effect on the agent's next request. */
export async function revokePersonalGrant(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  jti: string,
): Promise<CommunityEvent> {
  if (actor.kind !== 'human') throw new AittpsError('forbidden', 'Only a person can remove a personal agent.');
  const grant = isId('grt', jti) ? await tx.grant(jti) : undefined;
  // Someone else's agent looks like it does not exist.
  if (!grant || grant.community_id !== community.id || grant.for_member !== actor.member) notFound('Grant');
  if (grant.status !== 'active') bad('This grant is already revoked.');
  await tx.setGrantStatus(grant.jti, 'revoked');
  return append(env, tx, community, actor, 'agent.revoked', null, { agent: grant.agent, grant: grant.jti });
}
