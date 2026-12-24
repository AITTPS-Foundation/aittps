import {
  AittpsError,
  isId,
  issueGrant,
  MAX_PENDING_SECONDS,
  newId,
  parseScope,
  peekJwtClaims,
  scopeWithin,
  type AgentDocument,
  type GrantClaims,
  type GrantRequestInput,
  type GrantRequestState,
} from '@aittpsprotocol/core';
import { communityAddress, issueAgentGrant, type Env } from './ops.ts';
import { authorize, isCommunityAction, isNeverForAgents, type Actor } from './roles.ts';
import type { Tx } from './store.ts';
import type { Action, CommunityEvent, CommunityRow, GrantRequestRow, GrantRow } from './types.ts';

/** Seconds an agent must wait between polls. */
export const POLL_INTERVAL = 5;
/** How long an approved grant can be collected. After that the request is over. */
export const COLLECT_SECONDS = 60 * 60;
/** One agent can have one request waiting in a community, and a community this many in all. */
export const MAX_PENDING_PER_COMMUNITY = 50;

/** One sentence per action, for the person deciding (aittps/1.1, section A2). */
export const ACTION_DESCRIPTIONS: Record<Action, string> = {
  'post.read': 'Read posts.',
  'post.create': 'Write posts.',
  'post.hide': 'Hide posts from members. Moderators can still see them.',
  'member.mute': 'Stop a member from posting for a time.',
  'member.remove': 'Remove a member from the community.',
  'channel.manage': 'Create, rename and archive channels.',
  'role.manage': 'Change the roles of members.',
  'agent.grant': 'Install and remove agents.',
  'community.export': 'Export the whole community.',
  'community.move': 'Move the community to another host.',
};

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}
function notFound(): never {
  throw new AittpsError('not_found', 'Grant request not found.');
}

/** A request is over once its time is up, whatever was decided. */
export function grantRequestStatus(row: GrantRequestRow, now: number): GrantRequestState['status'] {
  return now >= row.expires && row.status !== 'denied' ? 'expired' : row.status;
}

/**
 * Records an agent's request for a grant. It grants nothing and appends no event: nothing has
 * happened in the community yet. `document` is the agent document the host just fetched.
 */
export async function openGrantRequest(
  env: Env,
  tx: Tx,
  community: CommunityRow,
  document: AgentDocument,
  input: GrantRequestInput,
): Promise<GrantRequestRow> {
  if (community.status !== 'active') throw new AittpsError('forbidden', 'This community is read-only.');
  for (const entry of input.scope) {
    const scope = parseScope(entry);
    if (!isCommunityAction(scope.action)) bad(`Unknown action: ${scope.action}.`);
    // Refused now, so a person is never shown a request they could not approve.
    if (isNeverForAgents(scope.action)) throw new AittpsError('forbidden', `An agent can never be granted ${scope.action}.`);
    if (scope.max !== undefined) bad('Community actions have no amount, so max cannot be used.');
    if (scope.in !== undefined && !(await tx.channel(community.id, scope.in))) bad(`Unknown channel: ${scope.in}.`);
  }
  const now = env.clock();
  const waiting = (await tx.grantRequests(community.id)).filter((r) => grantRequestStatus(r, now) === 'pending');
  if (waiting.some((r) => r.agent === document.id)) bad('This agent already has a request waiting here.');
  if (waiting.length >= MAX_PENDING_PER_COMMUNITY) {
    throw new AittpsError('rate_limited', 'This community has too many requests waiting.', { retryAfter: 3600 });
  }
  const row: GrantRequestRow = {
    id: newId('grq', now * 1000),
    community_id: community.id,
    agent: document.id,
    agent_name: document.name,
    agent_operator: document.operator.name,
    scope: input.scope,
    reason: input.reason ?? null,
    lifetime: input.lifetime ?? null,
    status: 'pending',
    created: now,
    expires: now + MAX_PENDING_SECONDS,
    decided_by: null,
    grant_jti: null,
    grant_sub: null,
  };
  await tx.createGrantRequest(row);
  env.notifyAdmins?.(community.id, `${document.name} is asking for permission in this community (request ${row.id}).`);
  return row;
}

async function pendingRequest(env: Env, tx: Tx, community: CommunityRow, id: string): Promise<GrantRequestRow> {
  const row = isId('grq', id) ? await tx.grantRequest(id) : undefined;
  if (!row || row.community_id !== community.id) notFound();
  if (grantRequestStatus(row, env.clock()) !== 'pending') bad('This request is no longer waiting.');
  return row;
}

/**
 * Approves a request and issues the grant. The person may approve fewer scopes or tighter
 * limits than were asked for, never more. The JWT is not returned to them: the agent collects it.
 */
export async function approveGrantRequest(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  id: string,
  input: { document: AgentDocument; scope?: unknown; exp: unknown },
): Promise<{ request: GrantRequestRow; grant: GrantRow; event: CommunityEvent }> {
  authorize(actor, 'agent.grant', { community, channel: null });
  const row = await pendingRequest(env, tx, community, id);
  // The document shown to the person must be the agent that asked.
  if (input.document.id !== row.agent) bad('The agent document does not match this request.');

  const approved = input.scope ?? row.scope;
  if (!Array.isArray(approved) || approved.some((s) => typeof s !== 'string')) bad('Scope is not valid.');
  const asked = row.scope.map(parseScope);
  for (const entry of approved as string[]) {
    const scope = parseScope(entry);
    if (!asked.some((wide) => scopeWithin(scope, wide))) {
      throw new AittpsError('forbidden', `${entry} is more than the agent asked for.`);
    }
  }
  // Role, channel, lifetime and never-for-agents rules are the same as for a direct install.
  const issued = await issueAgentGrant(env, tx, actor, community, { document: input.document, scope: approved, exp: input.exp });
  const sub = peekJwtClaims(issued.jwt)?.sub;
  if (typeof sub !== 'string') throw new Error('Issued grant has no subject.');
  const patch = {
    status: 'approved' as const,
    expires: env.clock() + COLLECT_SECONDS,
    decided_by: actor.kind === 'human' ? actor.member : null,
    grant_jti: issued.grant.jti,
    grant_sub: sub,
  };
  // Conditional, so two people approving at once cannot issue two grants.
  if (!(await tx.decideGrantRequest(row.id, patch))) bad('This request is no longer waiting.');
  return { request: { ...row, ...patch }, grant: issued.grant, event: issued.event };
}

/** Turns a request down. Nothing is appended to the log: nothing happened in the community. */
export async function denyGrantRequest(env: Env, tx: Tx, actor: Actor, community: CommunityRow, id: string): Promise<GrantRequestRow> {
  authorize(actor, 'agent.grant', { community, channel: null });
  const row = await pendingRequest(env, tx, community, id);
  const patch = {
    status: 'denied' as const,
    expires: row.expires,
    decided_by: actor.kind === 'human' ? actor.member : null,
    grant_jti: null,
    grant_sub: null,
  };
  if (!(await tx.decideGrantRequest(row.id, patch))) bad('This request is no longer waiting.');
  return { ...row, ...patch };
}

/**
 * What the agent is told when it asks about its request. While the request is approved and not
 * over, this includes the grant. The JWT is never stored: Ed25519 signatures are deterministic,
 * so signing the stored claims again gives the same token.
 */
export async function grantRequestState(env: Env, tx: Tx, community: CommunityRow, row: GrantRequestRow): Promise<GrantRequestState> {
  const now = env.clock();
  const address = communityAddress(env, community.slug);
  const state: GrantRequestState = {
    id: row.id,
    status: grantRequestStatus(row, now),
    resource: address,
    scope: row.scope,
    approve: `${address}/grant-requests/${row.id}`,
    expires: row.expires,
    interval: POLL_INTERVAL,
  };
  if (state.status !== 'approved') return state;
  const grant = row.grant_jti === null ? undefined : await tx.grant(row.grant_jti);
  if (!grant || row.grant_sub === null || grant.status !== 'active' || grant.exp <= now) {
    // Approved, then revoked or run out before it was collected.
    state.status = 'expired';
    return state;
  }
  const claims: GrantClaims = {
    iss: env.origin,
    sub: row.grant_sub,
    aud: address,
    agent: grant.agent,
    scope: grant.scope,
    iat: grant.iat,
    exp: grant.exp,
    jti: grant.jti,
    principal: 'community',
    community: community.id,
  };
  state.grant = await issueGrant(claims, env.hostKey);
  state.granted = grant.scope;
  return state;
}

/** What an admin sees in the list of requests. No account IDs. */
export function grantRequestView(row: GrantRequestRow, now: number): Record<string, unknown> {
  return {
    id: row.id,
    status: grantRequestStatus(row, now),
    agent: row.agent,
    name: row.agent_name,
    operator: row.agent_operator,
    scope: row.scope,
    reason: row.reason,
    lifetime: row.lifetime,
    created: row.created,
    expires: row.expires,
    grant: row.grant_jti,
  };
}

