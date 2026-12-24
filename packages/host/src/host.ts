import {
  AittpsError,
  base64,
  base64Decode,
  concatBytes,
  createVerifier,
  GRANT_REQUEST_MEDIA_TYPE,
  GRANT_STATUS_MEDIA_TYPE,
  isActionName,
  issueGrant,
  MAX_GRANT_LIFETIME,
  parseAgentUri,
  randomToken,
  type GrantClaims,
  isChannelId,
  isId,
  parseGrantRequestInput,
  issueReceipt,
  newId,
  parseJson,
  parseScope,
  sha256Tag,
  utf8,
  utf8Decode,
  type AgentDocument,
  type AgentResolver,
  type Authenticated,
  type HostDocument,
  type Jwk,
  type JsonObject,
  type ReceiptClaims,
  type SigningKey,
  type VerifiedAgent,
} from '@aittpsprotocol/core';
import {
  ACTION_DESCRIPTIONS,
  ACTIONS,
  applyTakedown,
  approveGrantRequest,
  authorize,
  denyGrantRequest,
  grantRequestState,
  grantRequestView,
  isNeverForAgents,
  openGrantRequest,
  buildExport,
  changeRole,
  communityAddress,
  COMMUNITIES_VERSION,
  createChannel,
  createCommunity,
  createPost,
  erasePost,
  fileReport,
  gzip,
  hidePost,
  humanActor,
  issueAgentGrant,
  joinCommunity,
  listAgents,
  moveCommunity,
  muteMember,
  readEvents,
  removeMember,
  requireChannel,
  requirePost,
  reverseTakedown,
  revokeAgentGrant,
  issuePersonalGrant,
  revokePersonalGrant,
  roleAllows,
  type Action,
  type Actor,
  type CommunityEvent,
  type CommunityRow,
  type GrantRequestRow,
  type MemberRow,
  type ModerationEnv,
  type Store,
  type Tx,
  type Viewer,
} from '@aittpsprotocol/communities';
import { createRateLimiter } from './ratelimit.ts';

/** A signed-in person, from the host's normal login. */
export interface Session {
  accountId: string;
  /** Unix seconds of the last time the person proved who they are. */
  authenticatedAt: number;
  /**
   * Must be echoed in `X-CSRF-Token` on every request that changes something. Leave it out only
   * when the session was read from an `Authorization` header and never from a cookie: a browser
   * does not attach that header to a cross-site request, so there is nothing to forge.
   */
  csrfToken?: string;
  /** Host staff may apply and reverse takedowns. */
  staff?: boolean;
}

export interface HostOptions {
  /** The host's public origin. `Host` and `X-Forwarded-*` are never trusted. */
  origin: string;
  store: Store;
  hostKey: SigningKey;
  hostJwk: Jwk;
  /** Keys that only verify old events and receipts. */
  retiredKeys?: Jwk[];
  /** Grievance contact, published in the host document. */
  contact: string;
  resolver: AgentResolver;
  /** Reads the session from a request, or returns null. This is the host's own login. */
  sessions: (req: Request) => Promise<Session | null>;
  clock?: () => number;
  legalHoldKey?: Uint8Array;
  safetyAlert?: ModerationEnv['safetyAlert'];
  audit?: ModerationEnv['audit'];
  notifyAdmins?: ModerationEnv['notifyAdmins'];
  /**
   * Lets any member add their own agent, limited to what a member can do (aittps/1.2, B1).
   * Off unless set.
   */
  personalAgents?: { maxPerMember?: number };
  /**
   * Lets a signed-in person give their agent a grant for use on another site, and answers that
   * site when it asks whether the grant is still active (aittps/1.2, B3). Off unless set.
   */
  portableGrants?: { maxPerAccount?: number };
  /** Waits this many milliseconds. Replaceable so tests need not really wait. */
  sleep?: (ms: number) => Promise<void>;
  limits?: { agentPerMinute?: number; ipPerMinute?: number; reportsPerMinute?: number; grantRequestsPerHour?: number };
  /** Called once per request. A grant is named by its `jti` only; keys, grants, bodies and sessions are never passed. */
  log?: (entry: { method: string; path: string; status: number; agent?: string; grant?: string; error?: string }) => void;
}

export interface Host {
  /** Handles one request. `ip` is the address of the peer the connection came from. */
  fetch(req: Request, info?: { ip?: string }): Promise<Response>;
  /** The host document served at `/.well-known/aittps`. */
  document(): HostDocument;
  env: ModerationEnv;
}

interface Out {
  status: number;
  body: JsonObject;
  /** The event a state-changing action appended. An agent gets a receipt for it. */
  event?: CommunityEvent;
}

interface Call {
  tx: Tx;
  actor: Actor;
  community: CommunityRow;
  params: Record<string, string>;
  body: Record<string, unknown>;
  url: URL;
  /** For an agent: the one channel its grant scope allows, or null. */
  agentChannel?: string | null;
}

/** A route both people and agents can use. */
interface DualRoute {
  kind: 'dual';
  method: string;
  path: string;
  action: Action;
  who: string;
  /** True if a caller may hold the request open until there is something new (`wait`). */
  waits?: true;
  /** The channel of the resource, from the host's own data. Never from the request body. */
  channel(tx: Tx, community: CommunityRow, params: Record<string, string>, url: URL): Promise<string | null>;
  act(call: Call): Promise<Out>;
}

interface PlainRoute {
  kind: 'plain';
  method: string;
  path: string;
  action: Action | null;
  who: string;
  /** Not a community route: the version header does not apply. */
  site?: true;
  run(ctx: { req: Request; params: Record<string, string>; url: URL; ip: string }): Promise<Response>;
}

type Route = DualRoute | PlainRoute;

const AGENT_HEADERS = ['Agent', 'On-Behalf-Of', 'Agent-Scope', 'Signature', 'Signature-Input'];
const COMMUNITY_MEDIA_TYPE = 'application/aittps-community+json';
const ERROR_MEDIA_TYPE = 'application/aittps-error+json';
const DAY = 24 * 60 * 60;
const REAUTH_SECONDS = 300;
const GRANT_REQUESTS_PATH = '/aittps/grant-requests';
const PORTABLE_GRANTS_PATH = '/aittps/grants';

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}
function notFound(what = 'Page'): never {
  throw new AittpsError('not_found', `${what} not found.`);
}
function forbidden(message: string): never {
  throw new AittpsError('forbidden', message);
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

function errorResponse(error: unknown): Response {
  if (!(error instanceof AittpsError)) {
    // Never include stack traces or internal IDs.
    return json(500, { error: 'server_error', message: 'Something went wrong.' }, { 'Content-Type': ERROR_MEDIA_TYPE });
  }
  const body: Record<string, unknown> = { error: error.code, message: error.message };
  if (error.details.required !== undefined) body.required = error.details.required;
  if (error.details.supported !== undefined) body.supported = error.details.supported;
  const headers: Record<string, string> = { 'Content-Type': ERROR_MEDIA_TYPE };
  if (error.status === 401) headers['WWW-Authenticate'] = `aittps error="${error.code}"`;
  if (error.code === 'insufficient_scope') {
    headers['WWW-Authenticate'] = `aittps error="insufficient_scope", action="${error.details.action ?? ''}"`;
  }
  if (error.code === 'rate_limited') headers['Retry-After'] = String(error.details.retryAfter ?? 60);
  return json(error.status, body, headers);
}

function parseBody(bytes: Uint8Array): Record<string, unknown> {
  if (bytes.length === 0) return {};
  const value = parseJson(utf8Decode(bytes));
  if (typeof value !== 'object' || value === null || Array.isArray(value)) bad('Request body must be a JSON object.');
  return value;
}

const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);

export function createHost(opts: HostOptions): Host {
  if (new URL(opts.origin).origin !== opts.origin) throw new Error('Host origin must be a bare origin.');
  if (opts.hostJwk.kid !== opts.hostKey.kid) throw new Error('hostJwk must be the public half of hostKey.');
  const clock = opts.clock ?? ((): number => Math.floor(Date.now() / 1000));
  const { store } = opts;
  const limiter = createRateLimiter(clock);
  const limits = { agentPerMinute: 60, ipPerMinute: 120, reportsPerMinute: 5, grantRequestsPerHour: 10, ...opts.limits };

  const env: ModerationEnv = { hostKey: opts.hostKey, origin: opts.origin, clock };
  if (opts.legalHoldKey) env.legalHoldKey = opts.legalHoldKey;
  if (opts.safetyAlert) env.safetyAlert = opts.safetyAlert;
  if (opts.audit) env.audit = opts.audit;
  if (opts.notifyAdmins) env.notifyAdmins = opts.notifyAdmins;

  const verifier = createVerifier({
    origin: opts.origin,
    resolver: opts.resolver,
    clock,
    issuerKeys: { keys: [opts.hostJwk] },
    nonces: { insert: (agent, nonce, expires) => store.transaction((tx) => tx.insertNonce(agent, nonce, expires, clock())) },
    grants: { get: (jti) => store.transaction((tx) => tx.grant(jti)) },
  });

  // ---- Waiting for new events (aittps/1.2, section B2) ----

  const sleep = opts.sleep ?? ((ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms)));
  const waiting = new Map<string, number>();
  const MAX_WAIT_SECONDS = 25;
  const MAX_WAITS_PER_CALLER = 2;

  /**
   * Holds a read open until the community has an event after `after`, or `wait` seconds pass.
   * It runs outside any transaction and before the read itself, so it holds no lock.
   */
  async function waitForEvents(url: URL, communityId: string, caller: string): Promise<void> {
    const raw = url.searchParams.get('wait');
    if (raw === null) return;
    if (!/^\d{1,2}$/.test(raw) || Number(raw) > MAX_WAIT_SECONDS) bad(`wait must be 0 to ${MAX_WAIT_SECONDS} seconds.`);
    const afterRaw = url.searchParams.get('after');
    if (afterRaw !== null && !/^-?\d{1,15}$/.test(afterRaw)) bad('after is not valid.');
    const after = afterRaw === null ? -1 : Number(afterRaw);
    const key = `${caller}\n${communityId}`;
    const open = waiting.get(key) ?? 0;
    if (open >= MAX_WAITS_PER_CALLER) throw new AittpsError('rate_limited', 'Too many requests are already waiting.', { retryAfter: 1 });
    waiting.set(key, open + 1);
    try {
      for (let left = Number(raw) * 1000; ; left -= 500) {
        const head = (await store.transaction((tx) => tx.community(communityId)))?.head_seq ?? after;
        if (head > after || left <= 0) return;
        await sleep(Math.min(500, left));
      }
    } finally {
      const now = (waiting.get(key) ?? 1) - 1;
      if (now <= 0) waiting.delete(key);
      else waiting.set(key, now);
    }
  }

  // ---- Helpers for session routes ----

  const isAgentRequest = (req: Request): boolean => AGENT_HEADERS.some((name) => req.headers.has(name));

  async function requireSession(req: Request): Promise<Session> {
    if (isAgentRequest(req)) forbidden('An agent cannot use this endpoint.');
    const session = await opts.sessions(req);
    if (!session) throw new AittpsError('invalid_identity', 'Sign in first.');
    if (req.method !== 'GET' && session.csrfToken !== undefined && req.headers.get('X-CSRF-Token') !== session.csrfToken) {
      forbidden('Missing or wrong CSRF token.');
    }
    return session;
  }

  async function readBody(req: Request): Promise<Record<string, unknown>> {
    const declared = req.headers.get('Content-Length');
    if (declared !== null && Number(declared) > 64 * 1024) bad('Request body is too large.');
    const bytes = new Uint8Array(await req.arrayBuffer());
    if (bytes.length > 64 * 1024) bad('Request body is too large.');
    return parseBody(bytes);
  }

  async function findCommunity(tx: Tx, slug: string): Promise<CommunityRow> {
    return (await tx.communityBySlug(slug)) ?? notFound('Community');
  }

  /** The caller's membership. A private community looks like it does not exist to anyone else. */
  async function requireMember(tx: Tx, community: CommunityRow, session: Session): Promise<MemberRow> {
    const member = await tx.memberByAccount(community.id, session.accountId);
    if (!member || member.status !== 'active') {
      if (community.private) notFound('Community');
      forbidden('You are not a member of this community.');
    }
    return member;
  }

  /** Runs a session-only route inside one transaction, as the caller's member. */
  async function asMember<T>(
    req: Request,
    slug: string,
    fn: (tx: Tx, community: CommunityRow, actor: Actor & { kind: 'human' }, session: Session) => Promise<T>,
  ): Promise<T> {
    const session = await requireSession(req);
    return store.transaction(async (tx) => {
      const community = await findCommunity(tx, slug);
      const member = await requireMember(tx, community, session);
      return fn(tx, community, humanActor(member, clock()) as Actor & { kind: 'human' }, session);
    });
  }

  function communityDocument(community: CommunityRow): JsonObject {
    const address = communityAddress(env, community.slug);
    return {
      version: COMMUNITIES_VERSION,
      id: community.id,
      name: community.name,
      address,
      host: opts.origin,
      owner_keys: community.owner_keys as unknown as JsonObject,
      rules: `${address}/rules`,
      agents: `${address}/agents`,
      report: `${address}/report`,
      head: { seq: community.head_seq, hash: community.head_hash },
    };
  }

  /** Whether a caller with no membership check yet may know a private community exists. */
  async function mayKnow(req: Request, tx: Tx, community: CommunityRow): Promise<boolean> {
    if (!community.private) return true;
    if (isAgentRequest(req)) return false;
    const session = await opts.sessions(req);
    if (!session) return false;
    return (await tx.memberByAccount(community.id, session.accountId))?.status === 'active';
  }

  /** What a person is shown about an agent before deciding. */
  const shownAgent = (doc: AgentDocument): JsonObject => ({
    kind: 'agent',
    id: doc.id,
    name: doc.name,
    description: doc.description ?? null,
    operator: doc.operator as unknown as JsonObject,
    requests: doc.requests ?? [],
  });

  /** The community a grant request names. A private one looks like it does not exist. */
  async function communityAt(tx: Tx, resource: string): Promise<CommunityRow> {
    const match = /^\/c\/([^/]+)$/.exec(resource.slice(opts.origin.length));
    if (!match) notFound('Resource');
    let slug: string;
    try {
      slug = decodeURIComponent(match[1] as string);
    } catch {
      return notFound('Resource');
    }
    const community = await findCommunity(tx, slug);
    if (community.private) notFound('Community');
    return community;
  }

  /** Loads a grant request for someone who may install agents in its community. */
  async function requestForAdmin(req: Request, params: Record<string, string>): Promise<GrantRequestRow> {
    return asMember(req, params.slug as string, async (tx, community, actor) => {
      authorize(actor, 'agent.grant', { community, channel: null });
      const row = isId('grq', params.id) ? await tx.grantRequest(params.id) : undefined;
      if (!row || row.community_id !== community.id) notFound('Grant request');
      return row;
    });
  }

  // ---- Routes (section 12.1). The host document's `endpoints` is generated from this table. ----

  const routes: Route[] = [
    {
      kind: 'plain',
      method: 'GET',
      path: '/.well-known/aittps',
      action: null,
      who: 'Anyone',
      site: true,
      run: async () => json(200, document(), { 'Cache-Control': 'public, max-age=300' }),
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/communities',
      action: null,
      who: 'Signed-in person',
      site: true,
      run: async ({ req }) => {
        const session = await requireSession(req);
        const body = await readBody(req);
        const created = await store.transaction((tx) =>
          createCommunity(env, tx, {
            accountId: session.accountId,
            slug: body.slug,
            displayName: body.display_name,
            genesis: body.genesis,
            ownerSig: body.owner_sig,
            private: body.private === true,
          }),
        );
        return json(201, { community: communityDocument(created.community), member: created.member.id });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}',
      action: null,
      who: 'Anyone, unless private',
      run: async ({ req, params }) => {
        const community = await store.transaction(async (tx) => {
          const found = await findCommunity(tx, params.slug as string);
          if (!(await mayKnow(req, tx, found))) notFound('Community');
          return found;
        });
        if (community.status === 'moved' && community.moved_to) {
          return new Response(null, { status: 308, headers: { Location: community.moved_to, Vary: 'Accept' } });
        }
        if ((req.headers.get('Accept') ?? '').includes(COMMUNITY_MEDIA_TYPE)) {
          return json(200, communityDocument(community), { 'Content-Type': COMMUNITY_MEDIA_TYPE, Vary: 'Accept' });
        }
        const page = `<!doctype html><meta charset="utf-8"><title>${escapeHtml(community.name)}</title><h1>${escapeHtml(community.name)}</h1>`;
        return new Response(page, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', Vary: 'Accept' } });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}/agents',
      action: null,
      who: 'Anyone, unless private',
      run: async ({ req, params }) =>
        store.transaction(async (tx) => {
          const community = await findCommunity(tx, params.slug as string);
          if (!(await mayKnow(req, tx, community))) notFound('Community');
          return json(200, { agents: await listAgents(env, tx, community) });
        }),
    },
    {
      kind: 'dual',
      method: 'GET',
      path: '/c/{slug}/events',
      action: 'post.read',
      who: 'Member or agent',
      waits: true,
      channel: async (_tx, _community, _params, url) => {
        const channel = url.searchParams.get('channel');
        if (channel !== null && !isChannelId(channel)) bad('channel is not valid.');
        return channel;
      },
      act: async ({ tx, actor, community, url, agentChannel }) => {
        const number = (name: string): number | undefined => {
          const raw = url.searchParams.get(name);
          if (raw === null) return undefined;
          if (!/^-?\d{1,15}$/.test(raw)) bad(`${name} is not valid.`);
          return Number(raw);
        };
        const viewer: Viewer =
          actor.kind === 'human'
            ? { kind: 'human', member: actor.member, role: actor.role }
            : { kind: 'agent', agent: actor.agent, channel: agentChannel ?? null };
        const query: { after?: number; limit?: number; channel?: string | null } = { channel: url.searchParams.get('channel') };
        const after = number('after');
        const limit = number('limit');
        if (after !== undefined) query.after = after;
        if (limit !== undefined) query.limit = limit;
        return { status: 200, body: (await readEvents(tx, viewer, community, query)) as unknown as JsonObject };
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/members',
      action: null,
      who: 'Signed-in person',
      run: async ({ req, params }) => {
        const session = await requireSession(req);
        const body = await readBody(req);
        return store.transaction(async (tx) => {
          const community = await findCommunity(tx, params.slug as string);
          // A private community is joined by invitation, which version 1 does not define.
          if (community.private && !(await mayKnow(req, tx, community))) notFound('Community');
          const member = await joinCommunity(env, tx, community, { accountId: session.accountId, displayName: body.display_name });
          return json(200, { member: { id: member.id, display_name: member.display_name, role: member.role } });
        });
      },
    },
    {
      kind: 'dual',
      method: 'POST',
      path: '/c/{slug}/channels',
      action: 'channel.manage',
      who: 'Person or agent',
      channel: async () => null,
      act: async ({ tx, actor, community, body }) => {
        const event = await createChannel(env, tx, actor, community, { id: body.id, name: body.name });
        return { status: 201, body: { event: event as unknown as JsonObject }, event };
      },
    },
    {
      kind: 'dual',
      method: 'POST',
      path: '/c/{slug}/channels/{channel}/posts',
      action: 'post.create',
      who: 'Member or agent',
      channel: async (tx, community, params) => (await requireChannel(tx, community, params.channel as string)).id,
      act: async ({ tx, actor, community, params, body }) => {
        const input: { text: unknown; reply_to?: unknown } = { text: body.text };
        if (body.reply_to !== undefined) input.reply_to = body.reply_to;
        const event = await createPost(env, tx, actor, community, params.channel as string, input);
        return { status: 201, body: { event: event as unknown as JsonObject }, event };
      },
    },
    {
      kind: 'dual',
      method: 'POST',
      path: '/c/{slug}/posts/{event}/hide',
      action: 'post.hide',
      who: 'Moderator or agent',
      channel: async (tx, community, params) => (await requirePost(tx, community, params.event as string)).channel,
      act: async ({ tx, actor, community, params, body }) => {
        const event = await hidePost(env, tx, actor, community, params.event as string, { reason: body.reason });
        return { status: 200, body: { event: event as unknown as JsonObject }, event };
      },
    },
    {
      kind: 'plain',
      method: 'DELETE',
      path: '/c/{slug}/posts/{event}',
      action: null,
      who: 'Author or moderator',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) => {
          const event = await erasePost(env, tx, actor, community, params.event as string);
          return json(200, { event });
        }),
    },
    {
      kind: 'dual',
      method: 'POST',
      path: '/c/{slug}/members/{member}/mute',
      action: 'member.mute',
      who: 'Moderator or agent',
      channel: async () => null,
      act: async ({ tx, actor, community, params, body }) => {
        const event = await muteMember(env, tx, actor, community, params.member as string, { until: body.until, reason: body.reason });
        return { status: 200, body: { event: event as unknown as JsonObject }, event };
      },
    },
    {
      kind: 'dual',
      method: 'POST',
      path: '/c/{slug}/members/{member}/remove',
      action: 'member.remove',
      who: 'Moderator or agent',
      channel: async () => null,
      act: async ({ tx, actor, community, params, body }) => {
        const event = await removeMember(env, tx, actor, community, params.member as string, { reason: body.reason });
        return { status: 200, body: { event: event as unknown as JsonObject }, event };
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/members/{member}/role',
      action: 'role.manage',
      who: 'Admin',
      run: async ({ req, params }) => {
        const body = await readBody(req.clone());
        return asMember(req, params.slug as string, async (tx, community, actor) =>
          json(200, { event: await changeRole(env, tx, actor, community, params.member as string, { role: body.role }) }),
        );
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/grants',
      action: 'agent.grant',
      who: 'Admin',
      run: async ({ req, params }) => {
        const body = await readBody(req.clone());
        // Check the caller may install agents before making a network call on their behalf.
        await asMember(req, params.slug as string, async (_tx, community, actor) => {
          authorize(actor, 'agent.grant', { community, channel: null });
        });
        if (typeof body.agent !== 'string') bad('agent must be an Agent URI.');
        const agentDocument = await opts.resolver.document(body.agent);
        const shown = shownAgent(agentDocument);
        // Step 2 of section 11.1: show what was fetched. Nothing is granted and nothing is preselected.
        if (body.preview === true) return json(200, { agent: shown });
        return asMember(req, params.slug as string, async (tx, community, actor) => {
          const issued = await issueAgentGrant(env, tx, actor, community, { document: agentDocument, scope: body.scope, exp: body.exp });
          // The JWT is shown once, here, and is not stored.
          return json(201, { agent: shown, jti: issued.grant.jti, scope: issued.grant.scope, exp: issued.grant.exp, grant: issued.jwt });
        });
      },
    },
    // ---- Grants for use on other sites (aittps/1.2, section B3) ----
    {
      kind: 'plain',
      method: 'POST',
      path: PORTABLE_GRANTS_PATH,
      action: null,
      who: 'Signed-in person. With `"preview": true`, returns the agent document and grants nothing',
      site: true,
      run: async ({ req }) => {
        const portable = opts.portableGrants ?? forbidden('This host issues no grants for other sites.');
        const session = await requireSession(req);
        const body = await readBody(req);
        if (typeof body.agent !== 'string') bad('agent must be an Agent URI.');
        const agentDocument = await opts.resolver.document(body.agent);
        parseAgentUri(agentDocument.id);
        const shown = shownAgent(agentDocument);
        if (body.preview === true) return json(200, { agent: shown });

        // The grant names one other site. It is never a key to everything.
        let audience: URL;
        try {
          audience = new URL(body.audience as string);
        } catch {
          return bad('audience must be the origin of another site.');
        }
        if (typeof body.audience !== 'string' || audience.protocol !== 'https:' || audience.origin !== body.audience) {
          bad('audience must be the origin of another site.');
        }
        if (audience.origin === opts.origin) bad('A grant for this host is issued where it is used, not here.');
        if (!Array.isArray(body.scope) || body.scope.length < 1 || body.scope.length > 32) bad('A grant needs 1 to 32 scopes.');
        const scope: string[] = [];
        for (const entry of body.scope as unknown[]) {
          if (typeof entry !== 'string') return bad('Scope is not valid.');
          if (!isActionName(parseScope(entry).action)) bad('Scope names an action that is not valid.');
          if (scope.includes(entry)) bad('A scope is listed twice.');
          scope.push(entry);
        }
        const now = clock();
        const exp = body.exp;
        if (!Number.isSafeInteger(exp) || (exp as number) <= now) bad('The end date must be in the future.');
        if ((exp as number) - now > MAX_GRANT_LIFETIME) bad('A grant can last at most 90 days.');

        return store.transaction(async (tx) => {
          const live = (await tx.portableGrants(session.accountId)).filter((g) => g.status === 'active' && g.exp > now);
          const max = portable.maxPerAccount ?? 20;
          if (live.length >= max) forbidden(`You can have at most ${max} grants for other sites.`);
          const claims: GrantClaims = {
            iss: opts.origin,
            // The same person is the same ID on the same site, and a different one everywhere else.
            sub: await tx.pairwiseSubject(session.accountId, audience.origin, 'pri_' + randomToken()),
            aud: audience.origin,
            agent: agentDocument.id,
            scope,
            iat: now,
            exp: exp as number,
            jti: newId('grt', now * 1000),
            principal: 'human',
          };
          const jwt = await issueGrant(claims, opts.hostKey);
          await tx.createPortableGrant({
            jti: claims.jti,
            account_id: session.accountId,
            agent: claims.agent,
            audience: claims.aud,
            scope,
            sub: claims.sub,
            iat: claims.iat,
            exp: claims.exp,
            status: 'active',
            agent_name: agentDocument.name,
            agent_operator: agentDocument.operator.name,
          });
          // The JWT is shown once, here, and is not stored.
          return json(201, { agent: shown, jti: claims.jti, audience: claims.aud, scope, exp: claims.exp, grant: jwt });
        });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: PORTABLE_GRANTS_PATH,
      action: null,
      who: 'Signed-in person. Their own grants for other sites',
      site: true,
      run: async ({ req }) => {
        if (!opts.portableGrants) forbidden('This host issues no grants for other sites.');
        const session = await requireSession(req);
        const now = clock();
        const rows = await store.transaction((tx) => tx.portableGrants(session.accountId));
        return json(200, {
          grants: rows
            .filter((g) => g.status === 'active' && g.exp > now)
            .map((g) => ({ jti: g.jti, agent: g.agent, name: g.agent_name, operator: g.agent_operator, audience: g.audience, scope: g.scope, exp: g.exp })),
        });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: PORTABLE_GRANTS_PATH + '/{jti}',
      action: null,
      who: 'Anyone. Says only whether the grant is still active',
      site: true,
      run: async ({ params }) => {
        const row = opts.portableGrants && isId('grt', params.jti) ? await store.transaction((tx) => tx.portableGrant(params.jti as string)) : undefined;
        if (!row) notFound('Grant');
        return json(200, { jti: row.jti, status: row.status, exp: row.exp }, { 'Content-Type': GRANT_STATUS_MEDIA_TYPE, 'Cache-Control': 'no-store' });
      },
    },
    {
      kind: 'plain',
      method: 'DELETE',
      path: PORTABLE_GRANTS_PATH + '/{jti}',
      action: null,
      who: 'Signed-in person. Their own grant',
      site: true,
      run: async ({ req, params }) => {
        if (!opts.portableGrants) forbidden('This host issues no grants for other sites.');
        const session = await requireSession(req);
        return store.transaction(async (tx) => {
          const row = isId('grt', params.jti) ? await tx.portableGrant(params.jti as string) : undefined;
          // Someone else's grant looks like it does not exist.
          if (!row || row.account_id !== session.accountId) notFound('Grant');
          if (row.status !== 'active') bad('This grant is already revoked.');
          await tx.setPortableGrantStatus(row.jti, 'revoked');
          return json(200, { jti: row.jti, status: 'revoked' });
        });
      },
    },
    // ---- Grant requests (aittps/1.1, section A1) ----
    {
      kind: 'plain',
      method: 'POST',
      path: GRANT_REQUESTS_PATH,
      action: null,
      who: 'Any agent, signed, with no grant',
      site: true,
      run: async ({ req }) => {
        const sender = await verifier.identify(req);
        limiter.take(`grq:${sender.agent}`, limits.grantRequestsPerHour, 3600);
        const input = parseGrantRequestInput(parseBody(sender.body), opts.origin);
        const state = await store.transaction(async (tx) => {
          const community = await communityAt(tx, input.resource);
          const row = await openGrantRequest(env, tx, community, sender.document, input);
          return grantRequestState(env, tx, community, row);
        });
        return json(201, state, { 'Content-Type': GRANT_REQUEST_MEDIA_TYPE });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: GRANT_REQUESTS_PATH + '/{id}',
      action: null,
      who: 'The agent that made the request',
      site: true,
      run: async ({ req, params }) => {
        const sender = await verifier.identify(req);
        limiter.take(`agent:${sender.agent}`, limits.agentPerMinute);
        const state = await store.transaction(async (tx) => {
          const row = isId('grq', params.id) ? await tx.grantRequest(params.id) : undefined;
          // Another agent's request looks like it does not exist.
          if (!row || row.agent !== sender.agent) notFound('Grant request');
          const community = (await tx.community(row.community_id)) ?? notFound('Grant request');
          return grantRequestState(env, tx, community, row);
        });
        return json(200, state, { 'Content-Type': GRANT_REQUEST_MEDIA_TYPE });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}/grant-requests',
      action: 'agent.grant',
      who: 'Admin',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) => {
          authorize(actor, 'agent.grant', { community, channel: null });
          const now = clock();
          return json(200, { requests: (await tx.grantRequests(community.id)).map((row) => grantRequestView(row, now)) });
        }),
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}/grant-requests/{id}',
      action: 'agent.grant',
      who: 'Admin',
      // What the person deciding is shown: the request, and the agent document fetched just now.
      run: async ({ req, params }) => {
        const row = await requestForAdmin(req, params);
        return json(200, { request: grantRequestView(row, clock()), agent: shownAgent(await opts.resolver.document(row.agent)) });
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/grant-requests/{id}/approve',
      action: 'agent.grant',
      who: 'Admin',
      run: async ({ req, params }) => {
        const body = await readBody(req.clone());
        // Check the caller may install agents before making a network call on their behalf.
        const row = await requestForAdmin(req, params);
        const agentDocument = await opts.resolver.document(row.agent);
        return asMember(req, params.slug as string, async (tx, community, actor) => {
          const done = await approveGrantRequest(env, tx, actor, community, row.id, {
            document: agentDocument,
            scope: body.scope,
            exp: body.exp,
          });
          // The JWT is not shown here. Only the agent that asked can collect it.
          return json(200, { request: grantRequestView(done.request, clock()), jti: done.grant.jti, scope: done.grant.scope, exp: done.grant.exp });
        });
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/grant-requests/{id}/deny',
      action: 'agent.grant',
      who: 'Admin',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) =>
          json(200, { request: grantRequestView(await denyGrantRequest(env, tx, actor, community, params.id as string), clock()) }),
        ),
    },
    // ---- Personal agents (aittps/1.2, section B1) ----
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/my/agents',
      action: null,
      who: 'Member. With `"preview": true`, returns the agent document and grants nothing',
      run: async ({ req, params }) => {
        const personal = opts.personalAgents ?? forbidden('This host does not allow personal agents.');
        const body = await readBody(req.clone());
        // Check the caller is a member before making a network call on their behalf.
        await asMember(req, params.slug as string, async () => undefined);
        if (typeof body.agent !== 'string') bad('agent must be an Agent URI.');
        const agentDocument = await opts.resolver.document(body.agent);
        const shown = shownAgent(agentDocument);
        if (body.preview === true) return json(200, { agent: shown });
        return asMember(req, params.slug as string, async (tx, community, actor) => {
          const issued = await issuePersonalGrant(
            env,
            tx,
            actor,
            community,
            { document: agentDocument, scope: body.scope, exp: body.exp },
            personal.maxPerMember ?? 3,
          );
          // The JWT is shown once, here, and is not stored.
          return json(201, { agent: shown, jti: issued.grant.jti, scope: issued.grant.scope, exp: issued.grant.exp, for: actor.member, grant: issued.jwt });
        });
      },
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}/my/agents',
      action: null,
      who: 'Member. Their own agents',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) =>
          json(200, { agents: (await listAgents(env, tx, community)).filter((a) => a.for === actor.member) as unknown as JsonObject[] }),
        ),
    },
    {
      kind: 'plain',
      method: 'DELETE',
      path: '/c/{slug}/my/agents/{jti}',
      action: null,
      who: 'Member. Their own agent',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) =>
          json(200, { event: await revokePersonalGrant(env, tx, actor, community, params.jti as string) }),
        ),
    },
    {
      kind: 'plain',
      method: 'DELETE',
      path: '/c/{slug}/grants/{jti}',
      action: 'agent.grant',
      who: 'Admin',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) =>
          json(200, { event: await revokeAgentGrant(env, tx, actor, community, params.jti as string) }),
        ),
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}/receipts',
      action: 'post.hide',
      who: 'Moderator only',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) => {
          if (!roleAllows(actor.role, 'post.hide')) forbidden('Only moderators can read receipts.');
          const receipts = (await tx.receipts(community.id, 200)).map((r) => ({
            jti: r.jti,
            agent: r.agent,
            grant: r.grant_jti,
            event: r.event_id,
            created: r.created,
            receipt: r.jwt,
          }));
          return json(200, { receipts });
        }),
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/report',
      action: null,
      who: 'Anyone',
      run: async ({ req, params, ip }) => {
        if (isAgentRequest(req)) forbidden('An agent cannot use this endpoint.');
        limiter.take(`report:${ip}`, limits.reportsPerMinute);
        const body = await readBody(req.clone());
        return store.transaction(async (tx) => {
          const community = await findCommunity(tx, params.slug as string);
          if (!(await mayKnow(req, tx, community))) notFound('Community');
          const report = await fileReport(env, tx, community, body as { target: unknown; reason: unknown });
          return json(201, { report: report.id });
        });
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/takedowns',
      action: null,
      who: 'Host staff',
      run: async ({ req, params }) => {
        const session = await requireSession(req);
        if (!session.staff) forbidden('Only host staff can apply a takedown.');
        const body = await readBody(req);
        return store.transaction(async (tx) => {
          const community = await findCommunity(tx, params.slug as string);
          const input: Parameters<typeof applyTakedown>[4] = { target: body.target, reason: body.reason, legalHold: body.legal_hold === true };
          if (body.report !== undefined) input.report = body.report;
          return json(200, { event: await applyTakedown(env, tx, community, session.accountId, input) });
        });
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/takedowns/{event}/reverse',
      action: null,
      who: 'Host staff',
      run: async ({ req, params }) => {
        const session = await requireSession(req);
        if (!session.staff) forbidden('Only host staff can reverse a takedown.');
        const body = await readBody(req);
        return store.transaction(async (tx) => {
          const community = await findCommunity(tx, params.slug as string);
          const done = await reverseTakedown(env, tx, community, session.accountId, { target: params.event, reason: body.reason });
          return json(200, done);
        });
      },
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/exports',
      action: 'community.export',
      who: 'Owner',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor, session) => {
          authorize(actor, 'community.export', { community: { ...community, status: 'active' }, channel: null });
          // The owner MUST sign in again first.
          if (clock() - session.authenticatedAt > REAUTH_SECONDS) forbidden('Sign in again to export this community.');
          const built = await buildExport(env, tx, community);
          const id = newId('exp', clock() * 1000);
          const expires = clock() + DAY;
          await tx.createExport({ id, community_id: community.id, data: base64(await gzip(utf8(built.text))), expires });
          return json(201, { id, url: `${communityAddress(env, community.slug)}/exports/${id}`, expires, hash: built.hash });
        }),
    },
    {
      kind: 'plain',
      method: 'GET',
      path: '/c/{slug}/exports/{id}',
      action: 'community.export',
      who: 'Owner',
      run: async ({ req, params }) =>
        asMember(req, params.slug as string, async (tx, community, actor) => {
          authorize(actor, 'community.export', { community: { ...community, status: 'active' }, channel: null });
          const row = await tx.export(params.id as string, clock());
          if (!row || row.community_id !== community.id) notFound('Export');
          return new Response(base64Decode(row.data) as BodyInit, {
            status: 200,
            headers: { 'Content-Type': 'application/x-ndjson', 'Content-Encoding': 'gzip', 'Cache-Control': 'no-store' },
          });
        }),
    },
    {
      kind: 'plain',
      method: 'POST',
      path: '/c/{slug}/move',
      action: 'community.move',
      who: 'Owner',
      run: async ({ req, params }) => {
        const body = await readBody(req.clone());
        return asMember(req, params.slug as string, async (tx, community, actor) =>
          json(200, { event: await moveCommunity(env, tx, actor, community, { move: body.move, ownerSig: body.owner_sig }) }),
        );
      },
    },
  ];

  const compiled = routes.map((route) => {
    const names: string[] = [];
    const pattern = route.path.replace(/\{([a-z]+)\}/g, (_all, name: string) => {
      names.push(name);
      return '([^/]+)';
    });
    return { route, names, regex: new RegExp(`^${pattern}$`) };
  });

  function document(): HostDocument {
    return {
      version: 'aittps/1',
      issuer: opts.origin,
      protocols: [COMMUNITIES_VERSION],
      contact: opts.contact,
      keys: { keys: [opts.hostJwk] },
      retired_keys: { keys: opts.retiredKeys ?? [] },
      trusted_issuers: [opts.origin],
      endpoints: routes.map((r) => ({ method: r.method, path: r.path, action: r.action })),
      grant_requests: opts.origin + GRANT_REQUESTS_PATH,
      ...(opts.portableGrants ? { grant_status: opts.origin + PORTABLE_GRANTS_PATH } : {}),
      actions: ACTIONS.map((name) => ({
        name,
        description: ACTION_DESCRIPTIONS[name],
        ...(isNeverForAgents(name) ? { never_for_agents: true } : {}),
      })),
    };
  }

  // ---- A person using a dual route ----

  async function humanCall(req: Request, route: DualRoute, params: Record<string, string>, url: URL): Promise<Response> {
    const session = await requireSession(req);
    const body = req.method === 'GET' ? {} : await readBody(req);
    if (route.waits && url.searchParams.has('wait')) {
      const who = await store.transaction(async (tx) => {
        const community = await findCommunity(tx, params.slug as string);
        return { community: community.id, member: (await requireMember(tx, community, session)).id };
      });
      await waitForEvents(url, who.community, who.member);
    }
    const out = await store.transaction(async (tx) => {
      const community = await findCommunity(tx, params.slug as string);
      const member = await requireMember(tx, community, session);
      return route.act({ tx, actor: humanActor(member, clock()), community, params, body, url });
    });
    return json(out.status, out.body);
  }

  /** Issues and stores the receipt for one verified request (section 8). */
  async function writeReceipt(tx: Tx, auth: Authenticated, communityId: string, eventId: string, status: number): Promise<string> {
    const now = clock();
    const claims: ReceiptClaims = {
      iss: opts.origin,
      iat: now,
      jti: newId('rcp', now * 1000),
      agent: auth.agent,
      grant: auth.grant.jti,
      action: auth.scopeText,
      target: auth.targetUri,
      status,
      req: auth.requestHash,
      community: communityId,
      event: eventId,
    };
    const jwt = await issueReceipt(claims, opts.hostKey);
    await tx.createReceipt({
      jti: claims.jti,
      community_id: communityId,
      agent: auth.agent,
      grant_jti: auth.grant.jti,
      event_id: eventId,
      jwt,
      created: now,
    });
    return jwt;
  }

  // ---- An agent using a dual route: section 7.2 ----

  async function agentCall(
    req: Request,
    route: DualRoute,
    params: Record<string, string>,
    url: URL,
    seen: { auth?: Authenticated },
  ): Promise<Response> {
    // Steps 1 to 7.
    const auth = await verifier.authenticate(req);
    seen.auth = auth;
    const now = clock();
    const body = parseBody(auth.body);

    // Retries: the idempotency lookup happens between steps 7 and 8.
    const key = auth.idempotencyKey;
    const requestHash =
      key === undefined
        ? ''
        : await sha256Tag(concatBytes(utf8(`${auth.method}\n${auth.targetUri}\n${auth.scopeText}\n`), auth.body));
    const replay = async (): Promise<Response | undefined> => {
      if (key === undefined) return undefined;
      const row = await store.transaction((tx) => tx.idempotency(auth.agent, key, clock()));
      if (!row || row.status === 0) return undefined;
      if (row.request_hash !== requestHash) bad('This Idempotency-Key was used for a different request.');
      const stored = row.response as { body: JsonObject; community: string; event: string | null };
      if (stored.event === null) return json(row.status, stored.body);
      // The first result is returned without acting again. The receipt is issued afresh, because a
      // receipt is bound to the request it answers and a retry is a new request.
      const receipt = await store.transaction((tx) => writeReceipt(tx, auth, stored.community, stored.event as string, row.status));
      return json(row.status, stored.body, { 'Agent-Receipt': receipt });
    };
    const earlier = await replay();
    if (earlier) return earlier;

    // Step 8: load the resource from the host's own data and check the scope against it.
    const loaded = await store.transaction(async (tx) => {
      const community = await tx.communityBySlug(params.slug as string);
      // An agent that was not installed here may not learn that a private community exists.
      if (!community || (community.private && auth.grant.community !== community.id)) notFound('Community');
      return { community, channel: await route.channel(tx, community, params, url) };
    });
    const verified: VerifiedAgent = verifier.authorize(auth, {
      action: route.action,
      in: loaded.channel,
      audience: communityAddress(env, loaded.community.slug),
      community: loaded.community.id,
    });

    // Step 9: rate limit, then one transaction that rechecks the grant, spends uses, acts,
    // appends the event and stores the receipt. If anything fails, nothing is kept.
    limiter.take(`agent:${auth.agent}\n${loaded.community.id}`, limits.agentPerMinute);
    if (route.waits) await waitForEvents(url, loaded.community.id, auth.agent);
    const CLAIMED = Symbol('claimed');
    const result = await store.transaction(async (tx) => {
      if (key !== undefined && !(await tx.claimIdempotency(auth.agent, key, requestHash, now + DAY, now))) return CLAIMED;
      const grant = await tx.grant(auth.grant.jti);
      if (!grant || grant.status !== 'active') throw new AittpsError('revoked', 'This grant is no longer active.');
      if (verified.usesLimit !== undefined) {
        const spent = await tx.spendUses(grant.jti, verified.scopeIndex, verified.uses, verified.usesLimit);
        if (!spent) throw new AittpsError('uses_exhausted', 'This grant has no uses left for this action.');
      }
      const community = (await tx.community(loaded.community.id)) as CommunityRow;
      const grantScope = parseScope(grant.scope[verified.scopeIndex] as string);
      const actor: Actor = { kind: 'agent', agent: auth.agent, grant: grant.jti, action: verified.scope.action };
      if (grant.for_member !== null) {
        // A personal agent stops the moment its member is no longer one.
        const member = await tx.member(grant.for_member);
        if (!member || member.status !== 'active') throw new AittpsError('revoked', 'The person this agent acts for is no longer a member.');
        actor.for = member.id;
        actor.muted = member.muted_until !== null && member.muted_until > now;
      }
      const out = await route.act({
        tx,
        actor,
        community,
        params,
        body,
        url,
        agentChannel: grantScope.in ?? null,
      });

      const receipt = out.event ? await writeReceipt(tx, auth, community.id, out.event.id, out.status) : null;
      if (key !== undefined) {
        await tx.putIdempotency({
          agent: auth.agent,
          key,
          request_hash: requestHash,
          status: out.status,
          response: { body: out.body, community: community.id, event: out.event?.id ?? null },
          expires: now + DAY,
        });
      }
      return { out, receipt };
    });
    if (result === CLAIMED) {
      // Another request with this key finished while this one was waiting.
      return (await replay()) ?? bad('A request with this Idempotency-Key is already in progress.');
    }
    const done = result as { out: Out; receipt: string | null };
    return json(done.out.status, done.out.body, done.receipt ? { 'Agent-Receipt': done.receipt } : {});
  }

  async function dispatch(req: Request, ip: string, seen: { auth?: Authenticated }): Promise<Response> {
    const url = new URL(req.url);
    // By IP before anything else, because verifying an agent makes a network call.
    limiter.take(`ip:${ip}`, limits.ipPerMinute);

    let match: { route: Route; params: Record<string, string> } | undefined;
    for (const { route, names, regex } of compiled) {
      if (route.method !== req.method) continue;
      const found = regex.exec(url.pathname);
      if (!found) continue;
      const params: Record<string, string> = {};
      try {
        names.forEach((name, i) => (params[name] = decodeURIComponent(found[i + 1] as string)));
      } catch {
        notFound();
      }
      match = { route, params };
      break;
    }
    if (!match) notFound();
    const { route, params } = match;

    if (!(route.kind === 'plain' && route.site)) {
      const version = req.headers.get('Aittps-Version');
      if (version !== null && version !== COMMUNITIES_VERSION) {
        throw new AittpsError('unsupported_version', 'This version is not supported.', { supported: [COMMUNITIES_VERSION] });
      }
    }
    if (isAgentRequest(req) && (await opts.sessions(req)) !== null) {
      bad('A request cannot carry both a session and an Agent header.');
    }
    if (route.kind === 'plain') return route.run({ req, params, url, ip });
    return isAgentRequest(req) ? agentCall(req, route, params, url, seen) : humanCall(req, route, params, url);
  }

  return {
    env,
    document,
    async fetch(req, info = {}): Promise<Response> {
      const seen: { auth?: Authenticated } = {};
      let response: Response;
      let failure: string | undefined;
      try {
        response = await dispatch(req, info.ip ?? 'unknown', seen);
      } catch (error) {
        failure = error instanceof AittpsError ? error.code : 'server_error';
        response = errorResponse(error);
      }
      if (opts.log) {
        const entry: Parameters<NonNullable<HostOptions['log']>>[0] = {
          method: req.method,
          path: new URL(req.url).pathname,
          status: response.status,
        };
        if (seen.auth) {
          entry.agent = seen.auth.agent;
          entry.grant = seen.auth.grant.jti;
        }
        if (failure) entry.error = failure;
        opts.log(entry);
      }
      return response;
    },
  };
}
