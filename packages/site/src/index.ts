import {
  AittpsError,
  createAgentResolver,
  createIssuerDirectory,
  createVerifier,
  httpIssuerFetcher,
  isActionName,
  issueGrant,
  issueReceipt,
  MAX_GRANT_LIFETIME,
  newId,
  parseActionName,
  parseAgentUri,
  parseScope,
  randomToken,
  type AgentResolver,
  type GrantClaims,
  type HostDocument,
  type IssuerDirectory,
  type Jwk,
  type ReceiptClaims,
  type Required,
  type Scope,
  type SigningKey,
} from '@aittpsprotocol/core';

/** A grant this site issued, as the site stores it. */
export interface SiteGrant {
  jti: string;
  /** The site's own ID for the person who gave the permission. Never sent to the agent. */
  account: string;
  agent: string;
  agentName: string;
  operator: string;
  scope: string[];
  iat: number;
  exp: number;
  status: 'active' | 'revoked';
}

/** A receipt this site issued. */
export interface SiteReceipt {
  jti: string;
  grant: string;
  agent: string;
  action: string;
  target: string;
  status: number;
  iat: number;
  jwt: string;
}

/**
 * Where a site keeps its grants. The default keeps them in memory, which is lost on restart and
 * is wrong for more than one server. Back it with your own database for real use.
 */
export interface SiteStore {
  createGrant(grant: SiteGrant): Promise<void>;
  grant(jti: string): Promise<SiteGrant | undefined>;
  grantsFor(account: string): Promise<SiteGrant[]>;
  /** Sets a grant to revoked. */
  revoke(jti: string): Promise<void>;
  /**
   * In one atomic step: counts `uses` against entry `scopeIndex` of a grant, unless that would
   * pass `limit`. Returns false, and counts nothing, if it would. With no `limit`, counts nothing
   * and returns true.
   */
  spend(jti: string, scopeIndex: number, uses: number, limit: number | undefined): Promise<boolean>;
  /** Gives back uses that were counted for an action that then failed. */
  refund(jti: string, scopeIndex: number, uses: number): Promise<void>;
  /** Remembers a nonce until `expires`. Returns false if it was already there. Atomic. */
  nonce(agent: string, nonce: string, expires: number): Promise<boolean>;
  saveReceipt(receipt: SiteReceipt): Promise<void>;
  receipts(grant: string): Promise<SiteReceipt[]>;
}

export function createMemorySiteStore(clock: () => number = () => Math.floor(Date.now() / 1000)): SiteStore {
  const grants = new Map<string, SiteGrant>();
  const spent = new Map<string, number>();
  const nonces = new Map<string, number>();
  const receipts: SiteReceipt[] = [];
  let inserts = 0;
  return {
    async createGrant(grant) {
      if (grants.has(grant.jti)) throw new Error('Grant already exists.');
      grants.set(grant.jti, { ...grant, scope: [...grant.scope] });
    },
    async grant(jti) {
      const found = grants.get(jti);
      return found ? { ...found, scope: [...found.scope] } : undefined;
    },
    async grantsFor(account) {
      return [...grants.values()].filter((g) => g.account === account).map((g) => ({ ...g, scope: [...g.scope] }));
    },
    async revoke(jti) {
      const found = grants.get(jti);
      if (found) found.status = 'revoked';
    },
    async spend(jti, scopeIndex, uses, limit) {
      if (limit === undefined) return true;
      const key = `${jti}\n${scopeIndex}`;
      const used = spent.get(key) ?? 0;
      if (used + uses > limit) return false;
      spent.set(key, used + uses);
      return true;
    },
    async refund(jti, scopeIndex, uses) {
      const key = `${jti}\n${scopeIndex}`;
      spent.set(key, Math.max(0, (spent.get(key) ?? 0) - uses));
    },
    async nonce(agent, nonce, expires) {
      const now = clock();
      if (++inserts % 256 === 0) for (const [k, until] of nonces) if (until <= now) nonces.delete(k);
      const key = `${agent}\n${nonce}`;
      const until = nonces.get(key);
      if (until !== undefined && until > now) return false;
      nonces.set(key, expires);
      return true;
    },
    async saveReceipt(receipt) {
      receipts.push({ ...receipt });
    },
    async receipts(grant) {
      return receipts.filter((r) => r.grant === grant).map((r) => ({ ...r }));
    },
  };
}

/** What a person is shown before they decide. It comes from the document the site fetched. */
export interface AgentPreview {
  agent: string;
  /** The domain of the Agent URI. Show it beside the name: the name is the agent's own claim. */
  domain: string;
  name: string;
  description?: string;
  operator: { name: string; contact: string; url?: string };
  requests: string[];
}

/** An agent whose request passed every check. */
export interface Permit {
  /** The Agent URI. */
  agent: string;
  name: string;
  operator: string;
  /** The grant's ID. Log this, never the grant itself. */
  grant: string;
  /** Who issued the grant: this site's origin, or another issuer the site accepts. */
  issuer: string;
  /**
   * For a grant this site issued: the site's own ID for the person who gave it. Undefined for a
   * grant from another issuer, where `subject` is that issuer's ID for the person on this site.
   */
  account?: string;
  subject: string;
  /** What this request was allowed to do. */
  scope: Scope;
  /** The parsed JSON body, or undefined if there was none. */
  body: unknown;
}

export interface SiteOptions {
  /** The site's public origin, such as `https://shop.example`. Never taken from a request. */
  origin: string;
  /** The site's signing key and its public half. Signs grants and receipts. */
  key: SigningKey;
  jwk: Jwk;
  /** Keys that only verify old receipts. */
  retiredKeys?: Jwk[];
  /** Where to reach the site about abuse. */
  contact: string;
  /**
   * The actions agents can be granted here, each with a sentence a person can read. A site's own
   * actions are named `your.domain:noun.verb`, such as `shop.example:order.cancel`.
   */
  actions: Record<string, string>;
  /** The routes agents can call, for the host document. */
  endpoints?: { method: string; path: string; action: string | null }[];
  /** Fetches agent documents. Use `nodeResolver()` from the `/node` entry on Node. */
  resolver: AgentResolver;
  store?: SiteStore;
  /**
   * Other issuers whose grants this site accepts, and the actions each may grant here. A person
   * gives permission on the issuer; this site checks with the issuer before every use.
   */
  issuers?: Record<string, string[]>;
  /** Replaceable for tests. */
  issuerDirectory?: IssuerDirectory;
  /** Requests one agent may make per minute. Default 120. */
  agentPerMinute?: number;
  clock?: () => number;
}

export interface Site {
  /** The host document, served at `/.well-known/aittps`. */
  document(): HostDocument;
  /** Answers `GET /.well-known/aittps`. Returns undefined for any other request. */
  handle(req: Request): Response | undefined;
  /** Fetches an agent's document, for the screen where a person decides. Grants nothing. */
  preview(agent: string): Promise<AgentPreview>;
  /**
   * Issues a grant. Call it only for a signed-in person who has just said yes. `grant` is shown
   * once to whoever sets the agent up and is not stored.
   */
  grant(input: { account: string; agent: string; scope: string[]; expiresIn?: number; exp?: number; principal?: 'human' | 'organization' }): Promise<{ jti: string; grant: string; exp: number; agent: AgentPreview }>;
  /** A person's own active grants. */
  grants(account: string): Promise<SiteGrant[]>;
  /** Takes a grant back. With `account`, only that person's own grant. Returns false if there was nothing to revoke. */
  revoke(jti: string, account?: string): Promise<boolean>;
  /**
   * Runs one agent request. Checks the signature, the grant and the scope against `needs`,
   * counts the use, calls `act`, and adds a signed receipt to a successful change. Anything that
   * fails a check never reaches `act` and gets the protocol's error response.
   */
  act(req: Request, needs: Required, act: (permit: Permit) => Promise<Response> | Response): Promise<Response>;
  /** The same checks as `act`, for a read that needs no receipt. Throws `AittpsError` on failure. */
  check(req: Request, needs: Required): Promise<Permit>;
  /** Turns an error from `check` into the protocol's error response. */
  error(error: unknown): Response;
  receipts(jti: string): Promise<SiteReceipt[]>;
}

const ERROR_MEDIA_TYPE = 'application/aittps-error+json';
const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } });

function errorResponse(error: unknown): Response {
  if (!(error instanceof AittpsError)) {
    return json(500, { error: 'server_error', message: 'Something went wrong.' }, { 'Content-Type': ERROR_MEDIA_TYPE });
  }
  const body: Record<string, unknown> = { error: error.code, message: error.message };
  if (error.details.required !== undefined) body.required = error.details.required;
  const headers: Record<string, string> = { 'Content-Type': ERROR_MEDIA_TYPE };
  if (error.status === 401) headers['WWW-Authenticate'] = `aittps error="${error.code}"`;
  if (error.code === 'insufficient_scope') headers['WWW-Authenticate'] = `aittps error="insufficient_scope", action="${error.details.action ?? ''}"`;
  if (error.code === 'rate_limited') headers['Retry-After'] = String(error.details.retryAfter ?? 60);
  return json(error.status, body, headers);
}

const bad = (message: string): never => {
  throw new AittpsError('invalid_request', message);
};

export function createSite(opts: SiteOptions): Site {
  if (new URL(opts.origin).origin !== opts.origin) throw new Error('origin must be a bare origin, such as https://shop.example.');
  const clock = opts.clock ?? ((): number => Math.floor(Date.now() / 1000));
  const store = opts.store ?? createMemorySiteStore(clock);
  const perMinute = opts.agentPerMinute ?? 120;

  const actions = Object.entries(opts.actions);
  if (actions.length === 0 || actions.length > 256) throw new Error('A site needs 1 to 256 actions.');
  for (const [name, description] of actions) {
    // A plain `noun.verb` name belongs to an aittps layer. A site's own actions carry its domain.
    if (!isActionName(name) || parseActionName(name).namespace === null) {
      throw new Error(`"${name}" is not a valid action for a site. Name it like shop.example:order.cancel.`);
    }
    if (typeof description !== 'string' || description.length === 0 || description.length > 200) {
      throw new Error(`The action ${name} needs a description of 1 to 200 characters.`);
    }
  }
  const known = new Set(actions.map(([name]) => name));
  const issuers = opts.issuers ?? {};
  for (const [issuer, allowed] of Object.entries(issuers)) {
    const url = new URL(issuer);
    if (url.origin !== issuer || url.protocol !== 'https:' || issuer === opts.origin) throw new Error(`"${issuer}" is not another site's https origin.`);
    for (const action of allowed) if (!known.has(action)) throw new Error(`The issuer ${issuer} is allowed ${action}, which is not one of this site's actions.`);
  }
  for (const endpoint of opts.endpoints ?? []) {
    if (endpoint.action !== null && !known.has(endpoint.action)) throw new Error(`An endpoint needs ${endpoint.action}, which is not one of this site's actions.`);
  }

  const hasIssuers = Object.keys(issuers).length > 0;
  const verifier = createVerifier({
    origin: opts.origin,
    resolver: opts.resolver,
    nonces: { insert: (agent, nonce, expires) => store.nonce(agent, nonce, expires) },
    grants: { get: async (jti) => store.grant(jti) },
    issuerKeys: { keys: [opts.jwk] },
    clock,
    ...(hasIssuers
      ? { issuers: { allow: issuers, directory: opts.issuerDirectory ?? createIssuerDirectory({ fetch: httpIssuerFetcher(), clock }) } }
      : {}),
  });

  // One fixed window per agent, held in memory.
  const windows = new Map<string, { start: number; count: number }>();
  function rateLimit(agent: string): void {
    const now = clock();
    if (windows.size > 10_000) for (const [k, w] of windows) if (now - w.start >= 60) windows.delete(k);
    let window = windows.get(agent);
    if (!window || now - window.start >= 60) {
      window = { start: now, count: 0 };
      windows.set(agent, window);
    }
    if (++window.count > perMinute) {
      throw new AittpsError('rate_limited', 'Too many requests. Try again shortly.', { retryAfter: Math.max(1, window.start + 60 - now) });
    }
  }

  const document = (): HostDocument => ({
    version: 'aittps/1',
    issuer: opts.origin,
    protocols: [],
    contact: opts.contact,
    keys: { keys: [opts.jwk] },
    retired_keys: { keys: opts.retiredKeys ?? [] },
    trusted_issuers: [opts.origin, ...Object.keys(issuers)],
    endpoints: (opts.endpoints ?? []).map((e) => ({ method: e.method, path: e.path, action: e.action })),
    actions: actions.map(([name, description]) => ({ name, description })),
  });

  async function preview(agent: string): Promise<AgentPreview> {
    if (typeof agent !== 'string') bad('agent must be an Agent URI.');
    let uri: URL;
    try {
      uri = parseAgentUri(agent);
    } catch {
      return bad('agent must be an Agent URI.');
    }
    const doc = await opts.resolver.document(agent);
    const out: AgentPreview = { agent: doc.id, domain: uri.hostname, name: doc.name, operator: { ...doc.operator }, requests: doc.requests ?? [] };
    if (doc.description !== undefined) out.description = doc.description;
    return out;
  }

  /** Steps 1 to 9, up to the point where the site acts. */
  async function admit(req: Request, needs: Required): Promise<{ permit: Permit; undo: () => Promise<void>; receipt: (status: number) => Promise<string> }> {
    if (!known.has(needs.action)) throw new Error(`${needs.action} is not one of this site's actions.`);
    const verified = await verifier.verify(req, async () => needs);
    rateLimit(verified.agent);

    const own = verified.grant.iss === opts.origin;
    let account: string | undefined;
    if (own) {
      // Recheck just before acting: a grant revoked a moment ago stops here.
      const stored = await store.grant(verified.grant.jti);
      if (!stored || stored.status !== 'active') throw new AittpsError('revoked', 'This grant is no longer active.');
      account = stored.account;
    } else {
      await verifier.recheck(verified);
    }
    if (!(await store.spend(verified.grant.jti, verified.scopeIndex, verified.uses, verified.usesLimit))) {
      throw new AittpsError('uses_exhausted', 'This grant has no uses left for this action.');
    }

    let body: unknown;
    if (verified.body.length > 0) {
      try {
        body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(verified.body));
      } catch {
        await store.refund(verified.grant.jti, verified.scopeIndex, verified.uses);
        bad('Request body must be JSON.');
      }
    }
    const permit: Permit = {
      agent: verified.agent,
      name: verified.document.name,
      operator: verified.document.operator.name,
      grant: verified.grant.jti,
      issuer: verified.grant.iss,
      subject: verified.grant.sub,
      scope: verified.scope,
      body,
    };
    if (account !== undefined) permit.account = account;
    return {
      permit,
      undo: () => store.refund(verified.grant.jti, verified.scopeIndex, verified.uses),
      receipt: async (status) => {
        const now = clock();
        const claims: ReceiptClaims = {
          iss: opts.origin,
          iat: now,
          jti: newId('rcp', now * 1000),
          agent: verified.agent,
          grant: verified.grant.jti,
          action: verified.scopeText,
          target: verified.targetUri,
          status,
          req: verified.requestHash,
        };
        const jwt = await issueReceipt(claims, opts.key);
        await store.saveReceipt({ jti: claims.jti, grant: claims.grant, agent: claims.agent, action: claims.action, target: claims.target, status, iat: now, jwt });
        return jwt;
      },
    };
  }

  return {
    document,
    handle(req) {
      const url = new URL(req.url);
      if (url.pathname !== '/.well-known/aittps') return undefined;
      if (req.method !== 'GET' && req.method !== 'HEAD') return json(405, { error: 'invalid_request', message: 'Use GET.' }, { Allow: 'GET, HEAD' });
      return json(200, document(), { 'Cache-Control': 'public, max-age=300', 'Access-Control-Allow-Origin': '*' });
    },
    preview,

    async grant(input) {
      if (typeof input.account !== 'string' || input.account === '') throw new Error('A grant needs the account of the person giving it.');
      const shown = await preview(input.agent);
      if (!Array.isArray(input.scope) || input.scope.length < 1 || input.scope.length > 32) bad('A grant needs 1 to 32 scopes.');
      const scope: string[] = [];
      for (const entry of input.scope) {
        if (typeof entry !== 'string') bad('Scope is not valid.');
        const parsed = parseScope(entry);
        if (!known.has(parsed.action)) bad(`${parsed.action} is not an action this site offers.`);
        if (scope.includes(entry)) bad('A scope is listed twice.');
        scope.push(entry);
      }
      const now = clock();
      const exp = input.exp ?? now + (input.expiresIn ?? 30 * 24 * 60 * 60);
      if (!Number.isSafeInteger(exp) || exp <= now) bad('The end date must be in the future.');
      if (exp - now > MAX_GRANT_LIFETIME) bad('A grant can last at most 90 days.');
      const claims: GrantClaims = {
        iss: opts.origin,
        // A new random value for every grant. The site's own ID for the person is never sent.
        sub: 'pri_' + randomToken(),
        aud: opts.origin,
        agent: shown.agent,
        scope,
        iat: now,
        exp,
        jti: newId('grt', now * 1000),
        principal: input.principal ?? 'human',
      };
      const jwt = await issueGrant(claims, opts.key);
      await store.createGrant({
        jti: claims.jti,
        account: input.account,
        agent: shown.agent,
        agentName: shown.name,
        operator: shown.operator.name,
        scope,
        iat: now,
        exp,
        status: 'active',
      });
      return { jti: claims.jti, grant: jwt, exp, agent: shown };
    },

    async grants(account) {
      const now = clock();
      return (await store.grantsFor(account)).filter((g) => g.status === 'active' && g.exp > now);
    },

    async revoke(jti, account) {
      const found = await store.grant(jti);
      // Someone else's grant looks like it does not exist.
      if (!found || found.status !== 'active' || (account !== undefined && found.account !== account)) return false;
      await store.revoke(jti);
      return true;
    },

    async act(req, needs, act) {
      let admitted: Awaited<ReturnType<typeof admit>>;
      try {
        admitted = await admit(req, needs);
      } catch (error) {
        if (!(error instanceof AittpsError)) throw error;
        return errorResponse(error);
      }
      let response: Response;
      try {
        response = await act(admitted.permit);
      } catch (error) {
        // The site did not act, so the use is given back.
        await admitted.undo();
        if (error instanceof AittpsError) return errorResponse(error);
        throw error;
      }
      if (!response.ok) {
        await admitted.undo();
        return response;
      }
      // Every successful request that changes something carries a receipt.
      if (req.method === 'GET' || req.method === 'HEAD') return response;
      const headers = new Headers(response.headers);
      headers.set('Agent-Receipt', await admitted.receipt(response.status));
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    },

    async check(req, needs) {
      return (await admit(req, needs)).permit;
    },
    error: errorResponse,
    receipts: (jti) => store.receipts(jti),
  };
}
