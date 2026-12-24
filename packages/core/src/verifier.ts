import type { AgentDocument } from './documents.ts';
import { utf8 } from './encoding.ts';
import { AittpsError } from './errors.ts';
import { grantScopes, MAX_GRANT_BYTES, verifyGrant, type GrantClaims } from './grant.ts';
import type { IssuerDirectory } from './issuers.ts';
import { peekJwtClaims } from './jwt.ts';
import {
  buildSignatureBase,
  digestMatches,
  IDENTITY_COMPONENTS,
  parseSignature,
  parseSignatureInput,
  REQUIRED_COMPONENTS,
} from './httpsig.ts';
import { MAX_JSON_BYTES } from './json.ts';
import { verifySignature, type Jwks } from './keys.ts';
import { parseAgentUri } from './net.ts';
import { requestHash } from './receipt.ts';
import type { AgentResolver } from './resolver.ts';
import { checkScope, parseScope, type Required, type Scope } from './scope.ts';

export interface NonceStore {
  /** Atomically records a nonce. Returns false if this agent has already used it. */
  insert(agent: string, nonce: string, expires: number): Promise<boolean>;
}

export interface GrantStore {
  /** The stored state of a grant this host issued, or undefined if it never issued it. */
  get(jti: string): Promise<{ status: 'active' | 'revoked' } | undefined>;
}

/**
 * What an endpoint needs, from the host's own data. `audience` is the grant `aud` this
 * resource expects (a community's address); it defaults to the verifier's origin.
 */
export interface RequiredResource extends Required {
  audience?: string;
  community?: string;
}

/** A request that proved which agent sent it, and nothing else. It carries no grant. */
export interface Identified {
  agent: string;
  document: AgentDocument;
  keyid: string;
  created: number;
  nonce: string;
  targetUri: string;
  method: string;
  body: Uint8Array;
  signatureBase: string;
  requestHash: string;
}

/** A request that passed steps 1 to 7: the agent is who it says and holds an active grant. */
export interface Authenticated {
  agent: string;
  document: AgentDocument;
  keyid: string;
  grant: GrantClaims;
  /** The raw `Agent-Scope` header. Not parsed until step 8. */
  scopeText: string;
  created: number;
  nonce: string;
  targetUri: string;
  method: string;
  body: Uint8Array;
  signatureBase: string;
  /** `sha256:` + hash of the signature base. Goes into the receipt as `req`. */
  requestHash: string;
  idempotencyKey?: string;
}

/** A request that passed step 8 as well: its scope is covered by the grant. */
export interface VerifiedAgent extends Authenticated {
  scope: Scope;
  required: RequiredResource;
  /** Which entry of the grant's `scope` array covers this request. */
  scopeIndex: number;
  /** Uses this request spends. */
  uses: number;
  /** Total uses that grant scope allows, if it is limited. */
  usesLimit?: number;
}

export interface VerifierOptions {
  /** The host's configured public origin. `Host` and `X-Forwarded-*` are never trusted. */
  origin: string;
  resolver: AgentResolver;
  nonces: NonceStore;
  grants: GrantStore;
  /** Current host keys. Retired keys never verify grants. */
  issuerKeys: Jwks;
  /** Defaults to the origin: in version 1 a host trusts only itself. */
  trustedIssuers?: readonly string[];
  /**
   * Other issuers this host accepts grants from. `allow` maps an issuer's origin to the
   * actions it may grant here. An issuer that is not listed is refused, and so is any action
   * that is not listed for it.
   */
  issuers?: { directory: IssuerDirectory; allow: Readonly<Record<string, readonly string[]>> };
  clock?: () => number;
  maxBodyBytes?: number;
}

export const MAX_AGE_SECONDS = 60;
export const MAX_AHEAD_SECONDS = 30;
export const NONCE_TTL_SECONDS = 120;

const COMPACT_JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

export interface Verifier {
  /**
   * Checks a request that carries no grant (aittps/1.1, section A1): steps 1 to 5 of section
   * 7.2. It says which agent is asking. Use it only on grant-request endpoints: it authorizes
   * nothing.
   */
  identify(req: Request): Promise<Identified>;
  /** Steps 1 to 7 of section 7.2. Changes nothing except the caches and the nonce store. */
  authenticate(req: Request): Promise<Authenticated>;
  /** Step 8, given the resource the host loaded. */
  authorize(auth: Authenticated, required: RequiredResource): VerifiedAgent;
  /**
   * For a grant from another issuer: asks again whether it is still active. A host calls this
   * just before it acts. It does nothing for the host's own grants, which the host rechecks in
   * its own store.
   */
  recheck(auth: Authenticated): Promise<void>;
  /** Steps 1 to 8. `load` finds the resource and says what the endpoint needs. */
  verify(req: Request, load: (req: Request) => Promise<RequiredResource>): Promise<VerifiedAgent>;
}

export function createVerifier(opts: VerifierOptions): Verifier {
  if (new URL(opts.origin).origin !== opts.origin) throw new Error('Verifier origin must be a bare origin.');
  const clock = opts.clock ?? ((): number => Math.floor(Date.now() / 1000));
  const trustedIssuers = opts.trustedIssuers ?? [opts.origin];
  const maxBody = opts.maxBodyBytes ?? MAX_JSON_BYTES;

  const single = (req: Request, name: string, repeatedMark: string): string => {
    const value = req.headers.get(name);
    if (value === null || value === '') bad(`Missing ${name} header.`);
    if (value.includes(repeatedMark)) bad(`Repeated ${name} header.`);
    return value;
  };

  async function identify(req: Request): Promise<Identified> {
    // A request with a grant is a different kind of request. Mixing the two is refused, so a
    // signature made for one can never be read as the other.
    if (req.headers.has('On-Behalf-Of') || req.headers.has('Agent-Scope')) {
      bad('This endpoint takes a request with no grant.');
    }
    return checkSender(req, IDENTITY_COMPONENTS);
  }

  async function authenticate(req: Request): Promise<Authenticated> {
    // Step 1: headers present, single and well formed; request within size limits.
    const grantJwt = single(req, 'On-Behalf-Of', ',');
    const scopeText = single(req, 'Agent-Scope', ',');
    if (grantJwt.length >= MAX_GRANT_BYTES || !COMPACT_JWT.test(grantJwt)) bad('On-Behalf-Of is not a valid grant.');
    const sender = await checkSender(req, REQUIRED_COMPONENTS);
    const now = clock();

    // Which issuer the grant names decides whose keys check it. This is read before the
    // signature is checked and trusted for nothing else.
    const named = peekJwtClaims(grantJwt)?.iss;
    let grant: GrantClaims;
    if (typeof named === 'string' && named !== opts.origin && opts.issuers && Object.hasOwn(opts.issuers.allow, named)) {
      grant = await verifyForeignGrant(grantJwt, named, now, sender.agent);
    } else {
      // Step 6: the grant's header, signature, issuer, agent and dates.
      grant = await verifyGrant(grantJwt, opts.issuerKeys, { now, trustedIssuers, agent: sender.agent });

      // Step 7: the stored grant exists and is active.
      const stored = await opts.grants.get(grant.jti);
      if (!stored || stored.status !== 'active') throw new AittpsError('revoked', 'This grant is no longer active.');
    }

    const idempotencyKey = req.headers.get('Idempotency-Key');
    const auth: Authenticated = { ...sender, grant, scopeText };
    if (idempotencyKey !== null) auth.idempotencyKey = idempotencyKey;
    return auth;
  }

  /** Steps 6 and 7 for a grant another issuer signed. */
  async function verifyForeignGrant(jwt: string, issuer: string, now: number, agent: string): Promise<GrantClaims> {
    const directory = (opts.issuers as NonNullable<VerifierOptions['issuers']>).directory;
    const check = async (refresh: boolean): Promise<GrantClaims> =>
      verifyGrant(jwt, await directory.keys(issuer, refresh), { now, trustedIssuers: [issuer], agent });
    let grant: GrantClaims;
    try {
      grant = await check(false);
    } catch (error) {
      if (!(error instanceof AittpsError) || error.code !== 'invalid_grant') throw error;
      // The issuer may have rotated its key since its document was cached.
      grant = await check(true);
    }
    // A grant that belongs to a community only means something on the host that holds it.
    if (grant.principal === 'community' || grant.community !== undefined) {
      throw new AittpsError('invalid_grant', 'A community grant cannot be used on another host.');
    }
    if ((await directory.status(issuer, grant.jti)) !== 'active') {
      throw new AittpsError('revoked', 'This grant is no longer active.');
    }
    return grant;
  }

  /** Steps 1 to 5: well formed, fresh, signed by the agent's published key, not a replay. */
  async function checkSender(req: Request, required: readonly string[]): Promise<Identified> {
    const agent = single(req, 'Agent', ', ');
    const signatureHeader = single(req, 'Signature', ',');
    const inputHeader = single(req, 'Signature-Input', ',');
    try {
      parseAgentUri(agent);
    } catch {
      bad('Agent header is not a valid Agent URI.');
    }
    const input = parseSignatureInput(inputHeader);
    const signature = parseSignature(signatureHeader);
    const declared = req.headers.get('Content-Length');
    if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > maxBody)) bad('Request body is too large.');
    const body = new Uint8Array(await req.clone().arrayBuffer());
    if (body.length > maxBody) bad('Request body is too large.');
    const digestHeader = req.headers.get('Content-Digest');
    const idempotencyKey = req.headers.get('Idempotency-Key');
    if (idempotencyKey !== null && !/^[A-Za-z0-9._~-]{1,128}$/.test(idempotencyKey)) bad('Idempotency-Key is not valid.');

    // Step 2: freshness.
    const now = clock();
    if (now - input.created > MAX_AGE_SECONDS || input.created - now > MAX_AHEAD_SECONDS) {
      throw new AittpsError('stale_request', 'Request is too old or too far in the future.');
    }

    // Step 3: agent document and key.
    const { document, key } = await opts.resolver.resolve(agent, input.keyid);

    // Step 4: coverage, digest, signature.
    const unsigned = (message: string): never => {
      throw new AittpsError('invalid_signature', message);
    };
    for (const component of required) {
      if (!input.components.includes(component)) unsigned(`Signature does not cover ${component}.`);
    }
    if (body.length > 0 && digestHeader === null) unsigned('A request with a body needs Content-Digest.');
    if (digestHeader !== null) {
      if (!input.components.includes('content-digest')) unsigned('Signature does not cover content-digest.');
      if (!(await digestMatches(digestHeader, body))) unsigned('Body does not match Content-Digest.');
    }
    if (idempotencyKey !== null && !input.components.includes('idempotency-key')) {
      unsigned('Signature does not cover idempotency-key.');
    }
    const url = new URL(req.url);
    const targetUri = opts.origin + url.pathname + url.search;
    const signatureBase = buildSignatureBase({
      method: req.method,
      targetUri,
      header: (name) => req.headers.get(name),
      components: input.components,
      params: input.params,
    });
    if (!(await verifySignature(key, utf8(signatureBase), signature))) unsigned('Signature is not valid.');

    // Step 5: replay. After the signature check, so an attacker can't fill the nonce store.
    if (!(await opts.nonces.insert(agent, input.nonce, now + NONCE_TTL_SECONDS))) {
      throw new AittpsError('replayed', 'This request has already been received.');
    }

    return {
      agent,
      document,
      keyid: input.keyid,
      created: input.created,
      nonce: input.nonce,
      targetUri,
      method: req.method.toUpperCase(),
      body,
      signatureBase,
      requestHash: await requestHash(signatureBase),
    };
  }

  function authorize(auth: Authenticated, required: RequiredResource): VerifiedAgent {
    // Step 8. The grant must be for this resource before its scope is looked at.
    if (auth.grant.aud !== (required.audience ?? opts.origin)) {
      throw new AittpsError('invalid_grant', 'Grant was issued for a different audience.');
    }
    if (required.community !== undefined && auth.grant.community !== required.community) {
      throw new AittpsError('invalid_grant', 'Grant was issued for a different community.');
    }
    if (auth.grant.iss !== opts.origin) {
      const allowed = opts.issuers?.allow[auth.grant.iss] ?? [];
      if (!allowed.includes(required.action)) {
        throw new AittpsError('insufficient_scope', `This issuer cannot grant ${required.action} here.`, { required: required.action });
      }
    }
    const scope = parseScope(auth.scopeText);
    const scopes = grantScopes(auth.grant);
    const { index, uses } = checkScope(scope, scopes, required, clock());
    const verified: VerifiedAgent = { ...auth, scope, required, scopeIndex: index, uses };
    const limit = (scopes[index] as Scope).uses;
    if (limit !== undefined) verified.usesLimit = limit;
    return verified;
  }

  return {
    identify,
    authenticate,
    authorize,
    async recheck(auth): Promise<void> {
      if (auth.grant.iss === opts.origin || !opts.issuers) return;
      if ((await opts.issuers.directory.status(auth.grant.iss, auth.grant.jti)) !== 'active') {
        throw new AittpsError('revoked', 'This grant is no longer active.');
      }
    },
    async verify(req, load): Promise<VerifiedAgent> {
      const auth = await authenticate(req);
      return authorize(auth, await load(req));
    },
  };
}

/** In-memory nonce store for tests and single-process hosts. */
export function createMemoryNonceStore(clock: () => number = () => Math.floor(Date.now() / 1000)): NonceStore {
  const seen = new Map<string, number>();
  let inserts = 0;
  return {
    async insert(agent, nonce, expires): Promise<boolean> {
      const now = clock();
      if (++inserts % 256 === 0) {
        for (const [key, until] of seen) if (until <= now) seen.delete(key);
      }
      const key = `${agent}\n${nonce}`;
      const until = seen.get(key);
      if (until !== undefined && until > now) return false;
      seen.set(key, expires);
      return true;
    },
  };
}

/** In-memory grant store for tests. */
export function createMemoryGrantStore(): GrantStore & {
  set(jti: string, status: 'active' | 'revoked'): void;
} {
  const grants = new Map<string, 'active' | 'revoked'>();
  return {
    async get(jti) {
      const status = grants.get(jti);
      return status ? { status } : undefined;
    },
    set(jti, status) {
      grants.set(jti, status);
    },
  };
}
