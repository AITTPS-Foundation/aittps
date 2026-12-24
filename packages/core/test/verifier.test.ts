import { beforeEach, describe, expect, it } from 'vitest';
import {
  b64url,
  base64,
  buildSignatureBase,
  contentDigest,
  createAgentResolver,
  createMemoryGrantStore,
  createMemoryNonceStore,
  createVerifier,
  generateSigningKey,
  issueGrant,
  serializeSignatureParams,
  signRequest,
  utf8,
  type AgentDocument,
  type GrantClaims,
  type Jwk,
  type RequiredResource,
  type SigningKey,
  type Verifier,
} from '../src/index.ts';
import { createNodeFetcher } from '../src/node/fetcher.ts';
import { vectorKey, vectors } from './helpers.ts';

const r = vectors.signed_request;
const ORIGIN = 'https://host.example';
const MODBOT = 'https://agents.example/modbot/7f3a';
const COMMUNITY = vectors.genesis.community_id;
const baseClaims = vectors.grant.claims as unknown as GrantClaims;

const agentDoc = (id: string, keys: Jwk[]): string =>
  JSON.stringify({
    version: 'aittps/1',
    id,
    name: 'ModBot',
    operator: { name: 'Example Labs', contact: 'security@agents.example' },
    keys: { keys },
  } satisfies AgentDocument);

let now: number;
let docs: Map<string, string>;
let grants: ReturnType<typeof createMemoryGrantStore>;
let verifier: Verifier;

const required: RequiredResource = {
  action: 'post.hide',
  in: 'general',
  audience: 'https://host.example/c/demo',
  community: COMMUNITY,
};
const load = async (): Promise<RequiredResource> => required;
const verify = (req: Request): ReturnType<Verifier['verify']> => verifier.verify(req, load);

function vectorRequest(change: { url?: string; body?: string; headers?: Record<string, string> } = {}): Request {
  return new Request(change.url ?? r.url, {
    method: r.method,
    body: change.body ?? r.body,
    headers: { ...r.headers, ...change.headers },
  });
}

/** A fresh, correctly signed request from ModBot at the current test clock. */
async function signed(opts: { grant?: string; scope?: string; key?: SigningKey; agent?: string } = {}): Promise<Request> {
  return signRequest(
    new Request(r.url, { method: 'POST', body: r.body, headers: { 'Content-Type': 'application/json' } }),
    {
      agent: opts.agent ?? MODBOT,
      grant: opts.grant ?? vectors.grant.jwt,
      scope: opts.scope ?? 'post.hide;in=general;uses=1',
      key: opts.key ?? (await vectorKey('agent')).key,
      now,
    },
  );
}

beforeEach(() => {
  now = vectors.clock_now;
  docs = new Map([[MODBOT, agentDoc(MODBOT, [vectors.keys.agent.public_jwk])]]);
  grants = createMemoryGrantStore();
  grants.set('grt_test1', 'active');
  const clock = (): number => now;
  verifier = createVerifier({
    origin: ORIGIN,
    clock,
    nonces: createMemoryNonceStore(clock),
    grants,
    issuerKeys: { keys: [vectors.keys.host.public_jwk] },
    resolver: createAgentResolver({
      clock,
      fetch: async (uri) => {
        const body = docs.get(uri);
        if (body === undefined) throw new Error('not found');
        return { body };
      },
    }),
  });
});

describe('verifier: the vector request', () => {
  it('verifies with the clock at clock_now', async () => {
    const v = await verify(vectorRequest());
    expect(v.agent).toBe(MODBOT);
    expect(v.grant.jti).toBe('grt_test1');
    expect(v.signatureBase).toBe(r.signature_base);
    expect(v.requestHash).toBe(vectors.receipt.claims.req);
    expect(v).toMatchObject({ scopeIndex: 1, uses: 1, usesLimit: 100 });
    expect(new TextDecoder().decode(v.body)).toBe(r.body);
  });

  it('ignores the Host the request arrived on and uses the configured origin', async () => {
    const internal = r.url.replace('https://host.example', 'http://10.0.0.5:8080');
    await expect(verify(vectorRequest({ url: internal, headers: { 'X-Forwarded-Host': 'evil.example' } }))).resolves.toBeTruthy();
  });
});

describe('verifier: one byte changed', () => {
  it('body', async () => {
    await expect(verify(vectorRequest({ body: '{"reason":"spaM"}' }))).rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('URL', async () => {
    const url = r.url.replace('TESTP', 'TESTQ');
    await expect(verify(vectorRequest({ url }))).rejects.toMatchObject({ code: 'invalid_signature' });
    await expect(verify(vectorRequest({ url: r.url + '?x=1' }))).rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('scope', async () => {
    await expect(verify(vectorRequest({ headers: { 'Agent-Scope': 'post.hide;in=general;uses=2' } })))
      .rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('grant', async () => {
    const jwt = vectors.grant.jwt;
    const changed = jwt.slice(0, 200) + (jwt[200] === 'A' ? 'B' : 'A') + jwt.slice(201);
    await expect(verify(vectorRequest({ headers: { 'On-Behalf-Of': changed } })))
      .rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('signature', async () => {
    const sig = r.headers['Signature'] as string;
    const changed = sig.replace('aittps=:e', 'aittps=:f');
    await expect(verify(vectorRequest({ headers: { Signature: changed } }))).rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('a failed attempt does not use up the nonce', async () => {
    await expect(verify(vectorRequest({ body: '{}' }))).rejects.toMatchObject({ code: 'invalid_signature' });
    await expect(verify(vectorRequest())).resolves.toBeTruthy();
  });
});

describe('verifier: identity', () => {
  it('a different agent using the grant is refused', async () => {
    const other = await generateSigningKey('other-1');
    const uri = 'https://agents.example/other';
    docs.set(uri, agentDoc(uri, [other.jwk]));
    await expect(verify(await signed({ agent: uri, key: other.key }))).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('a different key claiming to be the agent is refused', async () => {
    const thief = await generateSigningKey('agent-2026-1');
    await expect(verify(await signed({ key: thief.key }))).rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('an unknown kid is refused', async () => {
    const unknown = await generateSigningKey('agent-2099-1');
    await expect(verify(await signed({ key: unknown.key }))).rejects.toMatchObject({ code: 'invalid_identity' });
  });
  it('an agent with no document is refused', async () => {
    const other = await generateSigningKey('other-1');
    await expect(verify(await signed({ agent: 'https://agents.example/missing', key: other.key })))
      .rejects.toMatchObject({ code: 'invalid_identity' });
  });
  it('a rotated key is picked up by one refetch', async () => {
    await verify(await signed());
    const next = await generateSigningKey('agent-2027-1');
    docs.set(MODBOT, agentDoc(MODBOT, [vectors.keys.agent.public_jwk, next.jwk]));
    await expect(verify(await signed({ key: next.key }))).resolves.toBeTruthy();
  });
});

describe('verifier: replay and freshness', () => {
  it('a replay is refused', async () => {
    await verify(vectorRequest());
    await expect(verify(vectorRequest())).rejects.toMatchObject({ code: 'replayed' });
  });
  it('60 seconds old is accepted, 61 is refused', async () => {
    now = 1798106520 + 60;
    await expect(verify(vectorRequest())).resolves.toBeTruthy();
    now = 1798106520 + 61;
    await expect(verify(vectorRequest())).rejects.toMatchObject({ code: 'stale_request' });
  });
  it('30 seconds ahead is accepted, 31 is refused', async () => {
    now = 1798106520 - 30;
    await expect(verify(vectorRequest())).resolves.toBeTruthy();
    now = 1798106520 - 31;
    await expect(verify(vectorRequest())).rejects.toMatchObject({ code: 'stale_request' });
  });
});

describe('verifier: grant', () => {
  const issue = async (claims: Partial<GrantClaims>): Promise<string> =>
    issueGrant({ ...baseClaims, ...claims }, (await vectorKey('host')).key);

  it('an expired grant is refused', async () => {
    now = baseClaims.exp;
    await expect(verify(await signed())).rejects.toMatchObject({ code: 'expired' });
  });
  it('a revoked grant is refused', async () => {
    grants.set('grt_test1', 'revoked');
    await expect(verify(await signed())).rejects.toMatchObject({ code: 'revoked' });
  });
  it('a validly signed grant the host has no record of is refused', async () => {
    await expect(verify(await signed({ grant: await issue({ jti: 'grt_unknown' }) }))).rejects.toMatchObject({ code: 'revoked' });
  });
  it('alg none is refused', async () => {
    const [, payload] = vectors.grant.jwt.split('.');
    const header = b64url(utf8(JSON.stringify({ alg: 'none', kid: 'host-2026-1', typ: 'aittps-grant+jwt' })));
    await expect(verify(await signed({ grant: `${header}.${payload}.` }))).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('a grant signed by the agent itself is refused', async () => {
    const forged = await issueGrant({ ...baseClaims, scope: ['member.remove'] }, { ...(await vectorKey('agent')).key, kid: 'host-2026-1' });
    await expect(verify(await signed({ grant: forged }))).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('a grant for another audience or community is refused', async () => {
    grants.set('grt_other', 'active');
    const aud = await issue({ jti: 'grt_other', aud: 'https://host.example/c/other' });
    await expect(verify(await signed({ grant: aud }))).rejects.toMatchObject({ code: 'invalid_grant' });
    const community = await issue({ jti: 'grt_other', community: 'aittps:c:' + 'a'.repeat(52) });
    await expect(verify(await signed({ grant: community }))).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('a receipt is not accepted as a grant', async () => {
    await expect(verify(await signed({ grant: vectors.receipt.jwt }))).rejects.toMatchObject({ code: 'invalid_grant' });
  });
});

describe('verifier: scope', () => {
  it('another channel is insufficient_scope', async () => {
    await expect(verify(await signed({ scope: 'post.hide;in=memes' }))).rejects.toMatchObject({
      code: 'insufficient_scope',
      status: 403,
    });
  });
  it('an action that was never granted is insufficient_scope', async () => {
    await expect(verify(await signed({ scope: 'member.remove' }))).rejects.toMatchObject({ code: 'insufficient_scope' });
  });
  it('a malformed scope is invalid_scope', async () => {
    await expect(verify(await signed({ scope: 'post.hide;in=general;foo=1' }))).rejects.toMatchObject({ code: 'invalid_scope' });
  });
});

describe('verifier: malformed requests', () => {
  for (const name of ['Agent', 'On-Behalf-Of', 'Agent-Scope', 'Signature', 'Signature-Input']) {
    it(`a repeated ${name} header is refused`, async () => {
      const req = vectorRequest();
      const headers = new Headers(req.headers);
      headers.append(name, r.headers[name] as string);
      await expect(verify(new Request(r.url, { method: 'POST', body: r.body, headers }))).rejects.toMatchObject({
        code: 'invalid_request',
      });
    });
    it(`a missing ${name} header is refused`, async () => {
      const headers = new Headers(r.headers);
      headers.delete(name);
      await expect(verify(new Request(r.url, { method: 'POST', body: r.body, headers }))).rejects.toMatchObject({
        code: 'invalid_request',
      });
    });
  }

  /** Signs with a hand-picked set of covered components. */
  async function custom(components: string[], extra: Record<string, string> = {}, body = r.body): Promise<Request> {
    const headers = new Headers({
      Agent: MODBOT,
      'On-Behalf-Of': vectors.grant.jwt,
      'Agent-Scope': 'post.hide;in=general;uses=1',
      ...extra,
    });
    if (body) headers.set('Content-Digest', await contentDigest(utf8(body)));
    const params = serializeSignatureParams(components, {
      created: now,
      nonce: b64url(crypto.getRandomValues(new Uint8Array(16))),
      keyid: 'agent-2026-1',
    });
    const base = buildSignatureBase({ method: 'POST', targetUri: r.url, header: (n) => headers.get(n), components, params });
    headers.set('Signature-Input', `aittps=${params}`);
    headers.set('Signature', `aittps=:${base64(await (await vectorKey('agent')).key.sign(utf8(base)))}:`);
    return new Request(r.url, body ? { method: 'POST', headers, body } : { method: 'POST', headers });
  }
  const all = ['@method', '@target-uri', 'agent', 'on-behalf-of', 'agent-scope'];

  it('a signature that leaves out a required component is refused', async () => {
    for (const drop of all) {
      const components = [...all.filter((c) => c !== drop), 'content-digest'];
      await expect(verify(await custom(components)), drop).rejects.toMatchObject({ code: 'invalid_signature' });
    }
  });
  it('a body that is not covered by the signature is refused', async () => {
    await expect(verify(await custom(all))).rejects.toMatchObject({ code: 'invalid_signature' });
  });
  it('an Idempotency-Key that is not covered by the signature is refused', async () => {
    await expect(verify(await custom([...all, 'content-digest'], { 'Idempotency-Key': 'k1' })))
      .rejects.toMatchObject({ code: 'invalid_signature' });
    const ok = await verify(await custom([...all, 'content-digest', 'idempotency-key'], { 'Idempotency-Key': 'k1' }));
    expect(ok.idempotencyKey).toBe('k1');
  });
  it('components in another order verify', async () => {
    await expect(verify(await custom(['content-digest', 'agent-scope', 'on-behalf-of', 'agent', '@target-uri', '@method'])))
      .resolves.toBeTruthy();
  });
  it('a body over the size limit is refused', async () => {
    await expect(verify(vectorRequest({ body: 'x'.repeat(70_000) }))).rejects.toMatchObject({ code: 'invalid_request' });
  });
  it('Signature-Input with alg none is refused', async () => {
    const input = (r.headers['Signature-Input'] as string).replace('ed25519', 'none');
    await expect(verify(vectorRequest({ headers: { 'Signature-Input': input } }))).rejects.toMatchObject({ code: 'invalid_request' });
  });
});

describe('verifier: an Agent URI that points somewhere it should not', () => {
  const real = (): Verifier =>
    createVerifier({
      origin: ORIGIN,
      clock: () => now,
      nonces: createMemoryNonceStore(() => now),
      grants,
      issuerKeys: { keys: [vectors.keys.host.public_jwk] },
      resolver: createAgentResolver({ clock: () => now, fetch: createNodeFetcher() }),
    });

  for (const uri of ['https://127.0.0.1/agent', 'https://169.254.169.254/latest/meta-data', 'https://[::1]/agent']) {
    it(uri, async () => {
      const key = await generateSigningKey('k1');
      await expect(real().verify(await signed({ agent: uri, key: key.key }), load)).rejects.toMatchObject({
        code: 'invalid_identity',
      });
    });
  }
});
