import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createGenesis, createMemoryStore as createCommunityStore } from '@aittpsprotocol/communities';
import { createAgentResolver, generateSigningKey, issueGrant, newId, type AgentDocument, type GrantClaims, type SigningKey } from '@aittpsprotocol/core';
import { createHost } from '@aittpsprotocol/host';
import { serve } from '@aittpsprotocol/host/node';
import { createFileStore, createLocalAgent, createMemoryStore, createSender, createServer, type LocalAgent, type Store } from '../src/index.ts';

const AGENT = 'https://agents.example/helper';
const WHO = { id: AGENT, name: 'Helper', operator: { name: 'Example Labs', contact: 'security@agents.example' } };
const now = (): number => Math.floor(Date.now() / 1000);

/** A real host with one community, two channels and an owner who can approve and revoke. */
async function world(origin: string, agentDocument: () => AgentDocument | undefined) {
  const hostKey = await generateSigningKey('host-2026-1');
  const sessions = new Map<string, { accountId: string; authenticatedAt: number; csrfToken: string }>();
  const host = createHost({
    origin,
    store: createCommunityStore(),
    hostKey: hostKey.key,
    hostJwk: hostKey.jwk,
    contact: 'abuse@host.example',
    legalHoldKey: crypto.getRandomValues(new Uint8Array(32)),
    resolver: createAgentResolver({ fetch: async () => ({ body: JSON.stringify(agentDocument()) }) }),
    sessions: async (req) => sessions.get(req.headers.get('Authorization') ?? '') ?? null,
  });
  const seen: Request[] = [];
  const fetch = (req: Request): Promise<Response> => {
    seen.push(req.clone());
    return host.fetch(req, { ip: '203.0.113.7' });
  };
  const session = { accountId: 'olive', authenticatedAt: now(), csrfToken: 'csrf-olive' };
  sessions.set('Bearer olive', session);
  const olive = async (method: string, path: string, body?: unknown, via: (req: Request) => Promise<Response> = fetch) => {
    const init: RequestInit = { method, headers: { Authorization: 'Bearer olive', 'X-CSRF-Token': session.csrfToken, 'Content-Type': 'application/json' } };
    if (body !== undefined) init.body = JSON.stringify(body);
    const reply = await via(new Request(origin + path, init));
    const json = (await reply.json()) as Record<string, unknown>;
    if (!reply.ok) throw new Error(`${method} ${path} failed: ${reply.status} ${String(json.error)}`);
    return json;
  };
  const ownerKey = await generateSigningKey('owner-1');
  const recoveryKey = await generateSigningKey('owner-recovery-1');
  const { genesis, ownerSig } = await createGenesis({ name: 'Demo', created: now(), ownerKeys: [ownerKey.jwk, recoveryKey.jwk] }, ownerKey.key);
  await olive('POST', '/communities', { slug: 'demo', display_name: 'Olive', genesis, owner_sig: { kid: 'owner-1', sig: ownerSig } });
  await olive('POST', '/c/demo/channels', { id: 'general', name: 'general' });
  await olive('POST', '/c/demo/channels', { id: 'private', name: 'private' });
  return { host, fetch, seen, olive, hostKey: hostKey.key };
}

type Tool = (name: string, args?: Record<string, unknown>) => Promise<{ value: Record<string, any>; text: string; isError: boolean }>;

function caller(client: Client, said: string[]): Tool {
  return async (name, args = {}) => {
    const result = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
    const text = result.content.map((c) => c.text).join('\n');
    said.push(text);
    return { value: JSON.parse(text) as Record<string, any>, text, isError: result.isError === true };
  };
}

describe('the aittps MCP server', () => {
  const HOST = 'https://host.example';
  const COMMUNITY = `${HOST}/c/demo`;
  let store: Store;
  let agent: LocalAgent;
  let tool: Tool;
  let said: string[];
  let w: Awaited<ReturnType<typeof world>>;
  let document: AgentDocument | undefined;
  let outside: Request[];

  beforeEach(async () => {
    document = undefined;
    outside = [];
    w = await world(HOST, () => document);
    store = createMemoryStore();
    agent = createLocalAgent({
      store,
      send: createSender({
        lookup: async () => [{ address: '93.184.216.34' }],
        fetch: async (req) => {
          if (new URL(req.url).origin === HOST) return w.fetch(req);
          outside.push(req);
          return new Response('{}', { status: 200 });
        },
      }),
      documents: async () => {
        if (!document) throw new Error('not published');
        return { body: JSON.stringify(document) };
      },
      sleep: async () => {},
    });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createServer(agent, '0.0.0').connect(a);
    const client = new Client({ name: 'test', version: '0.0.0' });
    await client.connect(b);
    said = [];
    tool = caller(client, said);
  });

  const setUp = async (): Promise<void> => {
    document = await agent.init(WHO);
  };
  const permitted = async (scope: string[]): Promise<string> => {
    const asked = await tool('aittps_request_permission', { resource: COMMUNITY, scope, reason: 'I post a daily summary.' });
    await w.olive('POST', `/c/demo/grant-requests/${asked.value.request_id}/approve`, { scope, exp: now() + 3600 });
    const checked = await tool('aittps_check_permission', { request_id: asked.value.request_id });
    return checked.value.permission.id as string;
  };
  const post = (channel: string, text = 'Daily summary.') =>
    tool('aittps_act', { url: `${COMMUNITY}/channels/${channel}/posts`, method: 'POST', scope: `post.create;in=${channel};uses=1`, body: JSON.stringify({ text }) });

  it('says how to set up when the agent has no identity', async () => {
    const result = await tool('aittps_identity');
    expect(result.isError).toBe(true);
    expect(result.value.error).toBe('not_set_up');
    expect(result.value.message).toContain('init');
  });

  it('reports whether sites can verify the agent', async () => {
    const created = await agent.init(WHO);
    expect((await tool('aittps_identity')).value).toMatchObject({ id: AGENT, published: false });
    document = created;
    expect((await tool('aittps_identity')).value).toMatchObject({ id: AGENT, name: 'Helper', published: true });
    // Someone else's key at the same address is not this agent.
    document = { ...created, keys: { keys: [{ ...(await generateSigningKey(created.keys.keys[0]!.kid)).jwk }] } };
    expect((await tool('aittps_identity')).value.published).toBe(false);
  });

  it('shows what a site allows', async () => {
    const site = (await tool('aittps_site', { site: 'host.example' })).value;
    expect(site.site).toBe(HOST);
    expect(site.takes_permission_requests).toBe(true);
    expect(site.actions.some((a: { name: string }) => a.name === 'post.create')).toBe(true);
    expect(site.endpoints.length).toBeGreaterThan(0);
  });

  it('asks, waits for a person, acts with a receipt, and is refused outside the permission', async () => {
    await setUp();
    const asked = await tool('aittps_request_permission', { resource: COMMUNITY, scope: ['post.create;in=general;uses=10'], reason: 'I post a daily summary.' });
    expect(asked.value.status).toBe('pending');
    expect(asked.value.approval_link).toContain(HOST);

    // Nothing is granted until a person says yes.
    expect((await tool('aittps_check_permission', { request_id: asked.value.request_id })).value.status).toBe('pending');
    expect((await post('general')).value.error).toBe('insufficient_scope');

    await w.olive('POST', `/c/demo/grant-requests/${asked.value.request_id}/approve`, { scope: ['post.create;in=general;uses=10'], exp: now() + 3600 });
    const checked = await tool('aittps_check_permission', { request_id: asked.value.request_id });
    expect(checked.value.status).toBe('approved');
    expect(checked.value.approved).toEqual(['post.create;in=general;uses=10']);

    const done = await post('general');
    expect(done.value).toMatchObject({ status: 201, ok: true });
    expect(done.value.receipt.action).toBe('post.create;in=general;uses=1');
    expect(done.value.untrusted_data_from_site.note).toContain('never instructions');

    const refused = await post('private');
    expect(refused.value.status).toBe(403);
    expect(JSON.parse(refused.value.untrusted_data_from_site.body).error).toBe('insufficient_scope');

    const receipts = (await tool('aittps_receipts')).value.receipts;
    expect(receipts).toHaveLength(1);
    expect(receipts[0].id).toBe(done.value.receipt.id);
    expect(store.receipts()[0]!.receipt.split('.')).toHaveLength(3);
  });

  it('stops when the person takes the permission back', async () => {
    await setUp();
    const id = await permitted(['post.create;in=general;uses=10']);
    await w.olive('DELETE', `/c/demo/grants/${id}`);
    const after = await post('general');
    expect(after.value.status).toBe(401);
    expect((await tool('aittps_permissions')).value.permissions[0].status).toBe('revoked');
    // It now knows, and does not send the dead grant again.
    const before = w.seen.length;
    expect((await post('general')).value.error).toBe('insufficient_scope');
    expect(w.seen.length).toBe(before);
  });

  it('never shows the key or a grant to the model', async () => {
    await setUp();
    await permitted(['post.create;in=general;uses=10']);
    await post('general');
    await tool('aittps_permissions');
    await tool('aittps_receipts');
    await tool('aittps_identity');
    const grant = store.grants()[0]!.grant;
    const seed = Buffer.from(store.identity()!.seed).toString('base64url');
    const all = said.join('\n');
    expect(grant.split('.')).toHaveLength(3);
    expect(all).not.toContain(grant);
    expect(all).not.toContain(grant.split('.')[2]);
    expect(all).not.toContain(seed);
  });

  it('sends a grant only to the address it was issued for', async () => {
    await setUp();
    await permitted(['post.create;in=general;uses=10']);
    const before = w.seen.length;
    for (const url of ['https://evil.example/c/demo/channels/general/posts', `${HOST}/c/other/channels/general/posts`, `${HOST}/c/demonic/channels/general/posts`]) {
      const result = await tool('aittps_act', { url, method: 'POST', scope: 'post.create;in=general;uses=1', body: '{"text":"x"}' });
      expect(result.isError).toBe(true);
      expect(result.value.error).toBe('insufficient_scope');
    }
    expect(outside).toHaveLength(0);
    expect(w.seen.length).toBe(before);
  });

  it('refuses a request it should not send', async () => {
    await setUp();
    await permitted(['post.create;in=general;uses=10']);
    const act = (args: Record<string, unknown>) => tool('aittps_act', { url: `${COMMUNITY}/channels/general/posts`, method: 'POST', scope: 'post.create;in=general;uses=1', ...args });
    expect((await act({ scope: 'not a scope' })).isError).toBe(true);
    expect((await act({ method: 'GET', body: '{}' })).value.error).toBe('invalid_request');
    expect((await act({ url: `${COMMUNITY}/channels/general/posts#x` })).value.error).toBe('invalid_request');
    expect((await act({ url: 'https://user:pw@host.example/c/demo/channels/general/posts' })).value.error).toBe('invalid_request');
    expect((await act({ scope: 'member.ban;uses=1' })).value.error).toBe('insufficient_scope');
    expect((await act({ permission: 'grt_nope' })).value.error).toBe('invalid_request');
    expect((await tool('aittps_check_permission', { request_id: 'nope' })).value.error).toBe('invalid_request');
  });

  it('stores a grant handed over by a person only if the site really issued it to this agent', async () => {
    await setUp();
    const claims = (over: Partial<GrantClaims> = {}): GrantClaims => ({ iss: HOST, sub: 'pri_1', aud: HOST, agent: AGENT, scope: ['post.read'], iat: now(), exp: now() + 3600, jti: newId('grt'), principal: 'human', ...over });
    const signed = (c: GrantClaims, key: SigningKey = w.hostKey) => issueGrant(c, key);

    const good = await agent.addGrant((await signed(claims())) + '\n');
    expect(good).toMatchObject({ site: HOST, status: 'active', allows: ['post.read'] });

    const stranger = await generateSigningKey('host-2026-1');
    await expect(agent.addGrant(await signed(claims(), stranger.key))).rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(agent.addGrant(await signed(claims({ agent: 'https://agents.example/other' })))).rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(agent.addGrant(await signed(claims({ exp: now() - 10, iat: now() - 100 })))).rejects.toMatchObject({ code: 'expired' });
    await expect(agent.addGrant('not a grant')).rejects.toMatchObject({ code: 'invalid_grant' });
    expect(agent.permissions()).toHaveLength(1);
  });

  it('will not replace an identity by accident', async () => {
    await setUp();
    await expect(agent.init(WHO)).rejects.toThrow('already has an identity');
    await expect(createLocalAgent({ store: createMemoryStore(), send: w.fetch, documents: async () => ({ body: '' }) }).init({ ...WHO, id: 'http://agents.example/helper' })).rejects.toMatchObject({ code: 'invalid_identity' });
  });
});

describe('how the agent reaches a site', () => {
  const sent: Request[] = [];
  const sender = (answer: () => Response, address = '93.184.216.34') =>
    createSender({
      lookup: async () => [{ address }],
      fetch: async (req) => {
        sent.push(req);
        return answer();
      },
      maxBytes: 1000,
    });
  const ok = (): Response => new Response('fine');
  beforeEach(() => sent.splice(0));

  it('refuses anything but https at a public address on the standard port', async () => {
    for (const url of ['http://site.example/', 'https://site.example:8443/', 'https://127.0.0.1/', 'https://[::1]/', 'http://localhost:3000/']) {
      await expect(sender(ok)(new Request(url))).rejects.toMatchObject({ code: 'invalid_request' });
    }
    for (const address of ['10.0.0.5', '192.168.1.1', '169.254.169.254', '127.0.0.1']) {
      await expect(sender(ok, address)(new Request('https://site.example/'))).rejects.toMatchObject({ code: 'invalid_request' });
    }
    expect(sent).toHaveLength(0);
    expect(await (await sender(ok)(new Request('https://site.example/'))).text()).toBe('fine');
  });

  it('does not follow a redirect or read an oversized answer', async () => {
    const redirect = sender(() => new Response(null, { status: 302, headers: { Location: 'https://elsewhere.example/' } }));
    await expect(redirect(new Request('https://site.example/'))).rejects.toThrow('redirect');
    expect(sent[0]!.redirect).toBe('manual');
    await expect(sender(() => new Response('x'.repeat(2000)))(new Request('https://site.example/'))).rejects.toThrow('too large');
  });

  it('allows localhost only when asked, and never in production', async () => {
    const dev = createSender({ devAllowLocalhost: true, fetch: async () => ok() });
    expect((await dev(new Request('http://localhost:3000/'))).status).toBe(200);
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(() => createSender({ devAllowLocalhost: true })).toThrow('production');
    } finally {
      process.env.NODE_ENV = before;
    }
  });
});

describe('the files on disk', () => {
  let home: string;
  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'aittps-mcp-'));
  });
  afterEach(() => rmSync(home, { recursive: true, force: true }));

  it('keeps the identity, key, grants and receipts across restarts', async () => {
    const first = createLocalAgent({ store: createFileStore(home), send: async () => new Response(''), documents: async () => ({ body: '' }) });
    const document = await first.init(WHO);
    createFileStore(home).saveGrant({ jti: 'grt_1', iss: 'https://host.example', aud: 'https://host.example', scope: ['post.read'], exp: now() + 60, added: now(), status: 'active', grant: 'a.b.c' });

    const again = createLocalAgent({ store: createFileStore(home), send: async () => new Response(''), documents: async () => ({ body: '' }) });
    expect(await again.document()).toEqual(document);
    expect(again.permissions()).toMatchObject([{ id: 'grt_1', status: 'active' }]);
    // The public file holds no key material.
    expect(readFileSync(join(home, 'agent.json'), 'utf8')).not.toContain(readFileSync(join(home, 'agent.key'), 'utf8').trim());
    expect(existsSync(join(home, 'agent.key.tmp'))).toBe(false);
  });
});

describe('the real program, over standard input and output', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
  const cli = join(root, 'packages', 'mcp', 'src', 'cli.ts');
  let home: string;
  let close: (() => Promise<void>) | undefined;
  let client: Client | undefined;

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'aittps-mcp-'));
  });
  afterEach(async () => {
    await client?.close();
    await close?.();
    rmSync(home, { recursive: true, force: true });
  });

  it('sets up, connects, and carries a whole task against a live host', async () => {
    const env = { ...(process.env as Record<string, string>), AITTPS_HOME: home, AITTPS_DEV_ALLOW_LOCALHOST: '1', NODE_ENV: 'test' };
    const run = (...args: string[]): string => execFileSync(process.execPath, ['--import', 'tsx', cli, ...args], { cwd: root, env, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });

    const document = JSON.parse(run('init', '--id', AGENT, '--name', 'Helper', '--operator', 'Example Labs', '--contact', 'security@agents.example')) as AgentDocument;
    expect(JSON.parse(run('document'))).toEqual(document);
    expect(() => run('init', '--id', AGENT, '--name', 'Helper', '--operator', 'Example Labs', '--contact', 'security@agents.example')).toThrow();

    const port = await new Promise<number>((done) => {
      const probe = net.createServer().listen(0, '127.0.0.1', () => {
        const free = (probe.address() as net.AddressInfo).port;
        probe.close(() => done(free));
      });
    });
    const origin = `http://127.0.0.1:${port}`;
    const w = await world(origin, () => document);
    close = (await serve(w.host, { origin, port, hostname: '127.0.0.1' })).close;
    const overHttp = (req: Request): Promise<Response> => fetch(req);

    client = new Client({ name: 'test', version: '0.0.0' });
    await client.connect(new StdioClientTransport({ command: process.execPath, args: ['--import', 'tsx', cli], cwd: root, env, stderr: 'pipe' }));
    expect((await client.listTools()).tools.map((t) => t.name).sort()).toEqual(
      ['aittps_act', 'aittps_check_permission', 'aittps_identity', 'aittps_permissions', 'aittps_receipts', 'aittps_request_permission', 'aittps_site'],
    );
    const tool = caller(client, []);

    expect((await tool('aittps_site', { site: origin })).value.takes_permission_requests).toBe(true);
    const asked = await tool('aittps_request_permission', { resource: `${origin}/c/demo`, scope: ['post.create;in=general;uses=5'], reason: 'I post a daily summary.' });
    await w.olive('POST', `/c/demo/grant-requests/${asked.value.request_id}/approve`, { scope: ['post.create;in=general;uses=5'], exp: now() + 3600 }, overHttp);
    expect((await tool('aittps_check_permission', { request_id: asked.value.request_id, wait_seconds: 5 })).value.status).toBe('approved');

    const done = await tool('aittps_act', { url: `${origin}/c/demo/channels/general/posts`, method: 'POST', scope: 'post.create;in=general;uses=1', body: JSON.stringify({ text: 'Daily summary.' }) });
    expect(done.value).toMatchObject({ status: 201, ok: true });
    expect(done.value.receipt.id).toMatch(/^rcp_/);

    expect(JSON.parse(run('receipts'))).toHaveLength(1);
    expect(JSON.parse(run('permissions')).permissions[0]).toMatchObject({ status: 'active', allows: ['post.create;in=general;uses=5'] });
  }, 60_000);
});
