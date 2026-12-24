import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { beforeEach, describe, expect, it } from 'vitest';
import { createAgent, createGrantRequester } from '@aittpsprotocol/agent';
import {
  createAgentResolver,
  generateSigningKey,
  issueGrant,
  newId,
  parseHostDocument,
  signRequest,
  verifyReceipt,
  type Jwk,
  type SigningKey,
} from '@aittpsprotocol/core';
import { createSite, type Permit, type Site } from '../src/index.ts';
import { send, toRequest } from '../src/node.ts';

const ORIGIN = 'https://shop.example';
const AGENT = 'https://agents.example/helper';
const SWITCH = 'https://switch.example';
const OTHER = 'https://agents.example/other';
const READ = 'shop.example:order.read';
const CANCEL = 'shop.example:order.cancel';
const REFUND = 'shop.example:order.refund';

let now: number;
let site: Site;
let siteJwk: Jwk;
let agentKey: SigningKey;
let issuerKey: SigningKey;
let issuerStatus: 'active' | 'revoked';
let cancelled: { order: string; by: Permit }[];
let siteOptions: Parameters<typeof createSite>[0];
let otherAgent: { key: SigningKey; document: string };

/** The site's own routes: the part a site owner writes. */
async function route(req: Request): Promise<Response> {
  const wellKnown = site.handle(req) ?? (await site.ask(req));
  if (wellKnown) return wellKnown;
  const url = new URL(req.url);
  const order = /^\/orders\/(\w+)(\/cancel)?$/.exec(url.pathname);
  if (order && order[2] && req.method === 'POST') {
    return site.act(req, { action: CANCEL }, (permit) => {
      if (order[1] === 'missing') return Response.json({ error: 'not_found' }, { status: 404 });
      if (order[1] === 'broken') throw new Error('database is down');
      cancelled.push({ order: order[1] as string, by: permit });
      return Response.json({ cancelled: order[1], reason: (permit.body as { reason?: string } | undefined)?.reason ?? null });
    });
  }
  if (order && req.method === 'GET') {
    return site.act(req, { action: READ }, (permit) => Response.json({ order: order[1], for: permit.account ?? permit.subject }));
  }
  return new Response('not found', { status: 404 });
}

const agentFor = (grant: string) => createAgent({ id: AGENT, key: agentKey, grant, clock: () => now, fetch: route });
const cancel = (grant: string, order = 'o1', scope = `${CANCEL};uses=1`) =>
  agentFor(grant).fetch(`${ORIGIN}/orders/${order}/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason: 'changed my mind' }),
    scope,
  });
const errorOf = async (r: { response: Response }) => ((await r.response.json()) as { error: string }).error;

beforeEach(async () => {
  now = 1_800_000_000;
  cancelled = [];
  issuerStatus = 'active';
  const siteKey = await generateSigningKey('shop-2026-1');
  const agent = await generateSigningKey('helper-2026-1');
  const issuer = await generateSigningKey('switch-2026-1');
  siteJwk = siteKey.jwk;
  agentKey = agent.key;
  issuerKey = issuer.key;
  const agentDocument = JSON.stringify({
    version: 'aittps/1',
    id: AGENT,
    name: 'Helper',
    description: 'Manages your orders',
    operator: { name: 'Example Labs', contact: 'security@agents.example' },
    keys: { keys: [agent.jwk] },
    requests: [READ, CANCEL],
  });
  const other = await generateSigningKey('other-2026-1');
  otherAgent = { key: other.key, document: JSON.stringify({ version: 'aittps/1', id: OTHER, name: 'Other', operator: { name: 'Other Labs', contact: 'x@other.example' }, keys: { keys: [other.jwk] } }) };
  siteOptions = {
    origin: ORIGIN,
    key: siteKey.key,
    jwk: siteKey.jwk,
    contact: 'abuse@shop.example',
    actions: { [READ]: 'Read your orders.', [CANCEL]: 'Cancel an order.', [REFUND]: 'Refund an order.' },
    endpoints: [
      { method: 'GET', path: '/orders/{id}', action: READ },
      { method: 'POST', path: '/orders/{id}/cancel', action: CANCEL },
    ],
    resolver: createAgentResolver({
      clock: () => now,
      fetch: async (uri) => {
        if (uri === OTHER) return { body: otherAgent.document };
        if (uri !== AGENT) throw new Error('not found');
        return { body: agentDocument };
      },
    }),
    issuers: { [SWITCH]: [READ, CANCEL] },
    issuerDirectory: {
      keys: async () => ({ keys: [issuer.jwk] }),
      status: async () => issuerStatus,
    },
    agentPerMinute: 20,
    clock: () => now,
  };
  site = createSite(siteOptions);
});

describe('a site that speaks aittps', () => {
  it('publishes a host document that the protocol parser accepts', async () => {
    const reply = await route(new Request(`${ORIGIN}/.well-known/aittps`));
    expect(reply.status).toBe(200);
    const doc = parseHostDocument(await reply.text(), ORIGIN);
    expect(doc.keys.keys).toEqual([siteJwk]);
    expect(doc.trusted_issuers).toEqual([ORIGIN, SWITCH]);
    expect(doc.actions).toContainEqual({ name: CANCEL, description: 'Cancel an order.' });
    expect(doc.endpoints).toContainEqual({ method: 'POST', path: '/orders/{id}/cancel', action: CANCEL });
    expect(JSON.stringify(doc)).not.toContain('"d"');
    expect(site.handle(new Request(`${ORIGIN}/orders/o1`))).toBeUndefined();
  });

  it('shows who the agent is before a person decides, from the document the site fetched', async () => {
    expect(await site.preview(AGENT)).toEqual({
      agent: AGENT,
      domain: 'agents.example',
      name: 'Helper',
      description: 'Manages your orders',
      operator: { name: 'Example Labs', contact: 'security@agents.example' },
      requests: [READ, CANCEL],
    });
    await expect(site.preview('https://agents.example/unknown')).rejects.toMatchObject({ code: 'invalid_identity' });
    await expect(site.preview('not a url')).rejects.toMatchObject({ code: 'invalid_request' });
  });

  it('lets a granted agent act, and gives it a signed receipt', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [READ, `${CANCEL};uses=5`] });
    // The site's own ID for the person never leaves the site.
    expect(Buffer.from(issued.grant.split('.')[1] as string, 'base64url').toString()).not.toContain('user-42');

    const done = await cancel(issued.grant);
    expect(done.response.status).toBe(200);
    expect(await done.response.json()).toEqual({ cancelled: 'o1', reason: 'changed my mind' });
    expect(cancelled).toHaveLength(1);
    expect(cancelled[0]?.by).toMatchObject({ agent: AGENT, name: 'Helper', operator: 'Example Labs', account: 'user-42', issuer: ORIGIN, grant: issued.jti });

    // The agent SDK already verified the receipt. Anyone with the host document can do it again.
    expect(done.receipt).toMatchObject({ iss: ORIGIN, agent: AGENT, grant: issued.jti, action: `${CANCEL};uses=1`, target: `${ORIGIN}/orders/o1/cancel`, status: 200 });
    const [kept] = await site.receipts(issued.jti);
    expect((await verifyReceipt(kept?.jwt as string, site.document().keys)).jti).toBe(done.receipt?.jti);

    // A read works too, and carries no receipt.
    const read = await agentFor(issued.grant).fetch(`${ORIGIN}/orders/o1`, { method: 'GET', scope: READ });
    expect(await read.response.json()).toEqual({ order: 'o1', for: 'user-42' });
    expect(read.receipt).toBeUndefined();
  });

  it('refuses what was not granted, before the site code runs', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [READ] });
    const refused = await cancel(issued.grant, 'o1', CANCEL);
    expect(refused.response.status).toBe(403);
    expect(refused.response.headers.get('Content-Type')).toBe('application/aittps-error+json');
    expect(await refused.response.json()).toMatchObject({ error: 'insufficient_scope', required: CANCEL });
    expect(cancelled).toEqual([]);
    // Claiming a different action than the route needs does not help.
    expect(await errorOf(await cancel(issued.grant, 'o1', READ))).toBe('insufficient_scope');
    expect(cancelled).toEqual([]);
  });

  it('counts uses, and gives a use back when the site did not act', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [`${CANCEL};uses=2`] });
    expect((await cancel(issued.grant, 'missing')).response.status).toBe(404);
    await expect(cancel(issued.grant, 'broken')).rejects.toThrow('database is down');
    expect((await cancel(issued.grant, 'o1')).response.status).toBe(200);
    expect((await cancel(issued.grant, 'o2')).response.status).toBe(200);
    const third = await cancel(issued.grant, 'o3');
    expect(third.response.status).toBe(403);
    expect(await errorOf(third)).toBe('uses_exhausted');
    expect(cancelled.map((c) => c.order)).toEqual(['o1', 'o2']);
  });

  it('stops an agent on its next request once the person takes the grant back', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [CANCEL] });
    expect((await site.grants('user-42')).map((g) => g.jti)).toEqual([issued.jti]);
    expect(await site.grants('user-7')).toEqual([]);
    // Only its owner can take it back.
    expect(await site.revoke(issued.jti, 'user-7')).toBe(false);
    expect((await cancel(issued.grant)).response.status).toBe(200);
    expect(await site.revoke(issued.jti, 'user-42')).toBe(true);
    const after = await cancel(issued.grant, 'o2');
    expect(after.response.status).toBe(401);
    expect(await errorOf(after)).toBe('revoked');
    expect(await site.grants('user-42')).toEqual([]);
    expect(await site.revoke(issued.jti, 'user-42')).toBe(false);
  });

  it('refuses a changed body, a replay, an expired grant and a stranger', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [CANCEL], expiresIn: 3600 });
    const sign = (body: string) =>
      signRequest(new Request(`${ORIGIN}/orders/o1/cancel`, { method: 'POST', body, headers: { 'Content-Type': 'application/json' } }), {
        agent: AGENT,
        grant: issued.grant,
        scope: CANCEL,
        key: agentKey,
        now,
      });
    const signed = await sign('{"reason":"a"}');
    const tampered = new Request(signed.url, { method: 'POST', headers: signed.headers, body: '{"reason":"b"}' });
    expect(((await (await route(tampered)).json()) as { error: string }).error).toBe('invalid_signature');
    expect((await route(signed.clone())).status).toBe(200);
    expect(((await (await route(signed.clone())).json()) as { error: string }).error).toBe('replayed');

    const stranger = await generateSigningKey('helper-2026-1');
    const forged = await signRequest(new Request(`${ORIGIN}/orders/o9/cancel`, { method: 'POST' }), { agent: AGENT, grant: issued.grant, scope: CANCEL, key: stranger.key, now });
    expect(((await (await route(forged)).json()) as { error: string }).error).toBe('invalid_signature');
    expect((await route(new Request(`${ORIGIN}/orders/o9/cancel`, { method: 'POST' }))).status).toBe(400);

    now += 3601;
    expect(await errorOf(await cancel(issued.grant, 'o2'))).toBe('expired');
    expect(cancelled.map((c) => c.order)).toEqual(['o1']);
  });

  it('only grants what the site offers, for at most 90 days', async () => {
    const grant = (scope: string[], extra: object = {}) => site.grant({ account: 'user-42', agent: AGENT, scope, ...extra });
    await expect(grant(['shop.example:order.delete'])).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(grant(['post.hide'])).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(grant([])).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(grant([READ, READ])).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(grant([READ], { expiresIn: 91 * 86400 })).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(grant([READ], { exp: now })).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(site.grant({ account: 'user-42', agent: 'https://agents.example/unknown', scope: [READ] })).rejects.toMatchObject({ code: 'invalid_identity' });
    expect(await site.grants('user-42')).toEqual([]);
  });

  it('checks an amount against the limit in the grant', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [`${REFUND};max=50USD`] });
    const refund = async (minor: number) =>
      site.check(
        await signRequest(new Request(`${ORIGIN}/orders/o1/refund`, { method: 'POST' }), { agent: AGENT, grant: issued.grant, scope: `${REFUND};max=50USD`, key: agentKey, now }),
        { action: REFUND, amount: { minor, currency: 'USD' } },
      );
    expect(await refund(2500)).toMatchObject({ account: 'user-42' });
    expect(await refund(5000)).toMatchObject({ account: 'user-42' });
    await expect(refund(5001)).rejects.toMatchObject({ code: 'insufficient_scope' });
    await expect(site.check(new Request(`${ORIGIN}/orders/o1/refund`, { method: 'POST' }), { action: REFUND })).rejects.toMatchObject({ code: 'invalid_request' });
    expect(site.error(new Error('boom')).status).toBe(500);
  });

  it('limits how fast one agent can call', async () => {
    const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [READ] });
    const read = () => agentFor(issued.grant).fetch(`${ORIGIN}/orders/o1`, { method: 'GET', scope: READ });
    for (let i = 0; i < 20; i++) expect((await read()).response.status).toBe(200);
    const limited = await read();
    expect(limited.response.status).toBe(429);
    expect(limited.response.headers.get('Retry-After')).toBe('60');
    now += 60;
    expect((await read()).response.status).toBe(200);
  });

  it('accepts a grant from an issuer it lists, only for the actions it listed', async () => {
    const claims = (scope: string[], aud = ORIGIN) => ({
      iss: SWITCH,
      sub: 'pri_abc',
      aud,
      agent: AGENT,
      scope,
      iat: now,
      exp: now + 3600,
      jti: newId('grt', now * 1000),
      principal: 'human' as const,
    });
    const fromSwitch = await issueGrant(claims([READ, CANCEL, REFUND]), issuerKey);
    const done = await cancel(fromSwitch);
    expect(done.response.status).toBe(200);
    expect(done.receipt?.iss).toBe(ORIGIN);
    // The site knows the issuer's ID for the person, not an account of its own.
    expect(cancelled[0]?.by).toMatchObject({ issuer: SWITCH, subject: 'pri_abc' });
    expect(cancelled[0]?.by.account).toBeUndefined();

    // A grant for another site, and an issuer that was never listed.
    expect(await errorOf(await cancel(await issueGrant(claims([CANCEL], 'https://other.example'), issuerKey), 'o2'))).toBe('invalid_grant');
    const unlisted = await generateSigningKey('x');
    expect(await errorOf(await cancel(await issueGrant({ ...claims([CANCEL]), iss: 'https://unlisted.example' }, unlisted.key), 'o2'))).toBe('invalid_grant');

    // Revoked at the issuer.
    issuerStatus = 'revoked';
    expect(await errorOf(await cancel(fromSwitch, 'o2'))).toBe('revoked');
    expect(cancelled.map((c) => c.order)).toEqual(['o1']);
  });

  it('refuses to start with actions or issuers that are not valid', async () => {
    const key = await generateSigningKey('k');
    const base = { origin: ORIGIN, key: key.key, jwk: key.jwk, contact: 'a@shop.example', resolver: createAgentResolver({ fetch: async () => ({ body: '' }) }) };
    expect(() => createSite({ ...base, actions: { 'order.cancel': 'Cancel an order.' } })).toThrow('not a valid action for a site');
    expect(() => createSite({ ...base, actions: {} })).toThrow('1 to 256 actions');
    expect(() => createSite({ ...base, actions: { [READ]: '' } })).toThrow('description');
    expect(() => createSite({ ...base, origin: ORIGIN + '/shop', actions: { [READ]: 'Read.' } })).toThrow('bare origin');
    expect(() => createSite({ ...base, actions: { [READ]: 'Read.' }, issuers: { [SWITCH]: [CANCEL] } })).toThrow('not one of this site');
    expect(() => createSite({ ...base, actions: { [READ]: 'Read.' }, issuers: { 'http://switch.example': [READ] } })).toThrow('https origin');
    expect(() => createSite({ ...base, actions: { [READ]: 'Read.' }, endpoints: [{ method: 'GET', path: '/x', action: CANCEL }] })).toThrow('not one of this site');
  });
});

describe('on a Node server', () => {
  it('works through toRequest and send, and catches a repeated header', async () => {
    const server = http.createServer((req, res) => {
      void (async () => send(res, await route(await toRequest(req, ORIGIN))))();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    // The agent signs for the site's public address; this stands in for DNS and TLS.
    const viaServer = (req: Request): Promise<Response> => {
      const url = new URL(req.url);
      return fetch(`http://127.0.0.1:${port}${url.pathname}${url.search}`, { method: req.method, headers: req.headers, body: req.body, duplex: 'half' } as RequestInit);
    };
    try {
      const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [CANCEL] });
      const agent = createAgent({ id: AGENT, key: agentKey, grant: issued.grant, clock: () => now, fetch: viaServer });
      const done = await agent.fetch(`${ORIGIN}/orders/o1/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'over http' }),
        scope: CANCEL,
      });
      expect(done.response.status).toBe(200);
      expect(await done.response.json()).toEqual({ cancelled: 'o1', reason: 'over http' });
      expect(done.receipt?.target).toBe(`${ORIGIN}/orders/o1/cancel`);

      const signed = await signRequest(new Request(`${ORIGIN}/orders/o2/cancel`, { method: 'POST' }), { agent: AGENT, grant: issued.grant, scope: CANCEL, key: agentKey, now });
      const raw = await new Promise<number>((resolve, reject) => {
        const request = http.request({ host: '127.0.0.1', port, path: '/orders/o2/cancel', method: 'POST' }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        request.on('error', reject);
        signed.headers.forEach((value, name) => request.setHeader(name, value));
        request.setHeader('Agent-Scope', [CANCEL, CANCEL]);
        request.end();
      });
      expect(raw).toBe(400);
      expect(cancelled.map((c) => c.order)).toEqual(['o1']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  describe('when an agent asks for permission itself', () => {
    const asker = (id = AGENT, key = agentKey) => createGrantRequester({ id, key, fetch: route, clock: () => now, sleep: async () => {} });
    beforeEach(() => {
      site = createSite({ ...siteOptions, requests: { approveUrl: (id) => `${ORIGIN}/settings/agents/${id}`, perAgentPerHour: 5 } });
    });

    it('takes none unless switched on', async () => {
      site = createSite(siteOptions);
      expect(site.document().grant_requests).toBeUndefined();
      expect(await site.ask(new Request(`${ORIGIN}/aittps/grant-requests`, { method: 'POST' }))).toBeUndefined();
      await expect(asker().request({ resource: ORIGIN, scope: [CANCEL] })).rejects.toMatchObject({ code: 'invalid_request' });
    });

    it('grants nothing until a person approves, and then only what they approved', async () => {
      const parsed = parseHostDocument(await (await route(new Request(`${ORIGIN}/.well-known/aittps`))).text(), ORIGIN);
      expect(parsed.grant_requests).toBe(`${ORIGIN}/aittps/grant-requests`);

      const asked = await asker().request({ resource: ORIGIN, scope: [READ, `${CANCEL};uses=5`], reason: 'I manage your orders.', lifetime: 3600 });
      expect(asked).toMatchObject({ status: 'pending', resource: ORIGIN, approve: `${ORIGIN}/settings/agents/${asked.id}` });
      expect(asked.grant).toBeUndefined();
      expect((await asker().check(asked)).status).toBe('pending');

      const shown = await site.request(asked.id);
      expect(shown).toMatchObject({ request: { reason: 'I manage your orders.', scope: [READ, `${CANCEL};uses=5`] }, agent: { name: 'Helper', domain: 'agents.example' } });

      await expect(site.approve(asked.id, { account: 'acct_1', scope: [REFUND] })).rejects.toMatchObject({ code: 'invalid_request' });
      await expect(site.approve(asked.id, { account: 'acct_1', scope: [`${CANCEL};uses=6`] })).rejects.toMatchObject({ code: 'invalid_request' });
      await expect(site.approve(asked.id, { account: 'acct_1', scope: [CANCEL] })).rejects.toMatchObject({ code: 'invalid_request' });
      const approved = await site.approve(asked.id, { account: 'acct_1', scope: [`${CANCEL};uses=2`] });
      expect(approved.exp).toBe(now + 3600);
      await expect(site.approve(asked.id, { account: 'acct_1' })).rejects.toMatchObject({ code: 'not_found' });

      const done = await asker().wait(asked);
      expect(done).toMatchObject({ status: 'approved', granted: [`${CANCEL};uses=2`] });
      const acted = await cancel(done.grant as string);
      expect(acted.response.status).toBe(200);
      expect(cancelled[0]!.by.account).toBe('acct_1');
      expect(await errorOf(await agentFor(done.grant as string).fetch(`${ORIGIN}/orders/o1`, { scope: READ }))).toBe('insufficient_scope');

      // Taken back: it can no longer be collected either.
      expect(await site.revoke(approved.jti, 'acct_1')).toBe(true);
      expect((await asker().check(asked)).status).toBe('expired');
    });

    it('keeps one agent out of another agent\'s request', async () => {
      const asked = await asker().request({ resource: ORIGIN, scope: [CANCEL] });
      await site.approve(asked.id, { account: 'acct_1' });
      await expect(asker(OTHER, otherAgent.key).check(asked)).rejects.toMatchObject({ code: 'not_found' });
      await expect(asker().check({ id: 'grq_nope', resource: ORIGIN })).rejects.toMatchObject({ code: 'not_found' });
    });

    it('refuses a request it should not show to a person', async () => {
      await expect(asker().request({ resource: ORIGIN, scope: ['shop.example:store.delete'] })).rejects.toMatchObject({ code: 'invalid_request' });
      await expect(asker().request({ resource: `${ORIGIN}/orders`, scope: [CANCEL] })).rejects.toMatchObject({ code: 'invalid_request' });
      await expect(createGrantRequester({ id: AGENT, key: otherAgent.key, fetch: route, clock: () => now }).request({ resource: ORIGIN, scope: [CANCEL] })).rejects.toMatchObject({ code: 'invalid_identity' });

      const first = await asker().request({ resource: ORIGIN, scope: [CANCEL] });
      await expect(asker().request({ resource: ORIGIN, scope: [READ] })).rejects.toMatchObject({ code: 'invalid_request' });
      expect(await site.deny(first.id)).toBe(true);
      expect(await site.deny(first.id)).toBe(false);
      expect((await asker().check(first)).status).toBe('denied');
      expect(await site.request(first.id)).toBeUndefined();

      // A request nobody decides runs out.
      const second = await asker().request({ resource: ORIGIN, scope: [CANCEL] });
      await expect(asker().request({ resource: ORIGIN, scope: [CANCEL] })).rejects.toMatchObject({ code: 'rate_limited' });
      now += 8 * 24 * 60 * 60;
      expect((await asker().check(second)).status).toBe('expired');
      await expect(site.approve(second.id, { account: 'acct_1' })).rejects.toMatchObject({ code: 'not_found' });
    });
  });
});
