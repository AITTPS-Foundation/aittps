import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAgent, createGrantRequester, type Agent, type GrantRequester } from '@aittpsprotocol/agent';
import {
  createAgentResolver,
  createIssuerDirectory,
  createMemoryGrantStore,
  createMemoryNonceStore,
  createVerifier,
  generateSigningKey,
  parseHostDocument,
  signIdentityRequest,
  signRequest,
  verifyReceipt,
  type Jwk,
  type SigningKey,
  type Verifier,
} from '@aittpsprotocol/core';
import { createGenesis, gunzip, signMove, verifyChain, verifyExport, type CommunityEvent, type Store } from '@aittpsprotocol/communities';
import { createHost, type Host, type Session } from '../src/index.ts';

const ORIGIN = 'https://host.example';
const MODBOT = 'https://agents.example/modbot/7f3a';

interface Reply {
  status: number;
  headers: Headers;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json: any;
  bytes: Uint8Array;
}

/** The host test suite. It runs against every store, at the HTTP level. */
export function hostSuite(name: string, makeStore: () => Promise<Store>): void {
  describe(`host on ${name}`, () => {
    let store: Store;
    let host: Host;
    let hostJwk: Jwk;
    let agentKey: SigningKey;
    let modbotDocument = '';
    const now = { t: 1_798_200_000 };
    const sessions = new Map<string, Session>();
    const alerts: unknown[] = [];
    const audit: { action: string }[] = [];
    const logs: unknown[] = [];
    let ipCounter = 0;
    let slugCounter = 0;

    const session = (account: string, extra: Partial<Session> = {}): string => {
      sessions.set(account, { accountId: `acct_${account}`, authenticatedAt: now.t, csrfToken: `csrf-${account}`, ...extra });
      return account;
    };

    async function call(
      method: string,
      path: string,
      opts: { as?: string; body?: unknown; headers?: Record<string, string>; ip?: string; csrf?: boolean } = {},
    ): Promise<Reply> {
      const headers = new Headers(opts.headers);
      if (opts.as) {
        headers.set('Authorization', `Bearer ${opts.as}`);
        if (method !== 'GET' && opts.csrf !== false) headers.set('X-CSRF-Token', `csrf-${opts.as}`);
      }
      const init: RequestInit = { method, headers };
      if (opts.body !== undefined) {
        headers.set('Content-Type', 'application/json');
        init.body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
      }
      const response = await host.fetch(new Request(ORIGIN + path, init), { ip: opts.ip ?? `198.51.100.${++ipCounter % 250}` });
      const bytes = new Uint8Array(await response.arrayBuffer());
      let json: unknown;
      try {
        json = JSON.parse(new TextDecoder().decode(bytes));
      } catch {
        json = undefined;
      }
      return { status: response.status, headers: response.headers, json, bytes };
    }

    interface Community {
      slug: string;
      id: string;
      owner: string;
      ownerKey: SigningKey;
      path: string;
      join(account: string, role?: string): Promise<string>;
      post(as: string, channel: string, text: string): Promise<CommunityEvent>;
      install(scope: string[], exp?: number): Promise<{ agent: Agent; jti: string; jwt: string }>;
      events(as: string, query?: string): Promise<CommunityEvent[]>;
    }

    async function community(opts: { private?: boolean } = {}): Promise<Community> {
      const slug = `c${++slugCounter}-${Math.random().toString(36).slice(2, 8)}`;
      const owner = session(`owner-${slug}`);
      const ownerKey = await generateSigningKey('owner-1');
      const recovery = await generateSigningKey('owner-recovery-1');
      const { genesis, ownerSig } = await createGenesis({ name: 'Demo', created: now.t, ownerKeys: [ownerKey.jwk, recovery.jwk] }, ownerKey.key);
      const created = await call('POST', '/communities', {
        as: owner,
        body: { slug, display_name: 'Olive', genesis, owner_sig: { kid: 'owner-1', sig: ownerSig }, private: opts.private ?? false },
      });
      expect(created.status, JSON.stringify(created.json)).toBe(201);
      const path = `/c/${slug}`;
      for (const id of ['general', 'memes']) {
        expect((await call('POST', `${path}/channels`, { as: owner, body: { id, name: id } })).status).toBe(201);
      }
      const c: Community = {
        slug,
        id: created.json.community.id,
        owner,
        ownerKey: ownerKey.key,
        path,
        async join(account, role) {
          const who = session(`${account}-${slug}`);
          const joined = await call('POST', `${path}/members`, { as: who, body: { display_name: account } });
          expect(joined.status, JSON.stringify(joined.json)).toBe(200);
          if (role) {
            const changed = await call('POST', `${path}/members/${joined.json.member.id}/role`, { as: owner, body: { role } });
            expect(changed.status, JSON.stringify(changed.json)).toBe(200);
          }
          return who;
        },
        async post(as, channel, text) {
          const posted = await call('POST', `${path}/channels/${channel}/posts`, { as, body: { text } });
          expect(posted.status, JSON.stringify(posted.json)).toBe(201);
          return posted.json.event;
        },
        async install(scope, exp = now.t + 30 * 86400) {
          const granted = await call('POST', `${path}/grants`, { as: owner, body: { agent: MODBOT, scope, exp } });
          expect(granted.status, JSON.stringify(granted.json)).toBe(201);
          const agent = createAgent({
            id: MODBOT,
            key: agentKey,
            grant: granted.json.grant,
            clock: () => now.t,
            fetch: (req) => host.fetch(req, { ip: '203.0.113.9' }),
          });
          return { agent, jti: granted.json.jti, jwt: granted.json.grant };
        },
        async events(as, query = 'limit=200') {
          const read = await call('GET', `${path}/events?${query}`, { as });
          expect(read.status, JSON.stringify(read.json)).toBe(200);
          return read.json.events;
        },
      };
      return c;
    }

    const hide = (agent: Agent, c: Community, event: string, scope = 'post.hide;in=general;uses=1', headers: Record<string, string> = {}) =>
      agent.fetch(`${ORIGIN}${c.path}/posts/${event}/hide`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'spam' }),
        headers: { 'Content-Type': 'application/json', ...headers },
        scope,
      });

    beforeAll(async () => {
      store = await makeStore();
      const hostKey = await generateSigningKey('host-2026-1');
      const agent = await generateSigningKey('agent-2026-1');
      hostJwk = hostKey.jwk;
      agentKey = agent.key;
      const document = JSON.stringify({
        version: 'aittps/1',
        id: MODBOT,
        name: 'ModBot',
        description: 'Hides spam posts',
        operator: { name: 'Example Labs', contact: 'security@agents.example', url: 'https://agents.example' },
        keys: { keys: [agent.jwk] },
        requests: ['post.read', 'post.hide'],
      });
      modbotDocument = document;
      host = createHost({
        origin: ORIGIN,
        store,
        hostKey: hostKey.key,
        hostJwk,
        contact: 'grievance@host.example',
        clock: () => now.t,
        legalHoldKey: crypto.getRandomValues(new Uint8Array(32)),
        personalAgents: { maxPerMember: 2 },
        portableGrants: { maxPerAccount: 3 },
        limits: { ipPerMinute: 1_000_000, agentPerMinute: 1_000_000, reportsPerMinute: 3, grantRequestsPerHour: 1_000_000 },
        safetyAlert: (alert) => alerts.push(alert),
        audit: (entry) => audit.push(entry),
        log: (entry) => logs.push(entry),
        resolver: createAgentResolver({
          clock: () => now.t,
          fetch: async (uri) => {
            if (uri !== MODBOT) throw new Error('not found');
            return { body: document };
          },
        }),
        sessions: async (req) => sessions.get((req.headers.get('Authorization') ?? '').replace(/^Bearer /, '')) ?? null,
      });
    });
    afterAll(async () => {
      await store.close();
    });

    it('serves a host document whose endpoints come from the route table', async () => {
      const reply = await call('GET', '/.well-known/aittps');
      expect(reply.status).toBe(200);
      const doc = parseHostDocument(JSON.stringify(reply.json), ORIGIN);
      expect(doc.keys.keys).toEqual([hostJwk]);
      expect(doc.trusted_issuers).toEqual([ORIGIN]);
      expect(doc.protocols).toEqual(['communities/1']);
      expect(doc.endpoints).toContainEqual({ method: 'POST', path: '/c/{slug}/posts/{event}/hide', action: 'post.hide' });
      expect(doc.endpoints).toContainEqual({ method: 'POST', path: '/c/{slug}/report', action: null });
      expect(JSON.stringify(reply.json)).not.toContain('"d"');
    });

    it('serves the community document by Accept, and a web page otherwise', async () => {
      const c = await community();
      const doc = await call('GET', c.path, { headers: { Accept: 'application/aittps-community+json' } });
      expect(doc.status).toBe(200);
      expect(doc.headers.get('Vary')).toBe('Accept');
      expect(doc.json).toMatchObject({
        version: 'communities/1', id: c.id, name: 'Demo', address: `${ORIGIN}${c.path}`, host: ORIGIN,
        agents: `${ORIGIN}${c.path}/agents`, report: `${ORIGIN}${c.path}/report`, head: { seq: 2 },
      });
      expect(doc.json.owner_keys.keys).toHaveLength(2);
      const page = await call('GET', c.path, { headers: { Accept: 'text/html' } });
      expect(page.headers.get('Content-Type')).toContain('text/html');
      expect(page.headers.get('Vary')).toBe('Accept');
      expect((await call('GET', '/c/does-not-exist')).status).toBe(404);
      expect((await call('GET', '/nothing-here')).status).toBe(404);
    });

    it('installs an agent: preview first, then a grant whose JWT is shown once', async () => {
      const c = await community();
      const member = await c.join('mia');
      const preview = await call('POST', `${c.path}/grants`, { as: c.owner, body: { agent: MODBOT, preview: true } });
      expect(preview.status).toBe(200);
      expect(preview.json.agent).toMatchObject({ kind: 'agent', name: 'ModBot', operator: { name: 'Example Labs' }, requests: ['post.read', 'post.hide'] });
      expect(preview.json.grant).toBeUndefined();
      expect((await call('GET', `${c.path}/agents`)).json.agents).toEqual([]);

      const exp = now.t + 30 * 86400;
      const grant = (body: object, as = c.owner): Promise<Reply> => call('POST', `${c.path}/grants`, { as, body: { agent: MODBOT, exp, ...body } });
      expect((await grant({ scope: ['post.hide;in=general'] }, member)).status).toBe(403);
      for (const never of ['role.manage', 'agent.grant', 'community.export', 'community.move']) {
        expect((await grant({ scope: [never] })).status, never).toBe(403);
      }
      expect((await grant({ scope: ['post.hide;in=nowhere'] })).status).toBe(400);
      expect((await grant({ scope: ['post.hide;max=5USD'] })).status).toBe(400);
      expect((await grant({ scope: ['made.up'] })).status).toBe(400);
      expect((await grant({ scope: [] })).status).toBe(400);
      expect((await grant({ scope: ['post.hide'], exp: now.t + 91 * 86400 })).status).toBe(400);
      expect((await grant({ scope: ['post.hide'], exp: now.t })).status).toBe(400);
      expect((await grant({ scope: ['post.hide'], agent: 'https://agents.example/unknown' })).status).toBe(401);

      const { jwt, jti } = await c.install(['post.read;in=general', 'post.hide;in=general;uses=100']);
      expect(jwt.split('.')).toHaveLength(3);
      const listed = await call('GET', `${c.path}/agents`);
      expect(listed.json.agents).toEqual([
        { kind: 'agent', name: 'ModBot', agent: MODBOT, operator: 'Example Labs', grant: jti, actions: ['post.read', 'post.hide'], channels: ['general'], exp },
      ]);
      expect(JSON.stringify(listed.json)).not.toContain(jwt);
      const stored = await store.transaction((tx) => tx.grant(jti));
      expect(JSON.stringify(stored)).not.toContain(jwt);
      expect(JSON.stringify(await c.events(c.owner))).not.toContain(jwt);
    });

    it('lets a bot hide a post in one channel and refuses it everywhere else', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const mod = await c.join('max', 'moderator');
      const { agent, jti } = await c.install(['post.read;in=general', 'post.hide;in=general;uses=100']);
      const spam = await c.post(mia, 'general', 'Buy followers now');
      const meme = await c.post(mia, 'memes', 'Buy followers now');

      // Reading: the one channel it was granted, and it has to name it.
      const read = await agent.fetch(`${ORIGIN}${c.path}/events?channel=general&limit=200`, { method: 'GET', scope: 'post.read;in=general' });
      expect(read.response.status).toBe(200);
      expect(read.receipt).toBeUndefined();
      const seen = (await read.response.json()).events as CommunityEvent[];
      expect(seen.filter((e) => 'id' in e).map((e) => e.channel)).toEqual(['general']);
      expect(seen.some((e) => e.id === spam.id && (e.body as { text: string }).text === 'Buy followers now')).toBe(true);
      expect(JSON.stringify(seen)).not.toContain(meme.id);
      expect(await verifyChain(seen, { keys: [hostJwk] })).toEqual({ ok: true });
      const unscoped = await agent.fetch(`${ORIGIN}${c.path}/events`, { method: 'GET', scope: 'post.read;in=general' });
      expect(unscoped.response.status).toBe(403);

      // Hiding in general: allowed, with a receipt.
      const done = await hide(agent, c, spam.id);
      expect(done.response.status).toBe(200);
      expect(done.receipt).toMatchObject({ iss: ORIGIN, agent: MODBOT, grant: jti, status: 200, community: c.id, action: 'post.hide;in=general;uses=1' });
      const hidden = (await done.response.json()).event as CommunityEvent;
      expect(hidden).toMatchObject({ type: 'post.hidden', author: MODBOT, author_kind: 'agent', channel: 'general', body: { target: spam.id, reason: 'spam', grant: jti } });
      expect(done.receipt?.event).toBe(hidden.id);

      // The same in memes: refused, and the answer names the action it would need.
      const refused = await hide(agent, c, meme.id, 'post.hide;in=memes');
      expect(refused.response.status).toBe(403);
      expect(refused.response.headers.get('WWW-Authenticate')).toBe('aittps error="insufficient_scope", action="post.hide"');
      expect(refused.response.headers.get('Content-Type')).toBe('application/aittps-error+json');
      expect(await refused.response.json()).toMatchObject({ error: 'insufficient_scope', required: 'post.hide;in=memes' });
      // Claiming general for a post that is really in memes does not work either.
      expect((await hide(agent, c, meme.id)).response.status).toBe(403);

      // Removing a member: never granted.
      const miaId = (await store.transaction((tx) => tx.memberByAccount(c.id, `acct_${mia}`)))!.id;
      const remove = await agent.fetch(`${ORIGIN}${c.path}/members/${miaId}/remove`, {
        method: 'POST', body: '{"reason":"x"}', headers: { 'Content-Type': 'application/json' }, scope: 'member.remove',
      });
      expect(remove.response.status).toBe(403);
      expect((await remove.response.json()).error).toBe('insufficient_scope');
      // Endpoints that are for people only.
      const grantSelf = await agent.fetch(`${ORIGIN}${c.path}/grants`, { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' }, scope: 'agent.grant' });
      expect(grantSelf.response.status).toBe(403);

      // What people see.
      const forMia = await c.events(mia);
      expect(forMia.find((e) => e.id === spam.id)?.body).toBeUndefined();
      expect(forMia.find((e) => e.id === meme.id)?.body).toEqual({ text: 'Buy followers now' });
      expect((await c.events(mod)).find((e) => e.id === spam.id)?.body).toEqual({ text: 'Buy followers now' });
      expect(await verifyChain(await c.events(mia), { keys: [hostJwk] })).toEqual({ ok: true });

      // Receipts are kept for moderators.
      const receipts = await call('GET', `${c.path}/receipts`, { as: mod });
      expect(receipts.json.receipts).toHaveLength(1);
      expect(await verifyReceipt(receipts.json.receipts[0].receipt, { keys: [hostJwk] })).toMatchObject({ event: hidden.id });
      expect((await call('GET', `${c.path}/receipts`, { as: mia })).status).toBe(403);

      // Revoke: the next request is refused.
      expect((await call('DELETE', `${c.path}/grants/${jti}`, { as: mia })).status).toBe(403);
      expect((await call('DELETE', `${c.path}/grants/${jti}`, { as: c.owner })).status).toBe(200);
      const after = await hide(agent, c, (await c.post(mia, 'general', 'Buy followers now')).id);
      expect(after.response.status).toBe(401);
      expect(after.response.headers.get('WWW-Authenticate')).toBe('aittps error="revoked"');
      expect((await call('GET', `${c.path}/agents`)).json.agents).toEqual([]);
      expect((await call('DELETE', `${c.path}/grants/${jti}`, { as: c.owner })).status).toBe(400);
      expect(await verifyChain(await c.events(c.owner), { keys: [hostJwk] })).toEqual({ ok: true });
    });

    it('20 parallel requests on a grant with uses=5 succeed exactly 5 times', async () => {
      const c = await community();
      const { agent } = await c.install(['post.create;in=general;uses=5']);
      const before = (await c.events(c.owner)).length;
      const results = await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
          agent.fetch(`${ORIGIN}${c.path}/channels/general/posts`, {
            method: 'POST', body: JSON.stringify({ text: `post ${i}` }), headers: { 'Content-Type': 'application/json' }, scope: 'post.create;in=general',
          }),
        ),
      );
      const statuses = results.map((r) => r.response.status);
      expect(statuses.filter((s) => s === 201)).toHaveLength(5);
      expect(statuses.filter((s) => s === 403)).toHaveLength(15);
      const refused = results.find((r) => r.response.status === 403)!;
      expect((await refused.response.json()).error).toBe('uses_exhausted');
      expect(results.filter((r) => r.receipt).length).toBe(5);
      const events = await c.events(c.owner);
      expect(events.length - before).toBe(5);
      expect(await verifyChain(events, { keys: [hostJwk] })).toEqual({ ok: true });
      // One request may spend several uses, but never more than are left.
      const more = await c.install(['post.create;in=general;uses=3']);
      const spend = (uses: number) =>
        more.agent.fetch(`${ORIGIN}${c.path}/channels/general/posts`, {
          method: 'POST', body: '{"text":"x"}', headers: { 'Content-Type': 'application/json' }, scope: `post.create;in=general;uses=${uses}`,
        });
      expect((await spend(2)).response.status).toBe(201);
      expect((await spend(2)).response.status).toBe(403);
      expect((await spend(1)).response.status).toBe(201);
      expect((await spend(1)).response.status).toBe(403);
    });

    it('an action that fails spends no uses', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const { agent } = await c.install(['post.hide;in=general;uses=1']);
      const post = await c.post(mia, 'general', 'Buy followers now');
      expect((await hide(agent, c, 'evt_doesnotexist')).response.status).toBe(404);
      // Olive is the owner. An agent ranks below a moderator, so this is refused after the scope check.
      const olive = await c.post(c.owner, 'general', 'From the owner');
      expect((await hide(agent, c, olive.id)).response.status).toBe(403);
      expect((await hide(agent, c, post.id)).response.status).toBe(200);
      const again = await hide(agent, c, (await c.post(mia, 'general', 'more spam')).id);
      expect(again.response.status).toBe(403);
      expect((await again.response.json()).error).toBe('uses_exhausted');
    });

    it('a retry with the same Idempotency-Key acts once', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const { agent } = await c.install(['post.hide;in=general;uses=100', 'post.create;in=general']);
      const post = await c.post(mia, 'general', 'Buy followers now');
      const key = { 'Idempotency-Key': 'retry-1' };
      const first = await hide(agent, c, post.id, undefined, key);
      const second = await hide(agent, c, post.id, undefined, key);
      expect(first.response.status).toBe(200);
      expect(second.response.status).toBe(200);
      expect((await second.response.json()).event.id).toBe((await first.response.json()).event.id);
      // Each attempt gets a receipt bound to its own request, and both name the one event.
      expect(second.receipt?.event).toBe(first.receipt?.event);
      expect(second.receipt?.req).not.toBe(first.receipt?.req);
      expect(second.receipt?.jti).not.toBe(first.receipt?.jti);
      expect((await c.events(c.owner)).filter((e) => e.type === 'post.hidden')).toHaveLength(1);
      // Without the key, hiding the same post again is an error.
      expect((await hide(agent, c, post.id)).response.status).toBe(400);
      // The same key for a different request is refused.
      const other = await c.post(mia, 'general', 'different post');
      expect((await hide(agent, c, other.id, undefined, key)).response.status).toBe(400);

      const create = (text: string) =>
        agent.fetch(`${ORIGIN}${c.path}/channels/general/posts`, {
          method: 'POST', body: JSON.stringify({ text }), headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'post-1' }, scope: 'post.create;in=general',
        });
      const parallel = await Promise.all(Array.from({ length: 6 }, () => create('only once')));
      expect(parallel.map((r) => r.response.status)).toEqual(Array(6).fill(201));
      expect((await c.events(c.owner)).filter((e) => (e.body as { text?: string } | undefined)?.text === 'only once')).toHaveLength(1);
      expect((await create('changed body')).response.status).toBe(400);
      // After 24 hours the key can be used again.
      now.t += 24 * 3600 + 1;
      expect((await create('a new day')).response.status).toBe(201);
    });

    it('refuses requests that mix or lack credentials, or name another version', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const { agent } = await c.install(['post.create;in=general']);
      const both = await agent.fetch(`${ORIGIN}${c.path}/channels/general/posts`, {
        method: 'POST', body: '{"text":"x"}', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mia}` }, scope: 'post.create;in=general',
      });
      expect(both.response.status).toBe(400);
      expect((await both.response.json()).error).toBe('invalid_request');

      const post = { body: { text: 'hello' } };
      expect((await call('POST', `${c.path}/channels/general/posts`, post)).status).toBe(401);
      expect((await call('POST', `${c.path}/channels/general/posts`, { ...post, as: mia, csrf: false })).status).toBe(403);
      expect((await call('POST', `${c.path}/channels/general/posts`, { ...post, as: session('stranger') })).status).toBe(403);
      const versioned = await call('POST', `${c.path}/channels/general/posts`, { ...post, as: mia, headers: { 'Aittps-Version': 'communities/2' } });
      expect(versioned.status).toBe(400);
      expect(versioned.json).toMatchObject({ error: 'unsupported_version', supported: ['communities/1'] });
      expect((await call('POST', `${c.path}/channels/general/posts`, { ...post, as: mia, headers: { 'Aittps-Version': 'communities/1' } })).status).toBe(201);
      expect((await call('POST', `${c.path}/channels/general/posts`, { as: mia, body: '{"text":"a","text":"b"}' })).status).toBe(400);
      expect((await call('POST', `${c.path}/channels/general/posts`, { as: mia, body: '[]' })).status).toBe(400);
      expect((await call('POST', `${c.path}/channels/general/posts`, { as: mia, body: JSON.stringify({ text: 'x'.repeat(70_000) }) })).status).toBe(400);
    });

    it('takes reports from anyone, and acts at once on child safety', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const mod = await c.join('max', 'moderator');
      const post = await c.post(mia, 'general', 'something awful');
      const report = (body: object, ip?: string): Promise<Reply> => call('POST', `${c.path}/report`, ip ? { body, ip } : { body });

      expect((await report({ target: post.id, reason: 'spam', details: 'looks like a bot', contact: 'someone@example.org' })).status).toBe(201);
      expect((await report({ target: post.id, reason: 'made_up' })).status).toBe(400);
      expect((await report({ target: 'evt_doesnotexist', reason: 'spam' })).status).toBe(404);
      expect((await c.events(mod)).find((e) => e.id === post.id)?.body).toBeDefined();
      // Reports never enter the event log.
      expect((await c.events(c.owner)).some((e) => e.type.startsWith('report'))).toBe(false);

      const alertsBefore = alerts.length;
      expect((await report({ target: post.id, reason: 'child_safety' })).status).toBe(201);
      expect(alerts.length).toBe(alertsBefore + 1);
      expect(alerts[alerts.length - 1]).toMatchObject({ community: c.id, target: post.id });
      // Hidden straight away, and moderators are skipped.
      for (const who of [mia, mod, c.owner]) expect((await c.events(who)).find((e) => e.id === post.id)?.body).toBeUndefined();
      expect(await verifyChain(await c.events(mod), { keys: [hostJwk] })).toEqual({ ok: true });

      // Limited by IP.
      const flood = [];
      for (let i = 0; i < 5; i++) flood.push(await report({ target: post.id, reason: 'spam' }, '192.0.2.77'));
      expect(flood.map((r) => r.status)).toEqual([201, 201, 201, 429, 429]);
      expect(Number(flood[4]!.headers.get('Retry-After'))).toBeGreaterThan(0);
    });

    it('lets only host staff take content down, with a legal hold that can restore it', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const staff = session('staff', { staff: true });
      const post = await c.post(mia, 'general', 'a copied song lyric');
      const reported = await call('POST', `${c.path}/report`, { body: { target: post.id, reason: 'copyright' } });
      const body = { target: post.id, reason: 'copyright claim 123', report: reported.json.report, legal_hold: true };

      expect((await call('POST', `${c.path}/takedowns`, { as: c.owner, body })).status).toBe(403);
      expect((await call('POST', `${c.path}/takedowns`, { body })).status).toBe(401);
      const auditBefore = audit.length;
      const down = await call('POST', `${c.path}/takedowns`, { as: staff, body });
      expect(down.status, JSON.stringify(down.json)).toBe(200);
      expect(down.json.event).toMatchObject({ type: 'takedown.applied', author: ORIGIN, body: { target: post.id } });
      expect(audit.slice(auditBefore).map((a) => a.action)).toEqual(['legal_hold.placed', 'takedown.applied']);

      // Gone from the API for everyone, and from the stored row.
      expect(JSON.stringify(await c.events(c.owner))).not.toContain('copied song lyric');
      expect(await store.transaction((tx) => tx.event(post.id))).toMatchObject({ body: null, body_salt: null });
      expect(JSON.stringify(await store.transaction((tx) => tx.legalHold(post.id)))).not.toContain('copied song lyric');
      expect(await store.transaction((tx) => tx.report(reported.json.report))).toMatchObject({ status: 'upheld' });
      // Counted against the account, for a repeat-offender policy.
      expect(await store.transaction((tx) => tx.addCopyrightStrike(`acct_${mia}`))).toBe(2);
      expect(await verifyChain(await c.events(c.owner), { keys: [hostJwk] })).toEqual({ ok: true });

      expect((await call('POST', `${c.path}/takedowns/${post.id}/reverse`, { as: c.owner, body: { reason: 'counter-notice' } })).status).toBe(403);
      const back = await call('POST', `${c.path}/takedowns/${post.id}/reverse`, { as: staff, body: { reason: 'counter-notice upheld' } });
      expect(back.json).toMatchObject({ restored: true, event: { type: 'takedown.reversed' } });
      expect((await c.events(mia)).find((e) => e.id === post.id)?.body).toEqual({ text: 'a copied song lyric' });
      expect(await verifyChain(await c.events(mia), { keys: [hostJwk] })).toEqual({ ok: true });

      // Without a hold, the content is gone for good.
      const second = await c.post(mia, 'general', 'gone forever');
      await call('POST', `${c.path}/takedowns`, { as: staff, body: { target: second.id, reason: 'illegal' } });
      const gone = await call('POST', `${c.path}/takedowns/${second.id}/reverse`, { as: staff, body: { reason: 'mistake' } });
      expect(gone.json.restored).toBe(false);
      expect((await c.events(c.owner)).find((e) => e.id === second.id)?.body).toBeUndefined();
    });

    it('exports a community the owner can verify, with no account IDs or erased text', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const { agent, jwt } = await c.install(['post.hide;in=general;uses=100']);
      await c.post(mia, 'general', 'a post that stays');
      const spam = await c.post(mia, 'general', 'Buy followers now');
      await hide(agent, c, spam.id);
      const erased = await c.post(mia, 'memes', 'text that gets erased');
      expect((await call('DELETE', `${c.path}/posts/${erased.id}`, { as: mia })).status).toBe(200);
      const taken = await c.post(mia, 'memes', 'text that gets taken down');
      await call('POST', `${c.path}/takedowns`, { as: session('staff', { staff: true }), body: { target: taken.id, reason: 'illegal', legal_hold: true } });
      await call('POST', `${c.path}/report`, { body: { target: spam.id, reason: 'spam', contact: 'reporter@example.org' } });

      expect((await call('POST', `${c.path}/exports`, { as: mia })).status).toBe(403);
      // The owner must sign in again first.
      sessions.get(c.owner)!.authenticatedAt = now.t - 301;
      expect((await call('POST', `${c.path}/exports`, { as: c.owner })).status).toBe(403);
      sessions.get(c.owner)!.authenticatedAt = now.t;
      const made = await call('POST', `${c.path}/exports`, { as: c.owner });
      expect(made.status, JSON.stringify(made.json)).toBe(201);
      expect(made.json.expires).toBe(now.t + 86400);
      expect(made.json.url).toBe(`${ORIGIN}${c.path}/exports/${made.json.id}`);

      expect((await call('GET', `${c.path}/exports/${made.json.id}`, { as: mia })).status).toBe(403);
      const file = await call('GET', `${c.path}/exports/${made.json.id}`, { as: c.owner });
      expect(file.status).toBe(200);
      expect(file.headers.get('Content-Type')).toBe('application/x-ndjson');
      expect(file.headers.get('Content-Encoding')).toBe('gzip');

      expect(await verifyExport(file.bytes, { keys: [hostJwk] })).toMatchObject({ ok: true, community: c.id });
      const text = new TextDecoder().decode(await gunzip(file.bytes));
      const lines = text.trimEnd().split('\n').map((line) => JSON.parse(line));
      expect(lines[0]).toMatchObject({ kind: 'manifest', version: 'communities/1', community: c.id });
      expect(lines[lines.length - 1].kind).toBe('signature');
      expect(lines.filter((l) => l.kind === 'member').every((m) => Object.keys(m).sort().join() === 'display_name,id,kind,role')).toBe(true);
      expect(lines.filter((l) => l.kind === 'channel').map((l) => l.id)).toEqual(['general', 'memes']);
      expect(lines.filter((l) => l.kind === 'agent')).toHaveLength(1);
      expect(text).toContain('a post that stays');
      for (const secret of ['acct_', 'account_id', 'text that gets erased', 'text that gets taken down', 'reporter@example.org', jwt, 'issued_by']) {
        expect(text, secret.slice(0, 20)).not.toContain(secret);
      }
      // Any change to the file is detected, and so is a signature from another key.
      expect((await verifyExport(text.replace('a post that stays', 'a post that strays'), { keys: [hostJwk] })).ok).toBe(false);
      expect((await verifyExport(text.replace(/\n[^\n]*"kind":"member"[^\n]*\n/, '\n'), { keys: [hostJwk] })).ok).toBe(false);
      expect((await verifyExport(text, { keys: [(await generateSigningKey('host-2026-1')).jwk] })).ok).toBe(false);
      // Download links expire after 24 hours.
      now.t += 86400;
      expect((await call('GET', `${c.path}/exports/${made.json.id}`, { as: c.owner })).status).toBe(404);
    });

    it('hides a private community from everyone but its members', async () => {
      const c = await community({ private: true });
      const outsider = session('outsider');
      const post = await c.post(c.owner, 'general', 'members only');
      const accept = { Accept: 'application/aittps-community+json' };
      for (const as of [undefined, outsider]) {
        const opts = as ? { as } : {};
        expect((await call('GET', c.path, { ...opts, headers: accept })).status).toBe(404);
        expect((await call('GET', `${c.path}/agents`, opts)).status).toBe(404);
        expect((await call('POST', `${c.path}/report`, { ...opts, body: { target: post.id, reason: 'spam' } })).status).toBe(404);
        expect((await call('POST', `${c.path}/members`, { ...opts, as: outsider, body: { display_name: 'x' } })).status).toBe(404);
        expect((await call('GET', `${c.path}/events`, { as: outsider })).status).toBe(404);
      }
      expect((await call('GET', c.path, { as: c.owner, headers: accept })).status).toBe(200);
      // An agent installed in another community may not learn this one exists.
      const other = await community();
      const { agent } = await other.install(['post.read']);
      const probe = await agent.fetch(`${ORIGIN}${c.path}/events`, { method: 'GET', scope: 'post.read' });
      expect(probe.response.status).toBe(404);
      // And a grant for one community is no use in another public one.
      const third = await community();
      const cross = await agent.fetch(`${ORIGIN}${third.path}/events`, { method: 'GET', scope: 'post.read' });
      expect(cross.response.status).toBe(401);
      expect((await cross.response.json()).error).toBe('invalid_grant');
    });

    it('moves a community only on the owner key, then makes it read-only and redirects', async () => {
      const c = await community();
      const mia = await c.join('mia');
      const admin = await c.join('ada', 'admin');
      const move = { community: c.id, from: `${ORIGIN}${c.path}`, to: 'https://elsewhere.example/c/demo', time: now.t };
      const send = (body: object, as = c.owner): Promise<Reply> => call('POST', `${c.path}/move`, { as, body });
      const sig = await signMove(move, c.ownerKey);
      const stranger = await generateSigningKey('owner-1');

      expect((await send({ move, owner_sig: { kid: 'owner-1', sig } }, admin)).status).toBe(403);
      expect((await send({ move, owner_sig: { kid: 'owner-1', sig: await signMove(move, stranger.key) } })).status).toBe(403);
      expect((await send({ move: { ...move, to: 'https://attacker.example/c/demo' }, owner_sig: { kid: 'owner-1', sig } })).status).toBe(403);
      expect((await send({ move: { ...move, time: now.t - 301 }, owner_sig: { kid: 'owner-1', sig: await signMove({ ...move, time: now.t - 301 }, c.ownerKey) } })).status).toBe(400);
      const plain = { ...move, to: 'http://elsewhere.example/c/demo' };
      expect((await send({ move: plain, owner_sig: { kid: 'owner-1', sig: await signMove(plain, c.ownerKey) } })).status).toBe(400);

      const moved = await send({ move, owner_sig: { kid: 'owner-1', sig } });
      expect(moved.status, JSON.stringify(moved.json)).toBe(200);
      expect(moved.json.event).toMatchObject({ type: 'community.moved', body: { move } });

      const redirect = await call('GET', c.path, { headers: { Accept: 'application/aittps-community+json' } });
      expect(redirect.status).toBe(308);
      expect(redirect.headers.get('Location')).toBe('https://elsewhere.example/c/demo');
      expect((await call('POST', `${c.path}/channels/general/posts`, { as: mia, body: { text: 'too late' } })).status).toBe(403);
      // It can still be read and exported.
      expect(await verifyChain(await c.events(mia), { keys: [hostJwk] })).toEqual({ ok: true });
      expect((await call('POST', `${c.path}/exports`, { as: c.owner })).status).toBe(201);
    });

    it('tells the remaining admins when a grant outlives its issuer', async () => {
      const notices: string[] = [];
      host.env.notifyAdmins = (_community, message) => notices.push(message);
      const c = await community();
      const ada = await c.join('ada', 'admin');
      const granted = await call('POST', `${c.path}/grants`, { as: ada, body: { agent: MODBOT, scope: ['post.read'], exp: now.t + 86400 } });
      expect(granted.status).toBe(201);
      const adaId = (await store.transaction((tx) => tx.memberByAccount(c.id, `acct_${ada}`)))!.id;
      await call('POST', `${c.path}/members/${adaId}/role`, { as: c.owner, body: { role: 'member' } });
      expect(notices).toHaveLength(1);
      expect(notices[0]).toContain(granted.json.jti);
      // The grant stays active.
      expect((await call('GET', `${c.path}/agents`)).json.agents).toHaveLength(1);
      delete host.env.notifyAdmins;
    });

    describe('grant requests (aittps/1.1)', () => {
      const requester = (): GrantRequester =>
        createGrantRequester({ id: MODBOT, key: agentKey, clock: () => now.t, sleep: async () => {}, fetch: (req) => host.fetch(req, { ip: '203.0.113.9' }) });
      const ask = (c: Community, scope: string[], extra: object = {}) =>
        requester().request({ resource: `${ORIGIN}${c.path}`, scope, ...extra });

      it('advertises the endpoint and the actions in the host document', async () => {
        const doc = parseHostDocument(JSON.stringify((await call('GET', '/.well-known/aittps')).json), ORIGIN);
        expect(doc.grant_requests).toBe(`${ORIGIN}/aittps/grant-requests`);
        expect(doc.actions).toContainEqual({ name: 'post.hide', description: 'Hide posts from members. Moderators can still see them.' });
        expect(doc.actions).toContainEqual({ name: 'community.move', description: 'Move the community to another host.', never_for_agents: true });
      });

      it('an agent asks, a person approves part of it, and the agent collects a working grant', async () => {
        const c = await community();
        const mia = await c.join('mia');
        const before = (await c.events(c.owner)).length;

        const asked = await ask(c, ['post.read;in=general', 'post.hide;in=general;uses=100', 'post.create;in=general'], {
          reason: 'I hide spam posts.',
          lifetime: 30 * 86400,
        });
        expect(asked).toMatchObject({ status: 'pending', resource: `${ORIGIN}${c.path}`, interval: 5, expires: now.t + 7 * 86400 });
        expect(asked.approve).toBe(`${ORIGIN}${c.path}/grant-requests/${asked.id}`);
        expect(asked.grant).toBeUndefined();
        // Asking grants nothing and is not an event in the community.
        expect((await call('GET', `${c.path}/agents`)).json.agents).toEqual([]);
        expect((await c.events(c.owner)).length).toBe(before);
        expect((await requester().check(asked)).status).toBe('pending');

        // Only someone who can install agents sees the request.
        expect((await call('GET', `${c.path}/grant-requests`, { as: mia })).status).toBe(403);
        expect((await call('GET', `${c.path}/grant-requests`)).status).toBe(401);
        const list = await call('GET', `${c.path}/grant-requests`, { as: c.owner });
        expect(list.json.requests).toEqual([
          expect.objectContaining({ id: asked.id, status: 'pending', agent: MODBOT, name: 'ModBot', operator: 'Example Labs', reason: 'I hide spam posts.', lifetime: 30 * 86400 }),
        ]);
        const screen = await call('GET', `${c.path}/grant-requests/${asked.id}`, { as: c.owner });
        expect(screen.json.agent).toMatchObject({ kind: 'agent', id: MODBOT, name: 'ModBot', operator: { name: 'Example Labs' } });
        expect(JSON.stringify(list.json) + JSON.stringify(screen.json)).not.toContain('acct_');

        const decide = (what: string, body: object, as = c.owner): Promise<Reply> =>
          call('POST', `${c.path}/grant-requests/${asked.id}/${what}`, { as, body });
        const exp = now.t + 30 * 86400;
        expect((await decide('approve', { exp }, mia)).status).toBe(403);
        // More than was asked for is refused: another channel, another action, more uses, no limit.
        for (const wider of ['post.hide;in=memes', 'member.mute', 'post.hide;in=general;uses=101', 'post.hide;in=general', 'post.read']) {
          expect((await decide('approve', { exp, scope: [wider] })).status, wider).toBe(403);
        }
        expect((await decide('approve', { exp: now.t + 91 * 86400 })).status).toBe(400);
        expect((await c.events(c.owner)).length).toBe(before);

        // Less than was asked for is fine.
        const approved = await decide('approve', { exp, scope: ['post.read;in=general', 'post.hide;in=general;uses=10'] });
        expect(approved.status, JSON.stringify(approved.json)).toBe(200);
        expect(approved.json).toMatchObject({ request: { status: 'approved' }, scope: ['post.read;in=general', 'post.hide;in=general;uses=10'], exp });
        // The person who approves is never shown the token.
        expect(JSON.stringify(approved.json)).not.toContain('eyJ');
        expect((await decide('approve', { exp })).status).toBe(400);
        expect((await decide('deny', {})).status).toBe(400);
        expect((await c.events(c.owner)).filter((e) => e.type === 'agent.granted')).toHaveLength(1);
        // Nothing stored holds the token either.
        expect(JSON.stringify(await store.transaction((tx) => tx.grantRequest(asked.id)))).not.toContain('eyJ');

        const collected = await requester().wait(asked);
        expect(collected).toMatchObject({ status: 'approved', granted: ['post.read;in=general', 'post.hide;in=general;uses=10'] });
        // Asking again gives the same token, signed again from the stored claims.
        expect((await requester().check(asked)).grant).toBe(collected.grant);

        const agent = createAgent({ id: MODBOT, key: agentKey, grant: collected.grant as string, clock: () => now.t, fetch: (req) => host.fetch(req, { ip: '203.0.113.9' }) });
        const spam = await c.post(mia, 'general', 'Buy followers now');
        const done = await hide(agent, c, spam.id);
        expect(done.response.status).toBe(200);
        expect(done.receipt).toMatchObject({ grant: approved.json.jti, status: 200 });
        // The part that was not approved does not work.
        const post = await agent.fetch(`${ORIGIN}${c.path}/channels/general/posts`, {
          method: 'POST', body: '{"text":"hi"}', headers: { 'Content-Type': 'application/json' }, scope: 'post.create;in=general',
        });
        expect(post.response.status).toBe(403);

        // After an hour the request is over. The grant the agent already holds still works.
        now.t += 3601;
        const late = await requester().check(asked);
        expect(late.status).toBe('expired');
        expect(late.grant).toBeUndefined();
        expect((await hide(agent, c, (await c.post(mia, 'general', 'Buy followers now')).id)).response.status).toBe(200);
      });

      it('a denied or lapsed request never yields a grant', async () => {
        const c = await community();
        const denied = await ask(c, ['post.read']);
        expect((await call('POST', `${c.path}/grant-requests/${denied.id}/deny`, { as: c.owner, body: {} })).json.request.status).toBe('denied');
        expect(await requester().wait(denied)).toMatchObject({ status: 'denied' });
        expect((await call('POST', `${c.path}/grant-requests/${denied.id}/approve`, { as: c.owner, body: { exp: now.t + 86400 } })).status).toBe(400);

        // A new request can follow a decided one, but two cannot wait at once.
        const second = await ask(c, ['post.read']);
        await expect(ask(c, ['post.read;in=general'])).rejects.toMatchObject({ code: 'invalid_request' });
        now.t += 7 * 86400;
        expect((await requester().check(second)).status).toBe('expired');
        expect((await call('POST', `${c.path}/grant-requests/${second.id}/approve`, { as: c.owner, body: { exp: now.t + 86400 } })).status).toBe(400);

        // Approved, then revoked before the agent collected it.
        const third = await ask(c, ['post.read']);
        const approved = await call('POST', `${c.path}/grant-requests/${third.id}/approve`, { as: c.owner, body: { exp: now.t + 86400 } });
        expect((await call('DELETE', `${c.path}/grants/${approved.json.jti}`, { as: c.owner })).status).toBe(200);
        const after = await requester().check(third);
        expect(after.status).toBe('expired');
        expect(after.grant).toBeUndefined();
        expect((await call('GET', `${c.path}/agents`)).json.agents).toEqual([]);
      });

      it('two people approving at once issue one grant', async () => {
        const c = await community();
        const ada = await c.join('ada', 'admin');
        const asked = await ask(c, ['post.read']);
        const results = await Promise.all(
          [c.owner, ada, c.owner, ada].map((as) =>
            call('POST', `${c.path}/grant-requests/${asked.id}/approve`, { as, body: { exp: now.t + 86400 } }),
          ),
        );
        expect(results.map((r) => r.status).sort()).toEqual([200, 400, 400, 400]);
        expect((await call('GET', `${c.path}/agents`)).json.agents).toHaveLength(1);
        expect((await c.events(c.owner)).filter((e) => e.type === 'agent.granted')).toHaveLength(1);
        expect(await verifyChain(await c.events(c.owner), { keys: [hostJwk] })).toEqual({ ok: true });
      });

      it('refuses requests it should never show a person', async () => {
        const c = await community();
        const hidden = await community({ private: true });
        for (const never of ['role.manage', 'agent.grant', 'community.export', 'community.move']) {
          await expect(ask(c, [never]), never).rejects.toMatchObject({ code: 'forbidden' });
        }
        await expect(ask(c, ['post.hide;in=nowhere'])).rejects.toMatchObject({ code: 'invalid_request' });
        await expect(ask(c, ['made.up'])).rejects.toMatchObject({ code: 'invalid_request' });
        await expect(ask(c, ['post.hide;max=5USD'])).rejects.toMatchObject({ code: 'invalid_request' });
        await expect(ask(c, ['post.hide;colour=red'])).rejects.toMatchObject({ code: 'invalid_scope' });
        await expect(ask(c, [])).rejects.toMatchObject({ code: 'invalid_request' });
        await expect(ask(c, ['post.read'], { reason: 'line one\nline two' })).rejects.toMatchObject({ code: 'invalid_request' });
        await expect(ask(c, ['post.read'], { lifetime: 91 * 86400 })).rejects.toMatchObject({ code: 'invalid_request' });
        await expect(ask(c, ['post.read'], { extra: true })).rejects.toMatchObject({ code: 'invalid_request' });
        // A private community looks like one that does not exist.
        await expect(ask(hidden, ['post.read'])).rejects.toMatchObject({ code: 'not_found' });
        await expect(requester().request({ resource: `${ORIGIN}/c/does-not-exist`, scope: ['post.read'] })).rejects.toMatchObject({ code: 'not_found' });
        await expect(requester().request({ resource: ORIGIN, scope: ['post.read'] })).rejects.toMatchObject({ code: 'not_found' });
        expect((await call('GET', `${c.path}/grant-requests`, { as: c.owner })).json.requests).toEqual([]);
      });

      it('only takes a signed request with no grant, and only from the agent that asked', async () => {
        const c = await community();
        const { jwt } = await c.install(['post.read']);
        const url = `${ORIGIN}/aittps/grant-requests`;
        const body = JSON.stringify({ resource: `${ORIGIN}${c.path}`, scope: ['post.read'] });
        const post = (): Request => new Request(url, { method: 'POST', body, headers: { 'Content-Type': 'application/json' } });
        const send = async (req: Request): Promise<{ status: number; error: string }> => {
          const response = await host.fetch(req, { ip: '203.0.113.9' });
          return { status: response.status, error: ((await response.json()) as { error: string }).error };
        };

        // No signature at all.
        expect(await send(post())).toMatchObject({ status: 400, error: 'invalid_request' });
        // A request that carries a grant is a different kind of request.
        const withGrant = await signRequest(post(), { agent: MODBOT, grant: jwt, scope: 'post.read', key: agentKey, now: now.t });
        expect(await send(withGrant)).toMatchObject({ status: 400, error: 'invalid_request' });
        // Signed by a key the agent does not publish.
        const stranger = await generateSigningKey('agent-2026-1');
        expect(await send(await signIdentityRequest(post(), { agent: MODBOT, key: stranger.key, now: now.t }))).toMatchObject({ status: 401, error: 'invalid_signature' });
        // Stale, and replayed.
        expect(await send(await signIdentityRequest(post(), { agent: MODBOT, key: agentKey, now: now.t - 61 }))).toMatchObject({ status: 401, error: 'stale_request' });
        const good = await signIdentityRequest(post(), { agent: MODBOT, key: agentKey, now: now.t });
        expect((await host.fetch(good.clone(), { ip: '203.0.113.9' })).status).toBe(201);
        expect(await send(good)).toMatchObject({ status: 401, error: 'replayed' });
        // A changed body no longer matches the signature.
        const signed = await signIdentityRequest(post(), { agent: MODBOT, key: agentKey, now: now.t });
        const tampered = new Request(url, { method: 'POST', headers: signed.headers, body: body.replace('post.read', 'post.hide') });
        expect(await send(tampered)).toMatchObject({ status: 401, error: 'invalid_signature' });

        // A grant-less signature is not accepted where a grant is needed.
        const events = await signIdentityRequest(new Request(`${ORIGIN}${c.path}/events`), { agent: MODBOT, key: agentKey, now: now.t });
        expect((await send(events)).status).toBe(400);
        // Someone else's request, or one that does not exist, cannot be read.
        expect((await send(await signIdentityRequest(new Request(`${url}/grq_doesnotexist`), { agent: MODBOT, key: agentKey, now: now.t }))).status).toBe(404);
        expect((await call('GET', `/aittps/grant-requests/grq_doesnotexist`, { as: c.owner })).status).toBe(400);
      });
    });

    describe('personal agents (aittps/1.2)', () => {
      const exp = (): number => now.t + 30 * 86400;
      const mine = (jwt: string): Agent =>
        createAgent({ id: MODBOT, key: agentKey, grant: jwt, clock: () => now.t, fetch: (req) => host.fetch(req, { ip: '203.0.113.9' }) });
      const say = (agent: Agent, c: Community, text: string, channel = 'general') =>
        agent.fetch(`${ORIGIN}${c.path}/channels/${channel}/posts`, {
          method: 'POST', body: JSON.stringify({ text }), headers: { 'Content-Type': 'application/json' }, scope: `post.create;in=${channel}`,
        });

      it('a member adds their own agent, and its posts say whose agent it is', async () => {
        const c = await community();
        const mia = await c.join('mia');
        const noah = await c.join('noah');

        const preview = await call('POST', `${c.path}/my/agents`, { as: mia, body: { agent: MODBOT, preview: true } });
        expect(preview.status).toBe(200);
        expect(preview.json.agent).toMatchObject({ kind: 'agent', id: MODBOT });
        expect(preview.json.grant).toBeUndefined();

        const added = await call('POST', `${c.path}/my/agents`, {
          as: mia, body: { agent: MODBOT, scope: ['post.read;in=general', 'post.create;in=general'], exp: exp() },
        });
        expect(added.status, JSON.stringify(added.json)).toBe(201);
        const member = added.json.for as string;
        expect(member).toMatch(/^mem_/);

        const agent = mine(added.json.grant);
        const posted = await say(agent, c, 'Mia is running late.');
        expect(posted.response.status).toBe(201);
        const event = (await posted.response.json()).event as CommunityEvent;
        expect(event).toMatchObject({ type: 'post.created', author: MODBOT, author_kind: 'agent', body: { text: 'Mia is running late.', for: member } });
        expect(posted.receipt).toMatchObject({ agent: MODBOT, grant: added.json.jti, community: c.id, event: event.id });

        // It is limited to the channel it was given.
        expect((await say(agent, c, 'hi', 'memes')).response.status).toBe(403);

        // Everyone can see whose agent it is. Only its owner sees it under "my agents".
        const listed = (await call('GET', `${c.path}/agents`)).json.agents;
        expect(listed).toEqual([expect.objectContaining({ kind: 'agent', agent: MODBOT, for: member, grant: added.json.jti })]);
        expect((await call('GET', `${c.path}/my/agents`, { as: mia })).json.agents).toHaveLength(1);
        expect((await call('GET', `${c.path}/my/agents`, { as: noah })).json.agents).toEqual([]);
        const granted = (await c.events(c.owner)).find((e) => e.type === 'agent.granted');
        expect(granted).toMatchObject({ author: member, author_kind: 'human', body: { agent: MODBOT, for: member } });
        expect(JSON.stringify(listed) + JSON.stringify(added.json)).not.toContain('acct_');

        // The same agent cannot be added twice.
        const again = await call('POST', `${c.path}/my/agents`, { as: mia, body: { agent: MODBOT, scope: ['post.read'], exp: exp() } });
        expect(again.status).toBe(400);
      });

      it('a personal agent can never do more than a member, whoever adds it', async () => {
        const c = await community();
        for (const scope of ['post.hide', 'member.mute', 'member.remove', 'channel.manage', 'role.manage', 'agent.grant', 'community.export']) {
          const refused = await call('POST', `${c.path}/my/agents`, { as: c.owner, body: { agent: MODBOT, scope: [scope], exp: exp() } });
          expect(refused.status, scope).toBe(403);
        }
        expect((await call('POST', `${c.path}/my/agents`, { as: c.owner, body: { agent: MODBOT, scope: ['post.read;in=nowhere'], exp: exp() } })).status).toBe(400);
        expect((await call('POST', `${c.path}/my/agents`, { as: c.owner, body: { agent: MODBOT, scope: ['post.read'], exp: now.t + 91 * 86400 } })).status).toBe(400);
        expect((await call('GET', `${c.path}/agents`)).json.agents).toEqual([]);
        // Someone who is not a member cannot add one, and an agent cannot add one.
        const stranger = session('stranger-personal');
        expect((await call('POST', `${c.path}/my/agents`, { as: stranger, body: { agent: MODBOT, scope: ['post.read'], exp: exp() } })).status).toBe(403);
        expect((await call('POST', `${c.path}/my/agents`, { body: { agent: MODBOT, scope: ['post.read'], exp: exp() } })).status).toBe(401);
      });

      it('stops with its member: muted, removed, or taken away', async () => {
        const c = await community();
        const mia = await c.join('mia');
        const noah = await c.join('noah');
        const added = await call('POST', `${c.path}/my/agents`, { as: mia, body: { agent: MODBOT, scope: ['post.read', 'post.create'], exp: exp() } });
        expect(added.status, JSON.stringify(added.json)).toBe(201);
        const agent = mine(added.json.grant);
        const post = (text: string) =>
          agent.fetch(`${ORIGIN}${c.path}/channels/general/posts`, { method: 'POST', body: JSON.stringify({ text }), headers: { 'Content-Type': 'application/json' }, scope: 'post.create' });
        const read = () => agent.fetch(`${ORIGIN}${c.path}/events?limit=200`, { method: 'GET', scope: 'post.read' });
        expect((await post('one')).response.status).toBe(201);

        // Muting the member mutes their agent. It can still read.
        const muted = await call('POST', `${c.path}/members/${added.json.for}/mute`, { as: c.owner, body: { until: now.t + 3600, reason: 'cool off' } });
        expect(muted.status, JSON.stringify(muted.json)).toBe(200);
        expect((await post('two')).response.status).toBe(403);
        expect((await read()).response.status).toBe(200);

        // Another member cannot remove it, and cannot tell that it exists.
        expect((await call('DELETE', `${c.path}/my/agents/${added.json.jti}`, { as: noah })).status).toBe(404);

        // Removing the member ends the agent.
        const removed = await call('POST', `${c.path}/members/${added.json.for}/remove`, { as: c.owner, body: { reason: 'spam' } });
        expect(removed.status, JSON.stringify(removed.json)).toBe(200);
        const after = await read();
        expect(after.response.status).toBe(401);
        expect((await after.response.json()).error).toBe('revoked');
        expect((await call('GET', `${c.path}/agents`)).json.agents).toEqual([]);
      });

      it('a member removes their own agent, and an admin can remove anyone\'s', async () => {
        const c = await community();
        const mia = await c.join('mia');
        const first = await call('POST', `${c.path}/my/agents`, { as: mia, body: { agent: MODBOT, scope: ['post.read'], exp: exp() } });
        const agent = mine(first.json.grant);
        const read = () => agent.fetch(`${ORIGIN}${c.path}/events`, { method: 'GET', scope: 'post.read' });
        expect((await read()).response.status).toBe(200);
        const gone = await call('DELETE', `${c.path}/my/agents/${first.json.jti}`, { as: mia });
        expect(gone.status, JSON.stringify(gone.json)).toBe(200);
        expect(gone.json.event).toMatchObject({ type: 'agent.revoked', body: { agent: MODBOT, grant: first.json.jti } });
        expect((await read()).response.status).toBe(401);

        const second = await call('POST', `${c.path}/my/agents`, { as: mia, body: { agent: MODBOT, scope: ['post.read'], exp: exp() } });
        expect(second.status, JSON.stringify(second.json)).toBe(201);
        expect((await call('DELETE', `${c.path}/grants/${second.json.jti}`, { as: c.owner })).status).toBe(200);
        expect((await mine(second.json.grant).fetch(`${ORIGIN}${c.path}/events`, { method: 'GET', scope: 'post.read' })).response.status).toBe(401);
      });
    });

    describe('waiting for events (aittps/1.2)', () => {
      it('holds a read open until something happens', async () => {
        const c = await community();
        const mia = await c.join('mia');
        const { agent } = await c.install(['post.read']);
        const head = (await c.events(c.owner)).at(-1)!.seq;

        // Nothing new: it comes back empty when the wait is over.
        const started = Date.now();
        const idle = await call('GET', `${c.path}/events?after=${head}&wait=1`, { as: mia });
        expect(idle.status).toBe(200);
        expect(idle.json.events).toEqual([]);
        expect(Date.now() - started).toBeGreaterThanOrEqual(900);

        // Something new: it comes back at once with the event, for a person and for an agent.
        const waitingPerson = call('GET', `${c.path}/events?after=${head}&wait=20`, { as: mia });
        const waitingAgent = agent.fetch(`${ORIGIN}${c.path}/events?after=${head}&wait=20`, { method: 'GET', scope: 'post.read' });
        await new Promise((resolve) => setTimeout(resolve, 150));
        const before = Date.now();
        const post = await c.post(c.owner, 'general', 'hello');
        const [person, bot] = await Promise.all([waitingPerson, waitingAgent]);
        expect(Date.now() - before).toBeLessThan(5000);
        expect(person.json.events.map((e: CommunityEvent) => e.id)).toEqual([post.id]);
        expect(bot.response.status).toBe(200);
        expect(((await bot.response.json()).events as CommunityEvent[]).map((e) => e.id)).toEqual([post.id]);

        // Already behind: no waiting at all.
        const quick = Date.now();
        expect((await call('GET', `${c.path}/events?after=${head}&wait=20`, { as: mia })).json.events).toHaveLength(1);
        expect(Date.now() - quick).toBeLessThan(900);
      });

      it('refuses a wait that is too long, and too many at once', async () => {
        const c = await community();
        const head = (await c.events(c.owner)).at(-1)!.seq;
        expect((await call('GET', `${c.path}/events?wait=26`, { as: c.owner })).status).toBe(400);
        expect((await call('GET', `${c.path}/events?wait=-1`, { as: c.owner })).status).toBe(400);
        const held = [1, 2].map(() => call('GET', `${c.path}/events?after=${head}&wait=2`, { as: c.owner }));
        await new Promise((resolve) => setTimeout(resolve, 150));
        const third = await call('GET', `${c.path}/events?after=${head}&wait=2`, { as: c.owner });
        expect(third.status).toBe(429);
        for (const reply of await Promise.all(held)) expect(reply.status).toBe(200);
      });
    });

    describe('grants for other sites (aittps/1.2)', () => {
      const SHOP = 'https://shop.example';
      const exp = (): number => now.t + 30 * 86400;
      const READ = 'shop.example:order.read';
      const CANCEL = 'shop.example:order.cancel';

      /** Another site, which chose to accept grants from this host for two of its actions. */
      function shop(allow: Record<string, string[]> = { [ORIGIN]: [READ, CANCEL] }, reachable = true): Verifier {
        return createVerifier({
          origin: SHOP,
          clock: () => now.t,
          resolver: createAgentResolver({ clock: () => now.t, fetch: async () => ({ body: modbotDocument }) }),
          nonces: createMemoryNonceStore(() => now.t),
          grants: createMemoryGrantStore(),
          issuerKeys: { keys: [] },
          issuers: {
            allow,
            directory: createIssuerDirectory({
              clock: () => now.t,
              fetch: async (url) => {
                if (!reachable) throw new Error('offline');
                const reply = await host.fetch(new Request(url), { ip: '203.0.113.50' });
                return { status: reply.status, body: await reply.text() };
              },
            }),
          },
        });
      }
      const ask = async (site: Verifier, grant: string, scope: string, action = scope.split(';')[0] as string) =>
        site.verify(
          await signRequest(new Request(`${SHOP}/orders/7`, { method: 'GET' }), { agent: MODBOT, grant, scope, key: agentKey, now: now.t }),
          async () => ({ action }),
        );
      const issue = (as: string, body: object) => call('POST', '/aittps/grants', { as, body: { agent: MODBOT, exp: exp(), ...body } });

      it('a person gives their agent a grant here, and another site accepts it', async () => {
        const mia = session('mia-portable');
        const doc = parseHostDocument(JSON.stringify((await call('GET', '/.well-known/aittps')).json), ORIGIN);
        expect(doc.grant_status).toBe(`${ORIGIN}/aittps/grants`);

        const preview = await issue(mia, { preview: true });
        expect(preview.status).toBe(200);
        expect(preview.json.grant).toBeUndefined();

        const issued = await issue(mia, { audience: SHOP, scope: [READ, `${CANCEL};uses=5`] });
        expect(issued.status, JSON.stringify(issued.json)).toBe(201);
        expect(issued.json).toMatchObject({ audience: SHOP, scope: [READ, `${CANCEL};uses=5`] });
        expect(JSON.stringify(issued.json)).not.toContain('acct_');

        const site = shop();
        const verified = await ask(site, issued.json.grant, READ);
        expect(verified.grant).toMatchObject({ iss: ORIGIN, aud: SHOP, agent: MODBOT, principal: 'human', jti: issued.json.jti });
        expect(verified.grant.sub).toMatch(/^pri_/);
        expect(verified.grant.community).toBeUndefined();
        const limited = await ask(site, issued.json.grant, `${CANCEL};uses=1`);
        expect(limited.usesLimit).toBe(5);

        // What the issuer says about the grant, and nothing more.
        const status = await call('GET', `/aittps/grants/${issued.json.jti}`);
        expect(status.json).toEqual({ jti: issued.json.jti, status: 'active', exp: issued.json.exp });
        expect(status.headers.get('Content-Type')).toBe('application/aittps-grant-status+json');
        expect((await call('GET', '/aittps/grants/grt_01KD7TESTP0000000000000000')).status).toBe(404);

        // The grant is for the shop. It opens nothing here.
        const c = await community();
        const here = createAgent({ id: MODBOT, key: agentKey, grant: issued.json.grant, clock: () => now.t, fetch: (req) => host.fetch(req, { ip: '203.0.113.9' }) });
        expect((await here.fetch(`${ORIGIN}${c.path}/events`, { method: 'GET', scope: 'post.read' })).response.status).toBe(401);
      });

      it('the other site decides which issuers it trusts, and for what', async () => {
        const mia = session('mia-portable-2');
        const issued = await issue(mia, { audience: SHOP, scope: [READ, 'shop.example:order.refund'] });
        expect(issued.status, JSON.stringify(issued.json)).toBe(201);

        // An issuer the site never listed.
        await expect(ask(shop({}), issued.json.grant, READ)).rejects.toMatchObject({ code: 'invalid_grant' });
        // A listed issuer, but an action it was not listed for.
        await expect(ask(shop(), issued.json.grant, 'shop.example:order.refund')).rejects.toMatchObject({ code: 'insufficient_scope' });
        // A grant for a different site.
        const elsewhere = await issue(mia, { audience: 'https://other.example', scope: [READ] });
        await expect(ask(shop(), elsewhere.json.grant, READ)).rejects.toMatchObject({ code: 'invalid_grant' });
        // An issuer that cannot be reached is not the same as an active grant.
        await expect(ask(shop(undefined, false), issued.json.grant, READ)).rejects.toMatchObject({ code: 'invalid_grant' });
        // A community grant means nothing on another host.
        const c = await community();
        const { jwt } = await c.install(['post.read']);
        await expect(ask(shop({ [ORIGIN]: ['post.read'] }), jwt, 'post.read')).rejects.toMatchObject({ code: 'invalid_grant' });
      });

      it('taking it back here stops it there', async () => {
        const mia = session('mia-portable-3');
        const noah = session('noah-portable-3');
        const issued = await issue(mia, { audience: SHOP, scope: [READ] });
        const site = shop();
        const first = await ask(site, issued.json.grant, READ);

        // Only its owner can see it or take it back.
        expect((await call('GET', '/aittps/grants', { as: mia })).json.grants).toEqual([
          expect.objectContaining({ jti: issued.json.jti, agent: MODBOT, name: 'ModBot', audience: SHOP, scope: [READ] }),
        ]);
        expect((await call('GET', '/aittps/grants', { as: noah })).json.grants).toEqual([]);
        expect((await call('DELETE', `/aittps/grants/${issued.json.jti}`, { as: noah })).status).toBe(404);
        expect((await call('DELETE', `/aittps/grants/${issued.json.jti}`, { as: mia })).status).toBe(200);
        expect((await call('GET', `/aittps/grants/${issued.json.jti}`)).json.status).toBe('revoked');
        expect((await call('GET', '/aittps/grants', { as: mia })).json.grants).toEqual([]);

        // A site that has not asked recently is refused at once.
        await expect(ask(shop(), issued.json.grant, READ)).rejects.toMatchObject({ code: 'revoked' });
        // A site that asked a moment ago may go on for at most a minute.
        await expect(ask(site, issued.json.grant, READ)).resolves.toBeDefined();
        now.t += 61;
        await expect(ask(site, issued.json.grant, READ)).rejects.toMatchObject({ code: 'revoked' });
        await expect(site.recheck(first)).rejects.toMatchObject({ code: 'revoked' });
      });

      it('the same person is the same ID on one site and a different one elsewhere', async () => {
        const mia = session('mia-portable-4');
        const noah = session('noah-portable-4');
        const sub = async (as: string, audience: string): Promise<string> => {
          const issued = await issue(as, { audience, scope: [READ] });
          expect(issued.status, JSON.stringify(issued.json)).toBe(201);
          return JSON.parse(Buffer.from(issued.json.grant.split('.')[1], 'base64url').toString()).sub;
        };
        const a = await sub(mia, SHOP);
        expect(await sub(mia, SHOP)).toBe(a);
        expect(await sub(mia, 'https://other.example')).not.toBe(a);
        expect(await sub(noah, SHOP)).not.toBe(a);
        // The limit is per person.
        expect((await issue(mia, { audience: SHOP, scope: [READ] })).status).toBe(403);
      });

      it('refuses what it should', async () => {
        const mia = session('mia-portable-5');
        expect((await issue(mia, { audience: ORIGIN, scope: [READ] })).status).toBe(400);
        expect((await issue(mia, { audience: 'http://shop.example', scope: [READ] })).status).toBe(400);
        expect((await issue(mia, { audience: 'https://shop.example/path', scope: [READ] })).status).toBe(400);
        expect((await issue(mia, { audience: SHOP, scope: [] })).status).toBe(400);
        expect((await issue(mia, { audience: SHOP, scope: [READ, READ] })).status).toBe(400);
        expect((await issue(mia, { audience: SHOP, scope: ['not a scope'] })).status).toBe(400);
        expect((await issue(mia, { audience: SHOP, scope: [READ], exp: now.t + 91 * 86400 })).status).toBe(400);
        expect((await call('POST', '/aittps/grants', { body: { agent: MODBOT, audience: SHOP, scope: [READ], exp: exp() } })).status).toBe(401);
        expect((await call('GET', '/aittps/grants', { as: mia })).json.grants).toEqual([]);
      });
    });

    it('never logs a grant, a key, a body or a session', async () => {
      expect(logs.length).toBeGreaterThan(50);
      const text = JSON.stringify(logs);
      for (const secret of ['eyJ', 'Bearer', 'csrf-', 'Buy followers', '"d"']) expect(text).not.toContain(secret);
      expect(logs.some((l) => typeof (l as { grant?: string }).grant === 'string' && (l as { grant: string }).grant.startsWith('grt_'))).toBe(true);
    });
  });
}
