import { describe, expect, it } from 'vitest';
import {
  isActionName,
  parseActionName,
  parseGrantRequestInput,
  parseGrantRequestState,
  parseHostDocument,
  parseScope,
  scopeWithin,
} from '../src/index.ts';

const within = (narrow: string, wide: string): boolean => scopeWithin(parseScope(narrow), parseScope(wide));

describe('scopeWithin', () => {
  it('accepts the same scope or a tighter one', () => {
    expect(within('post.hide', 'post.hide')).toBe(true);
    expect(within('post.hide;in=general', 'post.hide')).toBe(true);
    expect(within('post.hide;in=general;uses=5', 'post.hide;in=general;uses=100')).toBe(true);
    expect(within('pay;max=5USD;uses=1', 'pay;max=5.00USD')).toBe(true);
    expect(within('pay;max=4.99USD', 'pay;max=5USD')).toBe(true);
    expect(within('post.hide;exp=100', 'post.hide;exp=200')).toBe(true);
  });
  it('refuses anything wider', () => {
    expect(within('post.hide', 'post.read')).toBe(false);
    expect(within('post.hide', 'post.hide;in=general')).toBe(false);
    expect(within('post.hide;in=memes', 'post.hide;in=general')).toBe(false);
    expect(within('post.hide;uses=101', 'post.hide;uses=100')).toBe(false);
    expect(within('post.hide', 'post.hide;uses=100')).toBe(false);
    expect(within('pay;max=5.01USD', 'pay;max=5USD')).toBe(false);
    expect(within('pay;max=5EUR', 'pay;max=5USD')).toBe(false);
    expect(within('pay', 'pay;max=5USD')).toBe(false);
    expect(within('post.hide;exp=201', 'post.hide;exp=200')).toBe(false);
    expect(within('post.hide', 'post.hide;exp=200')).toBe(false);
  });
});

describe('action names', () => {
  it('reads layer actions and extension actions', () => {
    expect(parseActionName('post.hide')).toEqual({ namespace: null, name: 'post.hide' });
    expect(parseActionName('shop.example:order.cancel')).toEqual({ namespace: 'shop.example', name: 'order.cancel' });
    expect(parseActionName('eu.shop.example:cart.item_add')).toEqual({ namespace: 'eu.shop.example', name: 'cart.item_add' });
  });
  it('refuses everything else', () => {
    for (const bad of ['post', 'Post.hide', 'post.', '.hide', 'post..hide', 'post.hide:x', 'example:order.cancel', 'shop.example:order',
      'SHOP.example:order.cancel', 'shop.example:order.cancel:again', 'shop.example/order.cancel', '-a.example:order.cancel', '1.2:order.cancel', '', 'a'.repeat(65)]) {
      expect(isActionName(bad), bad).toBe(false);
    }
    expect(isActionName(7)).toBe(false);
  });
});

describe('grant request messages', () => {
  const origin = 'https://host.example';
  const ok = { resource: `${origin}/c/demo`, scope: ['post.read;in=general'] };

  it('accepts a well-formed request', () => {
    expect(parseGrantRequestInput(ok, origin)).toEqual(ok);
    expect(parseGrantRequestInput({ ...ok, resource: origin, reason: 'To hide spam.', lifetime: 3600 }, origin)).toMatchObject({ lifetime: 3600 });
  });
  it('refuses a request for another host, or with anything unknown', () => {
    for (const bad of [
      { ...ok, resource: 'https://host.example.evil.test/c/demo' },
      { ...ok, resource: 'https://other.example/c/demo' },
      { ...ok, scope: [] },
      { ...ok, scope: ['post.read', 'post.read'] },
      { ...ok, scope: [7] },
      { ...ok, scope: Array(33).fill(0).map((_, i) => `post.read;in=c${i}`) },
      { ...ok, reason: '' },
      { ...ok, reason: 'x'.repeat(281) },
      { ...ok, reason: 'tab\there' },
      { ...ok, lifetime: 59 },
      { ...ok, lifetime: 1.5 },
      { ...ok, grant: 'please' },
      [],
      null,
    ]) {
      expect(() => parseGrantRequestInput(bad, origin), JSON.stringify(bad).slice(0, 60)).toThrowError();
    }
    expect(() => parseGrantRequestInput({ ...ok, scope: ['post.read;colour=red'] }, origin)).toThrowError(/constraint/i);
  });

  const state = { id: 'grq_01ABC', status: 'pending', resource: `${origin}/c/demo`, scope: ['post.read'], approve: `${origin}/c/demo/grant-requests/grq_01ABC`, expires: 2_000_000_000, interval: 5 };
  it('reads a host answer', () => {
    expect(parseGrantRequestState(JSON.stringify(state), origin)).toEqual(state);
    const approved = { ...state, status: 'approved', grant: 'a.b.c', granted: ['post.read'] };
    expect(parseGrantRequestState(JSON.stringify(approved), origin)).toEqual(approved);
  });
  it('fails closed on an answer it does not fully understand', () => {
    for (const bad of [
      { ...state, status: 'granted' },
      { ...state, status: 'approved' },
      { ...state, grant: 'a.b.c', granted: ['post.read'] },
      { ...state, status: 'approved', grant: 'a.b.c' },
      { ...state, approve: 'https://phish.example/approve' },
      { ...state, id: 'grt_01ABC' },
      { ...state, interval: 0 },
      { ...state, note: 'extra' },
    ]) {
      expect(() => parseGrantRequestState(JSON.stringify(bad), origin), JSON.stringify(bad).slice(0, 80)).toThrowError();
    }
    expect(() => parseGrantRequestState('not json', origin)).toThrowError();
  });
});

describe('host document, aittps/1.1 members', () => {
  const origin = 'https://host.example';
  const base = { version: 'aittps/1', issuer: origin, protocols: [], contact: 'a@host.example', keys: { keys: [] }, trusted_issuers: [origin], endpoints: [] };
  const parse = (extra: object) => parseHostDocument(JSON.stringify({ ...base, ...extra }), origin);

  it('still reads a document without them', () => {
    const doc = parse({});
    expect(doc.grant_requests).toBeUndefined();
    expect(doc.actions).toBeUndefined();
  });
  it('reads them, and refuses an endpoint on another host or a badly named action', () => {
    const doc = parse({ grant_requests: `${origin}/aittps/grant-requests`, actions: [{ name: 'shop.example:order.cancel', description: 'Cancel an order.', never_for_agents: true }] });
    expect(doc.grant_requests).toBe(`${origin}/aittps/grant-requests`);
    expect(doc.actions).toEqual([{ name: 'shop.example:order.cancel', description: 'Cancel an order.', never_for_agents: true }]);
    expect(() => parse({ grant_requests: 'https://other.example/aittps/grant-requests' })).toThrowError();
    expect(() => parse({ grant_requests: 7 })).toThrowError();
    expect(() => parse({ actions: [{ name: 'Order', description: 'x' }] })).toThrowError();
    expect(() => parse({ actions: [{ name: 'post.hide' }] })).toThrowError();
    expect(() => parse({ actions: [{ name: 'post.hide', description: 'x', never_for_agents: 'yes' }] })).toThrowError();
  });
});

describe('aittps/1.1 vectors', async () => {
  const { readFileSync } = await import('node:fs');
  const { vectorKey, vectors } = await import('./helpers.ts');
  const core = await import('../src/index.ts');
  const v = JSON.parse(readFileSync(new URL('../../../test/vectors/vectors-1.1.json', import.meta.url), 'utf8')) as {
    clock_now: number;
    grant_request: { method: string; url: string; body?: string; headers: Record<string, string>; signature_base: string };
    grant_request_poll: { method: string; url: string; body?: string; headers: Record<string, string>; signature_base: string };
    scope_within: { narrow: string; wide: string; result: boolean }[];
    action_names: { action: string; valid: boolean; namespace?: string | null; name?: string }[];
  };

  for (const name of ['grant_request', 'grant_request_poll'] as const) {
    it(`${name}: signing reproduces the vector, and a verifier accepts it`, async () => {
      const vector = v[name];
      const { key, jwk } = await vectorKey('agent');
      const input = core.parseSignatureInput(vector.headers['Signature-Input'] as string);
      expect(input.components).toEqual(vector.body === undefined ? ['@method', '@target-uri', 'agent'] : ['@method', '@target-uri', 'agent', 'content-digest']);
      const init: RequestInit = { method: vector.method };
      if (vector.body !== undefined) {
        init.body = vector.body;
        init.headers = { 'Content-Type': 'application/json' };
      }
      const signed = await core.signIdentityRequest(new Request(vector.url, init), {
        agent: vector.headers.Agent as string, key, now: input.created, nonce: input.nonce,
      });
      for (const [header, value] of Object.entries(vector.headers)) expect(signed.headers.get(header), header).toBe(value);
      expect(signed.headers.has('On-Behalf-Of')).toBe(false);

      const base = core.buildSignatureBase({ method: vector.method, targetUri: vector.url, header: (n) => signed.headers.get(n), components: input.components, params: input.params });
      expect(base).toBe(vector.signature_base);
      expect(await core.verifySignature(jwk, core.utf8(base), core.parseSignature(vector.headers.Signature as string))).toBe(true);

      const document = JSON.stringify({
        version: 'aittps/1', id: vector.headers.Agent, name: 'ModBot',
        operator: { name: 'Example Labs', contact: 'security@agents.example' }, keys: { keys: [jwk] },
      });
      const verifier = core.createVerifier({
        origin: 'https://host.example',
        clock: () => v.clock_now,
        resolver: core.createAgentResolver({ clock: () => v.clock_now, fetch: async () => ({ body: document }) }),
        nonces: core.createMemoryNonceStore(() => v.clock_now),
        grants: core.createMemoryGrantStore(),
        issuerKeys: { keys: [vectors.keys.host.public_jwk] },
      });
      const sender = await verifier.identify(signed.clone());
      expect(sender.agent).toBe(vector.headers.Agent);
      await expect(verifier.identify(signed.clone())).rejects.toMatchObject({ code: 'replayed' });
      // The same request is not a request with a grant.
      await expect(verifier.authenticate(signed.clone())).rejects.toMatchObject({ code: 'invalid_request' });
    });
  }

  it('scope_within', () => {
    for (const c of v.scope_within) expect(within(c.narrow, c.wide), `${c.narrow} within ${c.wide}`).toBe(c.result);
  });
  it('action_names', () => {
    for (const c of v.action_names) {
      expect(isActionName(c.action), c.action).toBe(c.valid);
      if (c.valid) expect(parseActionName(c.action)).toEqual({ namespace: c.namespace, name: c.name });
    }
  });
});
