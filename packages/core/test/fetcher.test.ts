import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAgentResolver, isPublicAddress, type AgentDocument } from '../src/index.ts';
import { createNodeFetcher } from '../src/node/fetcher.ts';
import { vectors } from './helpers.ts';

const TYPE = 'application/aittps+json';
let server: http.Server;
let base: string;

const doc = (id: string): string =>
  JSON.stringify({
    version: 'aittps/1',
    id,
    name: 'ModBot',
    operator: { name: 'Example Labs', contact: 'security@agents.example' },
    keys: { keys: [vectors.keys.agent.public_jwk] },
  } satisfies AgentDocument);

beforeAll(async () => {
  server = http.createServer((req, res) => {
    const id = `${base}${req.url}`;
    switch (req.url) {
      case '/ok':
        res.writeHead(200, { 'Content-Type': `${TYPE}; charset=utf-8`, 'Cache-Control': 'public, max-age=120' });
        return res.end(doc(id));
      case '/redirect':
        res.writeHead(302, { Location: `${base}/ok` });
        return res.end();
      case '/html':
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end(doc(id));
      case '/big':
        res.writeHead(200, { 'Content-Type': TYPE });
        return res.end('x'.repeat(70_000));
      case '/slow':
        return; // never answers
      default:
        res.writeHead(404);
        return res.end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
});

describe('safe fetcher: targets refused before any connection', () => {
  const fetchDoc = createNodeFetcher({
    lookup: async (name) => {
      if (name === 'rebind.example') return [{ address: '127.0.0.1', family: 4 }];
      if (name === 'mixed.example') return [{ address: '93.184.216.34', family: 4 }, { address: '10.0.0.1', family: 4 }];
      if (name === 'v6.example') return [{ address: 'fd00::1', family: 6 }];
      throw new Error('ENOTFOUND');
    },
  });
  const refused = [
    'https://127.0.0.1/agent',
    'https://169.254.169.254/latest/meta-data',
    'https://[::1]/agent',
    'https://10.1.2.3/agent',
    'https://192.168.1.1/agent',
    'https://172.16.0.1/agent',
    'https://100.64.0.1/agent',
    'https://0.0.0.0/agent',
    'https://224.0.0.1/agent',
    'https://[fd00::1]/agent',
    'https://[fe80::1]/agent',
    'https://[::ffff:127.0.0.1]/agent',
    'https://[::ffff:7f00:1]/agent',
    'https://[64:ff9b::7f00:1]/agent',
    'https://[2002:7f00:1::]/agent',
    'https://localhost/agent',
    'http://agents.example/agent',
    'https://agents.example:8443/agent',
    'https://user:pass@agents.example/agent',
    'https://agents.example/agent#frag',
    'ftp://agents.example/agent',
    'https://rebind.example/agent',
    'https://mixed.example/agent',
    'https://v6.example/agent',
    'https://nowhere.example/agent',
  ];
  for (const uri of refused) {
    it(uri, async () => {
      await expect(fetchDoc(uri)).rejects.toMatchObject({ code: 'invalid_identity' });
    });
  }
});

describe('safe fetcher: address classes', () => {
  it('knows public from private', () => {
    for (const a of ['93.184.216.34', '8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '2a00:1450:4001:81b::200e']) {
      expect(isPublicAddress(a), a).toBe(true);
    }
    for (const a of ['127.0.0.1', '10.0.0.1', '169.254.169.254', '192.0.2.1', '198.18.0.1', '255.255.255.255', '::', '::1',
      'fc00::1', 'fe80::1', 'ff02::1', '2001:db8::1', '2001::1', '::ffff:8.8.8.8', 'not-an-ip', '1.2.3', '1.2.3.4.5', '01.2.3.4', '']) {
      expect(isPublicAddress(a), a).toBe(false);
    }
  });
});

describe('safe fetcher: responses', () => {
  it('devAllowLocalhost defaults to off', async () => {
    await expect(createNodeFetcher()(`${base}/ok`)).rejects.toMatchObject({ code: 'invalid_identity' });
  });
  it('devAllowLocalhost cannot be enabled in production', () => {
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(() => createNodeFetcher({ devAllowLocalhost: true })).toThrow();
      expect(() => createNodeFetcher()).not.toThrow();
    } finally {
      process.env.NODE_ENV = before;
    }
  });
  it('devAllowLocalhost does not open up other private addresses', async () => {
    const dev = createNodeFetcher({ devAllowLocalhost: true });
    await expect(dev('http://10.0.0.1:8080/agent')).rejects.toMatchObject({ code: 'invalid_identity' });
    await expect(dev('http://169.254.169.254/agent')).rejects.toMatchObject({ code: 'invalid_identity' });
  });

  const dev = createNodeFetcher({ devAllowLocalhost: true, timeoutMs: 300 });
  it('fetches a document and reads max-age', async () => {
    const result = await dev(`${base}/ok`);
    expect(result.maxAge).toBe(120);
    expect(JSON.parse(result.body).id).toBe(`${base}/ok`);
  });
  it('refuses a redirect', async () => {
    await expect(dev(`${base}/redirect`)).rejects.toMatchObject({ code: 'invalid_identity', message: 'Agent URI must not redirect.' });
  });
  it('refuses the wrong content type', async () => {
    await expect(dev(`${base}/html`)).rejects.toMatchObject({ code: 'invalid_identity' });
  });
  it('stops at 64 KB', async () => {
    await expect(dev(`${base}/big`)).rejects.toMatchObject({ code: 'invalid_identity', message: 'Agent document is too large.' });
  });
  it('stops at the time limit', async () => {
    await expect(dev(`${base}/slow`)).rejects.toMatchObject({ code: 'invalid_identity', message: 'Agent document took too long.' });
  });
  it('refuses a missing document', async () => {
    await expect(dev(`${base}/missing`)).rejects.toMatchObject({ code: 'invalid_identity' });
  });
});

describe('agent document cache', () => {
  const URI = 'https://agents.example/modbot/7f3a';
  const setup = (): { now: { t: number }; calls: { n: number }; state: { fail: boolean; maxAge?: number; kids: string[] }; resolver: ReturnType<typeof createAgentResolver> } => {
    const now = { t: 1000 };
    const calls = { n: 0 };
    const state: { fail: boolean; maxAge?: number; kids: string[] } = { fail: false, kids: ['agent-2026-1'] };
    const resolver = createAgentResolver({
      clock: () => now.t,
      fetch: async (uri) => {
        calls.n++;
        if (state.fail) throw new Error('down');
        const body = JSON.stringify({
          ...JSON.parse(doc(uri)),
          keys: { keys: state.kids.map((kid) => ({ ...vectors.keys.agent.public_jwk, kid })) },
        });
        return state.maxAge === undefined ? { body } : { body, maxAge: state.maxAge };
      },
    });
    return { now, calls, state, resolver };
  };

  it('caches for 300 seconds when max-age is missing, and never longer', async () => {
    const { now, calls, state, resolver } = setup();
    await resolver.resolve(URI, 'agent-2026-1');
    now.t += 299;
    await resolver.resolve(URI, 'agent-2026-1');
    expect(calls.n).toBe(1);
    now.t += 1;
    state.maxAge = 86400;
    await resolver.resolve(URI, 'agent-2026-1');
    expect(calls.n).toBe(2);
    now.t += 300;
    await resolver.resolve(URI, 'agent-2026-1');
    expect(calls.n).toBe(3);
  });
  it('honours a shorter max-age', async () => {
    const { now, calls, state, resolver } = setup();
    state.maxAge = 10;
    await resolver.resolve(URI, 'agent-2026-1');
    now.t += 10;
    await resolver.resolve(URI, 'agent-2026-1');
    expect(calls.n).toBe(2);
  });
  it('refetches for an unknown kid at most once per 60 seconds', async () => {
    const { now, calls, resolver } = setup();
    await resolver.resolve(URI, 'agent-2026-1');
    await expect(resolver.resolve(URI, 'nope')).rejects.toMatchObject({ code: 'invalid_identity' });
    await expect(resolver.resolve(URI, 'nope')).rejects.toMatchObject({ code: 'invalid_identity' });
    expect(calls.n).toBe(2);
    now.t += 60;
    await expect(resolver.resolve(URI, 'nope')).rejects.toMatchObject({ code: 'invalid_identity' });
    expect(calls.n).toBe(3);
  });
  it('caches a failure for 30 seconds', async () => {
    const { now, calls, state, resolver } = setup();
    state.fail = true;
    await expect(resolver.resolve(URI, 'agent-2026-1')).rejects.toMatchObject({ code: 'invalid_identity' });
    await expect(resolver.resolve(URI, 'agent-2026-1')).rejects.toMatchObject({ code: 'invalid_identity' });
    expect(calls.n).toBe(1);
    state.fail = false;
    now.t += 30;
    await expect(resolver.resolve(URI, 'agent-2026-1')).resolves.toBeTruthy();
    expect(calls.n).toBe(2);
  });
  it('never serves an expired document because a refetch failed', async () => {
    const { now, state, resolver } = setup();
    await resolver.resolve(URI, 'agent-2026-1');
    now.t += 301;
    state.fail = true;
    await expect(resolver.resolve(URI, 'agent-2026-1')).rejects.toMatchObject({ code: 'invalid_identity' });
  });
  it('rejects a document whose id is not the address it was fetched from', async () => {
    const resolver = createAgentResolver({ fetch: async () => ({ body: doc('https://agents.example/someone-else') }) });
    await expect(resolver.resolve(URI, 'agent-2026-1')).rejects.toMatchObject({ code: 'invalid_identity' });
  });
  it('rejects a document that contains a private key', async () => {
    const leaked = JSON.parse(doc(URI));
    leaked.keys.keys[0].d = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE';
    const resolver = createAgentResolver({ fetch: async () => ({ body: JSON.stringify(leaked) }) });
    await expect(resolver.resolve(URI, 'agent-2026-1')).rejects.toMatchObject({ code: 'invalid_identity' });
  });
});
