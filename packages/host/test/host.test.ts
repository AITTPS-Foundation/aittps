import { PGlite } from '@electric-sql/pglite';
import { describe, expect, it } from 'vitest';
import { generateSigningKey, createAgentResolver, signRequest } from '@aittpsprotocol/core';
import { createMemoryStore, type Store } from '@aittpsprotocol/communities';
import { communitySuite } from '../../communities/test/suite.ts';
import { createHost, createRateLimiter } from '../src/index.ts';
import { serve } from '../src/node.ts';
import { createPostgresStore, migrate, singleConnectionPool, type SqlPool } from '../src/postgres.ts';
import { hostSuite } from './suite.ts';

/**
 * Postgres for tests. With AITTPS_TEST_DATABASE_URL set, a real server is used through `pg`.
 * Otherwise PGlite runs the Postgres engine in this process, over a single connection.
 */
async function postgres(): Promise<Store> {
  let pool: SqlPool;
  const url = process.env.AITTPS_TEST_DATABASE_URL;
  if (url) {
    const name = 'pg';
    const pg = (await import(name)) as { default: { Pool: new (config: { connectionString: string }) => SqlPool } };
    pool = new pg.default.Pool({ connectionString: url });
  } else {
    const db = new PGlite();
    pool = singleConnectionPool({
      query: async (text, params) => ({ rows: (await db.query(text, params)).rows as Record<string, unknown>[] }),
      close: () => db.close(),
    });
  }
  await migrate(pool);
  return createPostgresStore(pool);
}

// The same suites on both stores.
hostSuite('memory', async () => createMemoryStore());
hostSuite('postgres', postgres);
communitySuite('postgres', postgres);

describe('rate limiter', () => {
  it('allows the limit, refuses the next, and resets with the window', () => {
    let now = 1000;
    const limiter = createRateLimiter(() => now);
    for (let i = 0; i < 60; i++) limiter.take('a', 60);
    expect(() => limiter.take('a', 60)).toThrowError(/Too many/);
    expect(() => limiter.take('b', 60)).not.toThrow();
    now += 60;
    expect(() => limiter.take('a', 60)).not.toThrow();
  });
});

describe('host over real HTTP', () => {
  it('serves requests, limits by IP and per agent, and rejects a truly repeated header', async () => {
    const hostKey = await generateSigningKey('host-2026-1');
    const agent = await generateSigningKey('agent-1');
    const host = createHost({
      origin: 'https://host.example',
      store: createMemoryStore(),
      hostKey: hostKey.key,
      hostJwk: hostKey.jwk,
      contact: 'grievance@host.example',
      limits: { ipPerMinute: 8 },
      resolver: createAgentResolver({ fetch: async () => { throw new Error('offline'); } }),
      sessions: async () => null,
    });
    const server = await serve(host, { origin: 'https://host.example', port: 0 });
    const base = `http://127.0.0.1:${server.port}`;
    try {
      const doc = await fetch(`${base}/.well-known/aittps`);
      expect(doc.status).toBe(200);
      // The issuer is the configured origin, whatever address the request came in on.
      expect((await doc.json()).issuer).toBe('https://host.example');

      // Two Agent-Scope headers on the wire. `fetch` would join them, so send raw bytes.
      const signed = await signRequest(new Request('https://host.example/c/demo/events', { method: 'GET' }), {
        agent: 'https://agents.example/a', grant: 'a.b.c', scope: 'post.read', key: agent.key,
      });
      const net = await import('node:net');
      const raw = await new Promise<string>((resolve, reject) => {
        const socket = net.connect(server.port, '127.0.0.1', () => {
          const lines = ['GET /c/demo/events HTTP/1.1', 'Host: evil.example', 'Connection: close'];
          signed.headers.forEach((value, name) => lines.push(`${name}: ${value}`));
          lines.push('Agent-Scope: member.remove', '', '');
          socket.write(lines.join('\r\n'));
        });
        let data = '';
        socket.on('data', (chunk) => (data += chunk));
        socket.on('end', () => resolve(data));
        socket.on('error', reject);
      });
      expect(raw).toMatch(/^HTTP\/1\.1 400 /);
      expect(raw).toContain('Repeated agent-scope header');

      const statuses: number[] = [];
      for (let i = 0; i < 10; i++) statuses.push((await fetch(`${base}/.well-known/aittps`)).status);
      expect(statuses.filter((s) => s === 429).length).toBeGreaterThan(0);
      const limited = await fetch(`${base}/.well-known/aittps`);
      expect(limited.status).toBe(429);
      expect(Number(limited.headers.get('Retry-After'))).toBeGreaterThan(0);
      expect((await limited.json()).error).toBe('rate_limited');
    } finally {
      await server.close();
    }
  });
});
