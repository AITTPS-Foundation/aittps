import { createAgentResolver, generateSigningKey, randomToken, type Jwks } from '@aittpsprotocol/core';
import { createNodeFetcher } from '@aittpsprotocol/core/node';
import { createMemoryStore, type Store } from '@aittpsprotocol/communities';
import { createHost, type Host, type Session } from '@aittpsprotocol/host';
import { serve } from '@aittpsprotocol/host/node';

/** A signed-in person in the demo: sends requests with their session and CSRF token. */
export interface Person {
  account: string;
  request(method: string, path: string, body?: unknown, headers?: Record<string, string>): Promise<{ status: number; json: Record<string, unknown> }>;
}

export interface DemoHost {
  origin: string;
  host: Host;
  store: Store;
  /** The host's public keys, as published in its host document. */
  keys: Jwks;
  /** Signs a person in. The demo's stand-in for the host's normal login. */
  login(account: string, opts?: { staff?: boolean }): Person;
  close(): Promise<void>;
}

/**
 * Starts a small host on localhost with an in-memory store and in-memory logins.
 *
 * It is for the demo and tests only. It fetches agent documents from localhost over plain http,
 * which `createNodeFetcher` refuses to allow when NODE_ENV=production.
 */
export async function startDemoHost(opts: { port?: number } = {}): Promise<DemoHost> {
  const hostKey = await generateSigningKey('host-demo-1');
  const store = createMemoryStore();
  const sessions = new Map<string, Session>();

  // The origin is only known once the port is, and the host needs it up front. Bind first.
  const { createServer } = await import('node:net');
  const port =
    opts.port ??
    (await new Promise<number>((resolve, reject) => {
      const probe = createServer();
      probe.once('error', reject);
      probe.listen(0, '127.0.0.1', () => {
        const { port: free } = probe.address() as { port: number };
        probe.close(() => resolve(free));
      });
    }));
  const origin = `http://127.0.0.1:${port}`;

  const host = createHost({
    origin,
    store,
    hostKey: hostKey.key,
    hostJwk: hostKey.jwk,
    contact: 'grievance@host.example',
    resolver: createAgentResolver({ fetch: createNodeFetcher({ devAllowLocalhost: true }) }),
    sessions: async (req) => sessions.get((req.headers.get('Authorization') ?? '').replace(/^Bearer /, '')) ?? null,
    legalHoldKey: crypto.getRandomValues(new Uint8Array(32)),
  });
  const server = await serve(host, { origin, port });

  return {
    origin,
    host,
    store,
    keys: { keys: [hostKey.jwk] },
    login(account, loginOpts = {}) {
      const token = randomToken();
      const session: Session = { accountId: account, authenticatedAt: Math.floor(Date.now() / 1000), csrfToken: randomToken() };
      if (loginOpts.staff) session.staff = true;
      sessions.set(token, session);
      return {
        account,
        async request(method, path, body, headers = {}) {
          const init: RequestInit = {
            method,
            redirect: 'manual',
            headers: { Authorization: `Bearer ${token}`, 'X-CSRF-Token': session.csrfToken as string, ...headers },
          };
          if (body !== undefined) {
            init.body = JSON.stringify(body);
            (init.headers as Record<string, string>)['Content-Type'] = 'application/json';
          }
          const response = await fetch(origin + path, init);
          const text = await response.text();
          let json: Record<string, unknown> = {};
          try {
            json = JSON.parse(text) as Record<string, unknown>;
          } catch {
            // Not every answer is JSON, such as the community web page.
          }
          return { status: response.status, json };
        },
      };
    },
    close: () => server.close(),
  };
}
