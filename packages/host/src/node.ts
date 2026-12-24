import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Host } from './host.ts';

const SINGLE = ['agent', 'on-behalf-of', 'agent-scope', 'signature', 'signature-input'];
const MAX_BODY = 64 * 1024;

function refuse(res: http.ServerResponse, status: number, message: string): void {
  const body = JSON.stringify({ error: 'invalid_request', message });
  res.writeHead(status, { 'Content-Type': 'application/aittps-error+json', 'Content-Length': Buffer.byteLength(body), Connection: 'close' });
  res.end(body);
}

/**
 * Serves a host over Node's HTTP server. `origin` is the host's public origin: the URL each
 * request is checked against is built from it, never from the `Host` header.
 *
 * This is also where a truly repeated aittps header is caught, because the standard `Request`
 * object would have joined the two values before the verifier saw them.
 */
export function serve(
  host: Pick<Host, 'fetch'>,
  opts: {
    origin: string;
    port: number;
    hostname?: string;
    /**
     * How many reverse proxies you run in front of this server. With 1, the caller's address is
     * the last entry of `X-Forwarded-For`, which your own proxy wrote. Default 0: the header is
     * ignored, because a caller can put anything in it.
     */
    trustedProxies?: number;
  },
): Promise<{ port: number; close(): Promise<void> }> {
  const server = http.createServer((req, res) => {
    void (async () => {
      const headers = new Headers();
      const seen = new Set<string>();
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const name = (req.rawHeaders[i] as string).toLowerCase();
        if (SINGLE.includes(name) && seen.has(name)) return refuse(res, 400, `Repeated ${name} header.`);
        seen.add(name);
        try {
          headers.append(name, req.rawHeaders[i + 1] as string);
        } catch {
          return refuse(res, 400, 'A header is not valid.');
        }
      }
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) {
        size += (chunk as Buffer).length;
        if (size > MAX_BODY) return refuse(res, 400, 'Request body is too large.');
        chunks.push(chunk as Buffer);
      }
      const method = req.method ?? 'GET';
      const init: RequestInit = { method, headers, redirect: 'manual' };
      if (size > 0 && method !== 'GET' && method !== 'HEAD') init.body = Buffer.concat(chunks);

      let request: Request;
      try {
        request = new Request(opts.origin + (req.url ?? '/'), init);
      } catch {
        return refuse(res, 400, 'Request is not valid.');
      }
      let ip = req.socket.remoteAddress ?? 'unknown';
      const hops = opts.trustedProxies ?? 0;
      if (hops > 0) {
        const chain = (headers.get('x-forwarded-for') ?? '').split(',').map((part) => part.trim()).filter(Boolean);
        ip = chain[chain.length - hops] ?? ip;
      }
      const response = await host.fetch(request, { ip });
      const body = Buffer.from(await response.arrayBuffer());
      const out: Record<string, string> = {};
      response.headers.forEach((value, name) => (out[name] = value));
      out['content-length'] = String(body.length);
      res.writeHead(response.status, out);
      res.end(body);
    })().catch(() => {
      if (!res.headersSent) refuse(res, 500, 'Something went wrong.');
      else res.destroy();
    });
  });
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port, opts.hostname ?? '127.0.0.1', () => {
      resolve({
        port: (server.address() as AddressInfo).port,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}
