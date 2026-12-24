import type http from 'node:http';
import { createAgentResolver, type AgentResolver } from '@aittpsprotocol/core';
import { createNodeFetcher } from '@aittpsprotocol/core/node';

const SINGLE = ['agent', 'on-behalf-of', 'agent-scope', 'signature', 'signature-input'];
const MAX_BODY = 64 * 1024;

/**
 * Fetches agent documents safely on Node: HTTPS only, public addresses only, no redirects, with
 * a size and time limit.
 */
export function nodeResolver(): AgentResolver {
  return createAgentResolver({ fetch: createNodeFetcher() });
}

/**
 * Turns a Node or Express request into the standard `Request` the site checks. `origin` is the
 * site's public origin: the address is built from it, never from the `Host` header.
 *
 * The signature covers the exact bytes of the body, so this must see the body before anything
 * parses it. In Express, use it on routes that come before `express.json()`, or pass the raw
 * bytes yourself as `rawBody`.
 */
export async function toRequest(req: http.IncomingMessage, origin: string, rawBody?: Uint8Array): Promise<Request> {
  const headers = new Headers();
  const seen = new Set<string>();
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = (req.rawHeaders[i] as string).toLowerCase();
    // The standard Request would join two values into one. A repeated header is marked instead,
    // so the check refuses it.
    if (SINGLE.includes(name) && seen.has(name)) headers.set(name, '');
    else headers.append(name, req.rawHeaders[i + 1] as string);
    seen.add(name);
  }
  let body = rawBody;
  if (body === undefined) {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += (chunk as Buffer).length;
      if (size > MAX_BODY) throw new Error('Request body is too large.');
      chunks.push(chunk as Buffer);
    }
    body = Buffer.concat(chunks);
  }
  const method = req.method ?? 'GET';
  const init: RequestInit = { method, headers, redirect: 'manual' };
  if (body.length > 0 && method !== 'GET' && method !== 'HEAD') init.body = Buffer.from(body);
  return new Request(origin + (req.url ?? '/'), init);
}

/** Writes a standard `Response` to a Node or Express response. */
export async function send(res: http.ServerResponse, response: Response): Promise<void> {
  const headers: Record<string, string> = {};
  response.headers.forEach((value, name) => {
    headers[name] = value;
  });
  const body = Buffer.from(await response.arrayBuffer());
  res.writeHead(response.status, { ...headers, 'Content-Length': body.length });
  res.end(body);
}
