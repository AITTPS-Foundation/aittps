import { lookup as dnsLookup } from 'node:dns/promises';
import { AittpsError, isIpLiteral, isPublicAddress } from '@aittpsprotocol/core';

export interface SenderOptions {
  /**
   * Lets the agent reach http://localhost while a site is being developed. It MUST stay false
   * in production: creating a sender with it set while NODE_ENV=production throws.
   */
  devAllowLocalhost?: boolean;
  timeoutMs?: number;
  maxBytes?: number;
  /** DNS lookup, replaceable in tests. */
  lookup?: (hostname: string) => Promise<{ address: string }[]>;
  /** Replaceable in tests. Defaults to the platform `fetch`. */
  fetch?: (req: Request) => Promise<Response>;
}

const LOCALHOST = ['localhost', '127.0.0.1', '[::1]'];

function refuse(message: string): never {
  throw new AittpsError('invalid_request', message);
}

/**
 * How the agent reaches a site. The address comes from a model, and a model can be talked into
 * things, so this refuses anything but https on the standard port at a public address, never
 * follows a redirect, and stops after 20 seconds or 256 KB.
 *
 * The address is checked before the request is made, not pinned for it: a name that changes
 * where it points between the two is not caught here.
 */
export function createSender(opts: SenderOptions = {}): (req: Request) => Promise<Response> {
  const devAllowLocalhost = opts.devAllowLocalhost ?? false;
  if (devAllowLocalhost && process.env.NODE_ENV === 'production') {
    throw new Error('devAllowLocalhost must not be enabled when NODE_ENV=production.');
  }
  const timeoutMs = opts.timeoutMs ?? 20_000;
  const maxBytes = opts.maxBytes ?? 256 * 1024;
  const lookup = opts.lookup ?? ((hostname: string) => dnsLookup(hostname, { all: true }));
  const send = opts.fetch ?? ((req: Request): Promise<Response> => fetch(req));

  return async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const local = devAllowLocalhost && LOCALHOST.includes(url.hostname);
    if (url.username !== '' || url.password !== '') refuse('The address must not contain credentials.');
    if (!local) {
      if (url.protocol !== 'https:') refuse('The address must use https.');
      if (url.port !== '') refuse('The address must use the standard https port.');
      const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
      if (isIpLiteral(url.hostname)) {
        if (!isPublicAddress(hostname)) refuse('The address is not a public one.');
      } else {
        let addresses: { address: string }[];
        try {
          addresses = await lookup(hostname);
        } catch {
          return refuse('The site could not be found.');
        }
        if (addresses.length === 0) refuse('The site could not be found.');
        if (!addresses.every((a) => isPublicAddress(a.address))) refuse('The address is not a public one.');
      }
    } else if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      refuse('The address must use http or https.');
    }

    let response: Response;
    try {
      response = await send(new Request(req, { redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) }));
    } catch {
      return refuse('The site did not answer.');
    }
    if (response.status >= 300 && response.status < 400) refuse('The site answered with a redirect, which is not followed.');

    // Read the answer here, so its size is known before anything else looks at it.
    const chunks: Uint8Array[] = [];
    let size = 0;
    if (response.body) {
      const reader = response.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > maxBytes) {
          await reader.cancel();
          refuse('The answer was too large.');
        }
        chunks.push(value);
      }
    }
    const empty = response.status === 204 || response.status === 304 || req.method === 'HEAD';
    return new Response(empty ? null : Buffer.concat(chunks), { status: response.status, headers: response.headers });
  };
}
