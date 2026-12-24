import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { AGENT_MEDIA_TYPE } from '../documents.ts';
import { AittpsError } from '../errors.ts';
import { checkFetchTarget, isIpLiteral, isPublicAddress } from '../net.ts';
import type { DocumentFetcher } from '../resolver.ts';

export interface Address {
  address: string;
  family: number;
}

export interface NodeFetcherOptions {
  /**
   * Lets tests fetch agent documents from http://localhost on any port. It MUST stay false in
   * production: creating a fetcher with it set while NODE_ENV=production throws.
   */
  devAllowLocalhost?: boolean;
  timeoutMs?: number;
  maxBytes?: number;
  /** DNS lookup, replaceable in tests. */
  lookup?: (hostname: string) => Promise<Address[]>;
}

function refuse(message: string): never {
  throw new AittpsError('invalid_identity', message);
}

/**
 * The safe agent document fetcher of section 4.3. An Agent URI comes from an untrusted request,
 * so this is where a server-side request forgery would happen. It accepts https only, checks
 * every address the name resolves to, connects to the address it checked, refuses redirects,
 * and stops after 5 seconds or 64 KB.
 */
export function createNodeFetcher(opts: NodeFetcherOptions = {}): DocumentFetcher {
  const devAllowLocalhost = opts.devAllowLocalhost ?? false;
  if (devAllowLocalhost && process.env.NODE_ENV === 'production') {
    throw new Error('devAllowLocalhost must not be enabled when NODE_ENV=production.');
  }
  const timeoutMs = opts.timeoutMs ?? 5000;
  const maxBytes = opts.maxBytes ?? 64 * 1024;
  const lookup = opts.lookup ?? ((hostname: string): Promise<Address[]> => dnsLookup(hostname, { all: true }));

  return async (uri: string): Promise<{ body: string; maxAge?: number }> => {
    const { url, local } = checkFetchTarget(uri, devAllowLocalhost);
    const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;

    let target: Address;
    if (isIpLiteral(url.hostname)) {
      if (!local && !isPublicAddress(hostname)) refuse('Agent URI points to a private address.');
      target = { address: hostname, family: hostname.includes(':') ? 6 : 4 };
    } else {
      let addresses: Address[];
      try {
        addresses = await lookup(hostname);
      } catch {
        return refuse('Agent URI could not be resolved.');
      }
      if (addresses.length === 0) refuse('Agent URI could not be resolved.');
      if (!local && !addresses.every((a) => isPublicAddress(a.address))) {
        refuse('Agent URI points to a private address.');
      }
      target = addresses[0] as Address;
    }

    return new Promise((resolve, reject) => {
      const fail = (message: string): void => {
        request.destroy();
        reject(new AittpsError('invalid_identity', message));
      };
      const transport = url.protocol === 'https:' ? https : http;
      const request = transport.request(
        url,
        {
          method: 'GET',
          agent: false,
          headers: { Accept: AGENT_MEDIA_TYPE, 'User-Agent': 'aittps-host' },
          // Connect to the address that was checked, whatever DNS says a moment later.
          lookup: (_name, options, callback) => {
            if (typeof options === 'object' && options.all) {
              (callback as unknown as (e: null, a: Address[]) => void)(null, [target]);
            } else {
              callback(null, target.address, target.family);
            }
          },
        },
        (response) => {
          const status = response.statusCode ?? 0;
          if (status >= 300 && status < 400) return fail('Agent URI must not redirect.');
          if (status !== 200) return fail('Agent document could not be fetched.');
          const type = (response.headers['content-type'] ?? '').split(';')[0]?.trim().toLowerCase();
          if (type !== AGENT_MEDIA_TYPE) return fail('Agent document has the wrong content type.');
          const chunks: Buffer[] = [];
          let size = 0;
          response.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > maxBytes) return fail('Agent document is too large.');
            chunks.push(chunk);
          });
          response.on('error', () => fail('Agent document could not be fetched.'));
          response.on('end', () => {
            clearTimeout(timer);
            let body: string;
            try {
              body = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
            } catch {
              return fail('Agent document is not valid UTF-8.');
            }
            const maxAge = /(?:^|,)\s*max-age=(\d{1,9})\s*(?:,|$)/i.exec(response.headers['cache-control'] ?? '')?.[1];
            resolve(maxAge === undefined ? { body } : { body, maxAge: Number(maxAge) });
          });
        },
      );
      const timer = setTimeout(() => fail('Agent document took too long.'), timeoutMs);
      request.on('error', () => {
        clearTimeout(timer);
        reject(new AittpsError('invalid_identity', 'Agent document could not be fetched.'));
      });
      request.on('close', () => clearTimeout(timer));
      request.end();
    });
  };
}
