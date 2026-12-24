import { AittpsError } from './errors.ts';

function identity(message: string): never {
  throw new AittpsError('invalid_identity', message);
}

/**
 * Checks that text is a URL in its canonical form with no credentials or fragment.
 * This is the shape check for an `Agent` header. Whether it may be fetched is decided by
 * `checkFetchTarget`.
 */
export function parseAgentUri(text: string): URL {
  if (typeof text !== 'string' || text.length === 0 || text.length > 2048) identity('Agent URI is not valid.');
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return identity('Agent URI is not valid.');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') identity('Agent URI must use https.');
  if (url.username !== '' || url.password !== '' || url.hash !== '' || text.includes('#')) {
    identity('Agent URI must not contain credentials or a fragment.');
  }
  if (url.href !== text) identity('Agent URI is not in canonical form.');
  return url;
}

const LOCALHOST_NAMES = ['localhost', '127.0.0.1', '[::1]'];

/**
 * The URL rules of section 4.3: https only, no credentials or fragment, no port other than 443.
 * With `devAllowLocalhost`, plain http and any port are also allowed, but only for localhost.
 */
export function checkFetchTarget(text: string, devAllowLocalhost = false): { url: URL; local: boolean } {
  const url = parseAgentUri(text);
  const local = LOCALHOST_NAMES.includes(url.hostname);
  if (devAllowLocalhost && local) return { url, local: true };
  if (url.protocol !== 'https:') identity('Agent URI must use https.');
  if (url.port !== '') identity('Agent URI must not name a port.');
  return { url, local: false };
}

function parseIpv4(text: string): number[] | undefined {
  const parts = text.split('.');
  if (parts.length !== 4) return undefined;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return undefined;
    out.push(Number(part));
  }
  return out;
}

function parseIpv6(text: string): number[] | undefined {
  let rest = text;
  let tail: number[] = [];
  const lastColon = rest.lastIndexOf(':');
  if (rest.includes('.')) {
    const v4 = parseIpv4(rest.slice(lastColon + 1));
    if (!v4 || lastColon < 0) return undefined;
    tail = v4;
    rest = rest.slice(0, lastColon + 1);
    if (rest.endsWith('::')) rest = rest.slice(0, -1) + ':';
    else rest = rest.slice(0, -1);
    if (rest === ':') rest = '::';
  }
  const groupsWanted = tail.length ? 6 : 8;
  const halves = rest.split('::');
  if (halves.length > 2) return undefined;
  const parse = (part: string): number[] | undefined => {
    if (part === '') return [];
    const out: number[] = [];
    for (const group of part.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return undefined;
      out.push(parseInt(group, 16));
    }
    return out;
  };
  const head = parse(halves[0] as string);
  const back = halves.length === 2 ? parse(halves[1] as string) : [];
  if (!head || !back) return undefined;
  let groups: number[];
  if (halves.length === 2) {
    const missing = groupsWanted - head.length - back.length;
    if (missing < 1) return undefined;
    groups = [...head, ...new Array<number>(missing).fill(0), ...back];
  } else {
    if (head.length !== groupsWanted) return undefined;
    groups = head;
  }
  const bytes: number[] = [];
  for (const group of groups) bytes.push(group >> 8, group & 255);
  return [...bytes, ...tail];
}

function publicIpv4(a: number[]): boolean {
  const [b0, b1, b2] = a as [number, number, number, number];
  if (b0 === 0 || b0 === 10 || b0 === 127) return false; // this network, private, loopback
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return false; // carrier-grade NAT
  if (b0 === 169 && b1 === 254) return false; // link-local, cloud metadata
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return false; // private
  if (b0 === 192 && b1 === 168) return false; // private
  if (b0 === 192 && b1 === 0 && (b2 === 0 || b2 === 2)) return false; // protocol assignments, documentation
  if (b0 === 192 && b1 === 88 && b2 === 99) return false; // 6to4 relay
  if (b0 === 198 && (b1 === 18 || b1 === 19)) return false; // benchmarking
  if (b0 === 198 && b1 === 51 && b2 === 100) return false; // documentation
  if (b0 === 203 && b1 === 0 && b2 === 113) return false; // documentation
  if (b0 >= 224) return false; // multicast, reserved, broadcast
  return true;
}

function publicIpv6(b: number[]): boolean {
  const b0 = b[0] as number;
  const b1 = b[1] as number;
  const b2 = b[2] as number;
  const b3 = b[3] as number;
  // Only global unicast, 2000::/3. That already excludes ::, ::1, IPv4-mapped (::ffff:0:0/96),
  // NAT64 (64:ff9b::/96), unique local (fc00::/7), link-local (fe80::/10) and multicast (ff00::/8).
  if ((b0 & 0xe0) !== 0x20) return false;
  if (b0 === 0x20 && b1 === 0x01 && b2 === 0x0d && b3 === 0xb8) return false; // documentation
  if (b0 === 0x20 && b1 === 0x01 && b2 === 0x00 && b3 === 0x00) return false; // Teredo
  if (b0 === 0x20 && b1 === 0x02) return false; // 6to4
  return true;
}

/** True only for an address on the public internet. Anything that does not parse is refused. */
export function isPublicAddress(address: string): boolean {
  const text = address.startsWith('[') && address.endsWith(']') ? address.slice(1, -1) : address;
  if (text.includes(':')) {
    const v6 = parseIpv6(text);
    return v6 !== undefined && v6.length === 16 && publicIpv6(v6);
  }
  const v4 = parseIpv4(text);
  return v4 !== undefined && publicIpv4(v4);
}

/** True if the host part of a URL is an IP address rather than a name. */
export function isIpLiteral(hostname: string): boolean {
  if (hostname.startsWith('[')) return true;
  return parseIpv4(hostname) !== undefined;
}
