import { b64url } from './encoding.ts';

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** A ULID: 48 bits of millisecond time, then 80 random bits. */
export function ulid(nowMs: number = Date.now()): string {
  let time = '';
  let t = nowMs;
  for (let i = 0; i < 10; i++) {
    time = CROCKFORD.charAt(t % 32) + time;
    t = Math.floor(t / 32);
  }
  let random = '';
  for (const byte of crypto.getRandomValues(new Uint8Array(16))) random += CROCKFORD.charAt(byte & 31);
  return time + random;
}

export type IdPrefix = 'evt' | 'grt' | 'rcp' | 'rpt' | 'exp' | 'grq';

export function newId(prefix: IdPrefix, nowMs?: number): string {
  return `${prefix}_${ulid(nowMs)}`;
}

/** 16 bytes from the platform's secure generator, as b64url. Used for nonces and salts. */
export function randomToken(): string {
  return b64url(crypto.getRandomValues(new Uint8Array(16)));
}

/** Member IDs are random and carry no time, so they can't be linked across communities. */
export function newMemberId(): string {
  return 'mem_' + randomToken();
}

/**
 * IDs are checked by prefix and a safe character set, not as strict ULIDs: the test vectors
 * use IDs such as `grt_test1`.
 */
export function isId(prefix: string, value: unknown): value is string {
  return typeof value === 'string' && new RegExp(`^${prefix}_[A-Za-z0-9_-]{1,64}$`).test(value);
}
