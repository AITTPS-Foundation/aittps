import { AittpsError } from './errors.ts';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8(text: string): Uint8Array {
  return encoder.encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw new AittpsError('invalid_request', 'Text is not valid UTF-8.');
  }
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const STANDARD = ALNUM + '+/';
const URL_SAFE = ALNUM + '-_';

function encode64(bytes: Uint8Array, alphabet: string, pad: boolean): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] as number;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    out += alphabet.charAt(a >> 2);
    out += alphabet.charAt(((a & 3) << 4) | ((b ?? 0) >> 4));
    out += b === undefined ? (pad ? '=' : '') : alphabet.charAt(((b & 15) << 2) | ((c ?? 0) >> 6));
    out += c === undefined ? (pad ? '=' : '') : alphabet.charAt(c & 63);
  }
  return out;
}

/** Strict decoder: rejects wrong alphabet, wrong padding and non-canonical trailing bits. */
function decode64(text: string, alphabet: string, pad: boolean): Uint8Array {
  const fail = (): never => {
    throw new AittpsError('invalid_request', 'Value is not valid base64.');
  };
  let body = text;
  if (pad) {
    if (text.length % 4 !== 0) fail();
    body = text.replace(/={1,2}$/, '');
  }
  if (body.length % 4 === 1) fail();
  const out = new Uint8Array(Math.floor((body.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let n = 0;
  for (let i = 0; i < body.length; i++) {
    const v = alphabet.indexOf(body.charAt(i));
    if (v < 0) fail();
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (acc >> bits) & 255;
      acc &= (1 << bits) - 1;
    }
  }
  if (acc !== 0) fail();
  return out;
}

/** base64url without padding. */
export function b64url(bytes: Uint8Array): string {
  return encode64(bytes, URL_SAFE, false);
}

export function b64urlDecode(text: string): Uint8Array {
  return decode64(text, URL_SAFE, false);
}

/** Standard base64 with padding, as used in HTTP signature and digest fields. */
export function base64(bytes: Uint8Array): string {
  return encode64(bytes, STANDARD, true);
}

export function base64Decode(text: string): Uint8Array {
  return decode64(text, STANDARD, true);
}

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** Lowercase RFC 4648 base32 without padding. */
export function base32(bytes: Uint8Array): string {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32.charAt((acc >> bits) & 31);
      acc &= (1 << bits) - 1;
    }
  }
  if (bits > 0) out += BASE32.charAt((acc << (5 - bits)) & 31);
  return out;
}

export function hex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

export function hexDecode(text: string): Uint8Array {
  if (!/^([0-9a-f]{2})*$/.test(text)) throw new AittpsError('invalid_request', 'Value is not valid hex.');
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}
