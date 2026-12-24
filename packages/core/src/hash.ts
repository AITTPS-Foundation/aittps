import { b64url } from './encoding.ts';

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource));
}

/** A hash in the protocol's text form: `sha256:<b64url>`. */
export async function sha256Tag(data: Uint8Array): Promise<string> {
  return 'sha256:' + b64url(await sha256(data));
}

export const HASH_TAG = /^sha256:[A-Za-z0-9_-]{43}$/;
