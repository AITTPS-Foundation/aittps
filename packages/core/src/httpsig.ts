import { base64, base64Decode, b64urlDecode, bytesEqual } from './encoding.ts';
import { AittpsError } from './errors.ts';
import { sha256 } from './hash.ts';
import { randomToken } from './ids.ts';
import { KID, type SigningKey } from './keys.ts';
import { utf8 } from './encoding.ts';

/** HTTP Message Signatures (RFC 9421) as profiled by section 7.1. The label is always `aittps`. */
export const SIGNATURE_LABEL = 'aittps';

export const REQUIRED_COMPONENTS = ['@method', '@target-uri', 'agent', 'on-behalf-of', 'agent-scope'] as const;
const ALLOWED_COMPONENTS: readonly string[] = [...REQUIRED_COMPONENTS, 'content-digest', 'idempotency-key'];

export interface SignatureInput {
  components: string[];
  created: number;
  nonce: string;
  keyid: string;
  /** The exact text after `aittps=`. It is the value of the `@signature-params` line. */
  params: string;
}

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

export function serializeSignatureParams(
  components: readonly string[],
  p: { created: number; nonce: string; keyid: string },
): string {
  const list = components.map((c) => `"${c}"`).join(' ');
  return `(${list});created=${p.created};nonce="${p.nonce}";keyid="${p.keyid}";alg="ed25519"`;
}

/**
 * Parses `Signature-Input`. Components and parameters may come in any order, but every
 * parameter is required exactly once and anything unknown is rejected.
 */
export function parseSignatureInput(header: string): SignatureInput {
  const prefix = SIGNATURE_LABEL + '=';
  if (!header.startsWith(prefix)) bad('Signature-Input must have one signature labelled aittps.');
  const params = header.slice(prefix.length);
  const match = /^\(([^()]*)\)((?:;[a-z]+=(?:\d+|"[^"\\]*"))*)$/.exec(params);
  if (!match) bad('Signature-Input is not valid.');

  const components = match[1] === '' ? [] : (match[1] as string).split(' ');
  const names: string[] = [];
  for (const item of components) {
    const name = /^"([a-z0-9@-]+)"$/.exec(item)?.[1];
    if (name === undefined || !ALLOWED_COMPONENTS.includes(name)) bad('Signature-Input covers an unknown component.');
    if (names.includes(name)) bad('Signature-Input repeats a component.');
    names.push(name);
  }

  const values = new Map<string, string>();
  for (const [, name, value] of (match[2] as string).matchAll(/;([a-z]+)=(\d+|"[^"\\]*")/g)) {
    if (values.has(name as string)) bad('Signature-Input repeats a parameter.');
    values.set(name as string, value as string);
  }
  for (const name of values.keys()) {
    if (!['created', 'nonce', 'keyid', 'alg'].includes(name)) bad('Signature-Input has an unknown parameter.');
  }
  const created = values.get('created');
  const nonce = values.get('nonce');
  const keyid = values.get('keyid');
  if (created === undefined || nonce === undefined || keyid === undefined || !values.has('alg')) {
    bad('Signature-Input is missing a required parameter.');
  }
  if (values.get('alg') !== '"ed25519"') bad('Signature algorithm is not supported.');
  if (!/^\d{1,12}$/.test(created)) bad('Signature-Input created is not valid.');
  if (!nonce.startsWith('"') || !keyid.startsWith('"')) bad('Signature-Input is not valid.');
  const nonceText = nonce.slice(1, -1);
  const keyidText = keyid.slice(1, -1);
  let nonceBytes: Uint8Array;
  try {
    nonceBytes = b64urlDecode(nonceText);
  } catch {
    return bad('Signature-Input nonce is not valid.');
  }
  if (nonceBytes.length !== 16) bad('Signature-Input nonce must be 16 bytes.');
  if (!KID.test(keyidText)) bad('Signature-Input keyid is not valid.');

  return { components: names, created: Number(created), nonce: nonceText, keyid: keyidText, params };
}

/** Reads the 64 signature bytes from the `Signature` header. */
export function parseSignature(header: string): Uint8Array {
  const match = /^aittps=:([A-Za-z0-9+/]+={0,2}):$/.exec(header);
  if (!match) bad('Signature header is not valid.');
  const bytes = base64Decode(match[1] as string);
  if (bytes.length !== 64) bad('Signature header is not valid.');
  return bytes;
}

/** `Content-Digest` for a body (RFC 9530). SHA-256 only. */
export async function contentDigest(body: Uint8Array): Promise<string> {
  return `sha-256=:${base64(await sha256(body))}:`;
}

export async function digestMatches(header: string, body: Uint8Array): Promise<boolean> {
  const match = /^sha-256=:([A-Za-z0-9+/]+={0,2}):$/.exec(header);
  if (!match) return false;
  let claimed: Uint8Array;
  try {
    claimed = base64Decode(match[1] as string);
  } catch {
    return false;
  }
  return bytesEqual(claimed, await sha256(body));
}

/** Builds the RFC 9421 signature base. `header` returns the single value of a header, or null. */
export function buildSignatureBase(input: {
  method: string;
  targetUri: string;
  header: (name: string) => string | null;
  components: readonly string[];
  params: string;
}): string {
  const lines: string[] = [];
  for (const component of input.components) {
    let value: string | null;
    if (component === '@method') value = input.method.toUpperCase();
    else if (component === '@target-uri') value = input.targetUri;
    else value = input.header(component);
    if (value === null) bad(`Signature covers a header that was not sent: ${component}.`);
    lines.push(`"${component}": ${value.trim()}`);
  }
  lines.push(`"@signature-params": ${input.params}`);
  return lines.join('\n');
}

/** What a request with no grant must cover: it proves only which agent is asking. */
export const IDENTITY_COMPONENTS = ['@method', '@target-uri', 'agent'] as const;

export interface SignIdentityOptions {
  agent: string;
  key: SigningKey;
  /** Unix seconds. Defaults to the system clock. */
  now?: number;
  /** 16 random bytes as b64url. Defaults to a fresh random value. */
  nonce?: string;
}

/**
 * Signs a request that carries no grant (aittps/1.1, section A1). It proves which agent is
 * asking and nothing else. A host accepts it only on its grant-request endpoints.
 */
export async function signIdentityRequest(req: Request, opts: SignIdentityOptions): Promise<Request> {
  const headers = new Headers(req.headers);
  headers.delete('On-Behalf-Of');
  headers.delete('Agent-Scope');
  return (await sign(req, headers, IDENTITY_COMPONENTS, opts)).request;
}

export interface SignRequestOptions {
  agent: string;
  grant: string;
  scope: string;
  key: SigningKey;
  /** Unix seconds. Defaults to the system clock. */
  now?: number;
  /** 16 random bytes as b64url. Defaults to a fresh random value. */
  nonce?: string;
}

/** Signs a request (section 7.1) and returns a new `Request` with the aittps headers set. */
export async function signRequest(req: Request, opts: SignRequestOptions): Promise<Request> {
  const signed = await signRequestWithBase(req, opts);
  return signed.request;
}

/** As `signRequest`, and also returns the signature base so a receipt's `req` can be checked. */
export async function signRequestWithBase(
  req: Request,
  opts: SignRequestOptions,
): Promise<{ request: Request; signatureBase: string }> {
  const headers = new Headers(req.headers);
  headers.set('On-Behalf-Of', opts.grant);
  headers.set('Agent-Scope', opts.scope);
  return sign(req, headers, REQUIRED_COMPONENTS, opts);
}

async function sign(
  req: Request,
  headers: Headers,
  required: readonly string[],
  opts: SignIdentityOptions,
): Promise<{ request: Request; signatureBase: string }> {
  const body = new Uint8Array(await req.clone().arrayBuffer());
  headers.set('Agent', opts.agent);

  const components: string[] = [...required];
  if (body.length > 0) {
    headers.set('Content-Digest', await contentDigest(body));
    components.push('content-digest');
  } else {
    headers.delete('Content-Digest');
  }
  if (headers.has('Idempotency-Key')) components.push('idempotency-key');

  const params = serializeSignatureParams(components, {
    created: opts.now ?? Math.floor(Date.now() / 1000),
    nonce: opts.nonce ?? randomToken(),
    keyid: opts.key.kid,
  });
  const signatureBase = buildSignatureBase({
    method: req.method,
    targetUri: req.url,
    header: (name) => headers.get(name),
    components,
    params,
  });
  const signature = await opts.key.sign(utf8(signatureBase));
  headers.set('Signature-Input', `${SIGNATURE_LABEL}=${params}`);
  headers.set('Signature', `${SIGNATURE_LABEL}=:${base64(signature)}:`);

  const init: RequestInit = { method: req.method, headers, redirect: 'manual' };
  if (body.length > 0) init.body = body as BodyInit;
  return { request: new Request(req.url, init), signatureBase };
}
