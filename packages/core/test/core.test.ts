import { describe, expect, it } from 'vitest';
import {
  AittpsError,
  b64url,
  b64urlDecode,
  base64,
  base64Decode,
  canonicalize,
  checkScope,
  formatScope,
  generateSigningKey,
  issueGrant,
  parseAmount,
  parseJson,
  parseJwk,
  parseJwks,
  parseScope,
  parseSignatureInput,
  signJwt,
  ulid,
  utf8,
  verifyGrant,
  verifyJwt,
  type GrantClaims,
  type Scope,
} from '../src/index.ts';
import { vectorKey, vectors } from './helpers.ts';

const NOW = vectors.clock_now;
const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (error) {
    if (error instanceof AittpsError) return error.code;
    throw error;
  }
  return 'no error';
};

describe('scope: max', () => {
  const grant = [parseScope('purchase;max=50USD')];
  const check = (request: string, minor: number | undefined, currency = 'USD'): string =>
    code(() =>
      checkScope(parseScope(request), grant, { action: 'purchase', ...(minor === undefined ? {} : { amount: { minor, currency } }) }, NOW),
    );

  it('parses amounts into integer minor units', () => {
    expect(parseAmount('50USD')).toEqual({ minor: 5000, currency: 'USD' });
    expect(parseAmount('49.99USD')).toEqual({ minor: 4999, currency: 'USD' });
    expect(parseAmount('0.5EUR')).toEqual({ minor: 50, currency: 'EUR' });
    expect(parseAmount('999999999999.99USD').minor).toBe(99999999999999);
  });
  it('rejects malformed amounts', () => {
    for (const bad of ['50', 'USD', '50usd', '1.234USD', '1234567890123USD', '05USD', '-5USD', '5.USD', '50USDX']) {
      expect(code(() => parseScope(`purchase;max=${bad}`)), bad).toBe('invalid_scope');
    }
  });
  it('allows an amount at or under both limits', () => {
    expect(check('purchase;max=50USD', 5000)).toBe('no error');
    expect(check('purchase;max=49.99USD', 4999)).toBe('no error');
    expect(check('purchase;max=20USD', 1)).toBe('no error');
  });
  it('refuses a request max above the grant max', () => {
    expect(check('purchase;max=50.01USD', 100)).toBe('insufficient_scope');
  });
  it('refuses a real amount above the request max', () => {
    expect(check('purchase;max=20USD', 2001)).toBe('insufficient_scope');
  });
  it('refuses a different currency', () => {
    expect(check('purchase;max=50EUR', 100, 'EUR')).toBe('insufficient_scope');
    expect(check('purchase;max=50USD', 100, 'EUR')).toBe('insufficient_scope');
  });
  it('refuses when the grant has max and the request omits it', () => {
    expect(check('purchase', 100)).toBe('insufficient_scope');
  });
  it('refuses when the grant has max and the host has no amount for the resource', () => {
    expect(check('purchase;max=50USD', undefined)).toBe('insufficient_scope');
  });
});

describe('scope: exp', () => {
  const required = { action: 'post.read' };
  const check = (request: string, grant: string[]): string =>
    code(() => checkScope(parseScope(request), grant.map(parseScope), required, NOW));

  it('allows when both are in the future and the request is not later', () => {
    expect(check(`post.read;exp=${NOW + 10}`, [`post.read;exp=${NOW + 10}`])).toBe('no error');
    expect(check('post.read', [`post.read;exp=${NOW + 1}`])).toBe('no error');
    expect(check(`post.read;exp=${NOW + 1}`, ['post.read'])).toBe('no error');
  });
  it('a passed grant exp is expired', () => {
    expect(check('post.read', [`post.read;exp=${NOW}`])).toBe('expired');
    expect(check('post.read', [`post.read;exp=${NOW - 1}`])).toBe('expired');
  });
  it('a passed request exp is expired', () => {
    expect(check(`post.read;exp=${NOW}`, ['post.read'])).toBe('expired');
  });
  it('a request exp later than the grant exp is refused', () => {
    expect(check(`post.read;exp=${NOW + 11}`, [`post.read;exp=${NOW + 10}`])).toBe('insufficient_scope');
  });
  it('a live scope is used even when another one for the action has expired', () => {
    expect(check('post.read', [`post.read;exp=${NOW - 1}`, 'post.read'])).toBe('no error');
  });
  it('rejects malformed exp', () => {
    for (const bad of ['0', '-1', '1.5', 'soon', '01']) {
      expect(code(() => parseScope(`post.read;exp=${bad}`)), bad).toBe('invalid_scope');
    }
  });
});

describe('scope: grammar', () => {
  it('round trips', () => {
    for (const text of ['post.hide', 'post.hide;in=general;uses=1', 'purchase;max=49.99USD;uses=1;exp=1792713600', 'read:inbox']) {
      expect(formatScope(parseScope(text))).toBe(text);
    }
  });
  it('rejects everything outside the grammar', () => {
    const bad = ['', ';in=a', 'post.hide;', 'post.hide;in', 'post.hide;in=', 'post.hide;in=General', 'post hide',
      'post.hide;uses=1000001', 'post.hide;uses=01', 'post.hide;in="a"', 'post.hide;IN=a', 'a'.repeat(65)];
    for (const text of bad) expect(code(() => parseScope(text)), JSON.stringify(text)).toBe('invalid_scope');
  });
  it('picks the scope for the right channel among several', () => {
    const grant: Scope[] = ['post.hide;in=general', 'post.hide;in=memes'].map(parseScope);
    expect(checkScope(parseScope('post.hide;in=memes'), grant, { action: 'post.hide', in: 'memes' }, NOW).index).toBe(1);
  });
  it('a grant limited to a channel does not cover a resource with no channel', () => {
    const grant = [parseScope('member.mute;in=general')];
    expect(code(() => checkScope(parseScope('member.mute;in=general'), grant, { action: 'member.mute', in: null }, NOW)))
      .toBe('insufficient_scope');
  });
});

describe('encoding', () => {
  it('base64 round trips and is strict', () => {
    for (let n = 0; n < 40; n++) {
      const bytes = crypto.getRandomValues(new Uint8Array(n));
      expect(b64urlDecode(b64url(bytes))).toEqual(bytes);
      expect(base64Decode(base64(bytes))).toEqual(bytes);
      expect(base64(bytes)).toBe(Buffer.from(bytes).toString('base64'));
      expect(b64url(bytes)).toBe(Buffer.from(bytes).toString('base64url'));
    }
    for (const bad of ['a', 'ab==', 'a+b', 'a b', 'QR']) expect(code(() => b64urlDecode(bad)), bad).toBe('invalid_request');
    for (const bad of ['YQ', 'YQ=', 'Y===', 'YR==', 'a-b_']) expect(code(() => base64Decode(bad)), bad).toBe('invalid_request');
  });
  it('ulid is 26 Crockford characters and sorts by time', () => {
    expect(ulid()).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/);
    expect(ulid(1000) < ulid(2000)).toBe(true);
  });
});

describe('json', () => {
  it('rejects duplicate keys, deep nesting, oversize and malformed input', () => {
    expect(code(() => parseJson('{"a":1,"a":2}'))).toBe('invalid_request');
    expect(code(() => parseJson('{"a":{"b":1,"b":2}}'))).toBe('invalid_request');
    expect(code(() => parseJson('[' .repeat(17) + ']'.repeat(17)))).toBe('invalid_request');
    expect(code(() => parseJson('['.repeat(16) + ']'.repeat(16)))).toBe('no error');
    expect(code(() => parseJson(JSON.stringify('x'.repeat(70000))))).toBe('invalid_request');
    for (const bad of ['', '{', '{"a":1,}', '[1,]', "{'a':1}", '01', '1 2', '{"a":1}x', '"\n"', 'nul', '{"__proto__":1}']) {
      expect(code(() => parseJson(bad)), bad).toBe('invalid_request');
    }
  });
  it('agrees with JSON.parse on valid input', () => {
    const text = '{"a":[1,-2,3.5,1e3,true,false,null,"\\u00e9\\n\\"q\\""],"b":{"c":{}},"d":[]}';
    expect(parseJson(` ${text}\n`)).toEqual(JSON.parse(text));
  });
  it('canonical JSON refuses floats and broken Unicode', () => {
    expect(code(() => canonicalize(1.5))).toBe('invalid_request');
    expect(code(() => canonicalize({ a: 2 ** 60 }))).toBe('invalid_request');
    expect(code(() => canonicalize('\ud800'))).toBe('invalid_request');
    expect(canonicalize({ '\u20ac': 1, '\r': 2, 'a': -0 })).toBe('{"\\r":2,"a":0,"\u20ac":1}');
  });
});

describe('keys', () => {
  const good = vectors.keys.agent.public_jwk;
  it('rejects a document with a private value', () => {
    expect(code(() => parseJwk({ ...good, d: 'AAAA' }))).toBe('invalid_identity');
  });
  it('rejects other key types, bad key IDs and repeated key IDs', () => {
    expect(code(() => parseJwk({ ...good, kty: 'EC' }))).toBe('invalid_identity');
    expect(code(() => parseJwk({ ...good, crv: 'X25519' }))).toBe('invalid_identity');
    expect(code(() => parseJwk({ ...good, alg: 'none' }))).toBe('invalid_identity');
    expect(code(() => parseJwk({ ...good, kid: 'has space' }))).toBe('invalid_identity');
    expect(code(() => parseJwk({ ...good, x: 'AAAA' }))).toBe('invalid_identity');
    expect(code(() => parseJwks({ keys: [good, good] }))).toBe('invalid_identity');
    expect(parseJwks({ keys: [good] }).keys[0]).toEqual(good);
  });
});

describe('jwt', () => {
  const keys = { keys: [vectors.keys.host.public_jwk] };
  const enc = (value: unknown): string => b64url(utf8(JSON.stringify(value)));
  const verify = (jwt: string): Promise<unknown> => verifyJwt(jwt, 'aittps-grant+jwt', keys, 'invalid_grant');
  const [h, p, s] = vectors.grant.jwt.split('.') as [string, string, string];

  it('rejects alg none, with or without a signature', async () => {
    const none = enc({ alg: 'none', kid: 'host-2026-1', typ: 'aittps-grant+jwt' });
    await expect(verify(`${none}.${p}.`)).rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(verify(`${none}.${p}.${s}`)).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('rejects other algorithms, types, key IDs and extra header members', async () => {
    for (const header of [
      { alg: 'HS256', kid: 'host-2026-1', typ: 'aittps-grant+jwt' },
      { alg: 'EdDSA', kid: 'host-2026-1', typ: 'JWT' },
      { alg: 'EdDSA', kid: 'someone-else', typ: 'aittps-grant+jwt' },
      { alg: 'EdDSA', kid: 'host-2026-1', typ: 'aittps-grant+jwt', jwk: vectors.keys.agent.public_jwk },
    ]) {
      await expect(verify(`${enc(header)}.${p}.${s}`)).rejects.toMatchObject({ code: 'invalid_grant' });
    }
  });
  it('rejects a changed payload or signature', async () => {
    const claims = { ...vectors.grant.claims, scope: ['member.remove'] };
    await expect(verify(`${h}.${enc(claims)}.${s}`)).rejects.toMatchObject({ code: 'invalid_grant' });
    const flipped = (s.startsWith('A') ? 'B' : 'A') + s.slice(1);
    await expect(verify(`${h}.${p}.${flipped}`)).rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(verify(`${h}.${p}`)).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('rejects a token signed by a key that is not the host key', async () => {
    const other = await generateSigningKey('host-2026-1');
    const forged = await signJwt('aittps-grant+jwt', vectors.grant.claims, other.key);
    await expect(verify(forged)).rejects.toMatchObject({ code: 'invalid_grant' });
  });
});

describe('grant', () => {
  const base = vectors.grant.claims as unknown as GrantClaims;
  const keys = { keys: [vectors.keys.host.public_jwk] };
  const opts = { now: NOW, trustedIssuers: ['https://host.example'], agent: base.agent };
  const issue = async (claims: unknown): Promise<string> => issueGrant(claims as GrantClaims, (await vectorKey('host')).key);

  it('refuses to issue bad claims', async () => {
    const bad: Record<string, unknown>[] = [
      { ...base, exp: base.iat + 91 * 86400 },
      { ...base, exp: base.iat },
      { ...base, scope: [] },
      { ...base, scope: Array.from({ length: 33 }, () => 'post.read') },
      { ...base, scope: ['post.hide;foo=1'] },
      { ...base, principal: 'robot' },
      { ...base, jti: 'rcp_test1' },
      { ...base, admin: true },
      { ...base, iss: 'https://host.example/' },
      { ...base, community: 'aittps:c:short' },
      { ...base, iat: 1.5 },
    ];
    for (const claims of bad) await expect(issue(claims)).rejects.toMatchObject({ code: 'invalid_grant' });
  });
  it('is expired at and after exp', async () => {
    await expect(verifyGrant(vectors.grant.jwt, keys, { ...opts, now: base.exp })).rejects.toMatchObject({ code: 'expired' });
    await expect(verifyGrant(vectors.grant.jwt, keys, { ...opts, now: base.exp - 1 })).resolves.toBeTruthy();
  });
  it('is refused for another agent, an untrusted issuer, or before it was issued', async () => {
    await expect(verifyGrant(vectors.grant.jwt, keys, { ...opts, agent: 'https://agents.example/other' }))
      .rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(verifyGrant(vectors.grant.jwt, keys, { ...opts, trustedIssuers: ['https://evil.example'] }))
      .rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(verifyGrant(vectors.grant.jwt, keys, { ...opts, now: base.iat - 31 }))
      .rejects.toMatchObject({ code: 'invalid_grant' });
  });
});

describe('signature input', () => {
  const good = vectors.signed_request.headers['Signature-Input'] as string;
  it('accepts components and parameters in any order', () => {
    const reordered =
      'aittps=("agent-scope" "@target-uri" "content-digest" "agent" "@method" "on-behalf-of");alg="ed25519";keyid="agent-2026-1";nonce="CAgICAgICAgICAgICAgICA";created=1798106520';
    expect(parseSignatureInput(reordered).components[0]).toBe('agent-scope');
    expect(parseSignatureInput(good).components).toHaveLength(6);
  });
  it('rejects anything malformed or unknown', () => {
    const bad = [
      good.replace('aittps=', 'sig1='),
      good.replace(';alg="ed25519"', ''),
      good.replace('ed25519', 'rsa-pss-sha512'),
      good.replace(';nonce="CAgICAgICAgICAgICAgICA"', ''),
      good.replace('CAgICAgICAgICAgICAgICA', 'short'),
      good.replace('"agent"', '"agent" "agent"'),
      good.replace('"agent"', '"cookie"'),
      good + ';expires=1798106999',
      good + ';created=1',
      good.replace('created=1798106520', 'created=-5'),
      good + ', sig2=("@method");created=1',
      good.replace(');', ') ;'),
    ];
    for (const header of bad) expect(code(() => parseSignatureInput(header)), header.slice(0, 60)).toBe('invalid_request');
  });
});
