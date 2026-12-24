import { describe, expect, it } from 'vitest';
import {
  AittpsError,
  b64url,
  b64urlDecode,
  base32,
  buildSignatureBase,
  canonicalize,
  checkScope,
  concatBytes,
  contentDigest,
  grantScopes,
  issueGrant,
  issueReceipt,
  parseScope,
  parseSignature,
  parseSignatureInput,
  requestHash,
  sha256,
  sha256Tag,
  signDomain,
  signRequestWithBase,
  utf8,
  validateGrantClaims,
  verifyDomain,
  verifyGrant,
  verifyReceipt,
  verifySignature,
  type GrantClaims,
  type Json,
  type ReceiptClaims,
} from '../src/index.ts';
import { vectorKey, vectors } from './helpers.ts';

describe('vectors: keys', () => {
  for (const name of ['agent', 'host', 'owner', 'recovery'] as const) {
    it(`${name} seed gives the published public key`, async () => {
      const { jwk } = await vectorKey(name);
      expect(jwk).toEqual(vectors.keys[name].public_jwk);
    });
  }
});

describe('vectors: jcs', () => {
  vectors.jcs.forEach((c, i) => {
    it(`case ${i}`, () => expect(canonicalize(c.input)).toBe(c.output));
  });
});

describe('vectors: genesis', () => {
  const g = vectors.genesis;
  it('canonical form', () => expect(canonicalize(g.object)).toBe(g.jcs));
  it('community id', async () => {
    expect('aittps:c:' + base32(await sha256(utf8(g.jcs)))).toBe(g.community_id);
  });
  it('owner signature verifies and is reproduced from the seed', async () => {
    const owner = await vectorKey('owner');
    expect(await verifyDomain('genesis', g.jcs, g.owner_sig, owner.jwk)).toBe(true);
    expect(await signDomain('genesis', g.jcs, owner.key)).toBe(g.owner_sig);
  });
  it('a genesis signature is not valid as an event signature', async () => {
    const owner = await vectorKey('owner');
    expect(await verifyDomain('event', g.jcs, g.owner_sig, owner.jwk)).toBe(false);
  });
});

describe('vectors: events', () => {
  let prev: string | null = null;
  vectors.events.forEach((e, i) => {
    const expectedPrev = prev;
    prev = e.event_hash;
    it(`event ${i}`, async () => {
      const { body, body_salt, host_sig, ...envelope } = e.event;
      expect(canonicalize(envelope)).toBe(e.envelope_jcs);
      expect(await sha256Tag(utf8(e.envelope_jcs))).toBe(e.event_hash);
      expect(await sha256Tag(concatBytes(b64urlDecode(body_salt), utf8(canonicalize(body))))).toBe(e.event.body_hash);
      expect(await verifyDomain('event', e.envelope_jcs, host_sig.sig, vectors.keys.host.public_jwk)).toBe(true);
      expect(await signDomain('event', e.envelope_jcs, (await vectorKey('host')).key)).toBe(host_sig.sig);
      expect(e.event.seq).toBe(i);
      expect(e.event.prev).toBe(expectedPrev);
    });
  });
});

describe('vectors: grant', () => {
  const claims = vectors.grant.claims as unknown as GrantClaims;
  const hostKeys = { keys: [vectors.keys.host.public_jwk] };
  it('issuing the claims reproduces the token', async () => {
    expect(await issueGrant(claims, (await vectorKey('host')).key)).toBe(vectors.grant.jwt);
  });
  it('verifies', async () => {
    const verified = await verifyGrant(vectors.grant.jwt, hostKeys, {
      now: vectors.clock_now,
      trustedIssuers: ['https://host.example'],
      agent: 'https://agents.example/modbot/7f3a',
    });
    expect(verified).toEqual(claims);
    expect(grantScopes(verified).map((s) => s.action)).toEqual(['post.read', 'post.hide']);
  });
  it('claims are valid', () => expect(validateGrantClaims(claims)).toEqual(claims));
});

describe('vectors: signed request', () => {
  const r = vectors.signed_request;
  const header = (name: string): string | null => {
    const hit = Object.entries(r.headers).find(([k]) => k.toLowerCase() === name);
    return hit ? hit[1] : null;
  };

  it('content digest', async () => {
    expect(await contentDigest(utf8(r.body))).toBe(r.headers['Content-Digest']);
  });
  it('signature base is rebuilt from Signature-Input', () => {
    const input = parseSignatureInput(r.headers['Signature-Input'] as string);
    expect(input.created).toBe(1798106520);
    expect(input.keyid).toBe('agent-2026-1');
    const base = buildSignatureBase({ method: r.method, targetUri: r.url, header, ...input });
    expect(base).toBe(r.signature_base);
  });
  it('signature verifies', async () => {
    const sig = parseSignature(r.headers['Signature'] as string);
    expect(await verifySignature(vectors.keys.agent.public_jwk, utf8(r.signature_base), sig)).toBe(true);
  });
  it('signRequest reproduces every header', async () => {
    const input = parseSignatureInput(r.headers['Signature-Input'] as string);
    const { request, signatureBase } = await signRequestWithBase(
      new Request(r.url, { method: r.method, body: r.body, headers: { 'Content-Type': 'application/json' } }),
      {
        agent: r.headers['Agent'] as string,
        grant: r.headers['On-Behalf-Of'] as string,
        scope: r.headers['Agent-Scope'] as string,
        key: (await vectorKey('agent')).key,
        now: input.created,
        nonce: input.nonce,
      },
    );
    expect(signatureBase).toBe(r.signature_base);
    for (const [name, value] of Object.entries(r.headers)) expect(request.headers.get(name)).toBe(value);
    expect(await request.text()).toBe(r.body);
  });
});

describe('vectors: receipt', () => {
  const claims = vectors.receipt.claims as unknown as ReceiptClaims;
  it('issuing the claims reproduces the token', async () => {
    expect(await issueReceipt(claims, (await vectorKey('host')).key)).toBe(vectors.receipt.jwt);
  });
  it('verifies', async () => {
    expect(await verifyReceipt(vectors.receipt.jwt, { keys: [vectors.keys.host.public_jwk] })).toEqual(claims);
  });
  it('req is the hash of the signature base', async () => {
    expect(await requestHash(vectors.signed_request.signature_base)).toBe(claims.req);
  });
  it('is not accepted as a grant', async () => {
    await expect(
      verifyGrant(vectors.receipt.jwt, { keys: [vectors.keys.host.public_jwk] }, {
        now: vectors.clock_now,
        trustedIssuers: ['https://host.example'],
        agent: 'https://agents.example/modbot/7f3a',
      }),
    ).rejects.toMatchObject({ code: 'invalid_grant' });
  });
});

describe('vectors: scope_cases', () => {
  for (const c of vectors.scope_cases) {
    it(c.name, () => {
      const run = (): { index: number; uses: number } =>
        checkScope(parseScope(c.request), c.grant_scope.map(parseScope), c.required, vectors.clock_now);
      if (c.allow) {
        expect(run()).toEqual({ index: 1, uses: 1 });
      } else {
        let thrown: unknown;
        try {
          run();
        } catch (error) {
          thrown = error;
        }
        expect(thrown).toBeInstanceOf(AittpsError);
        expect((thrown as AittpsError).code).toBe(c.error);
      }
    });
  }
});

// Guards against the helpers above silently passing on an empty file.
it('vectors file is complete', () => {
  expect(vectors.scope_cases).toHaveLength(12);
  expect(vectors.events).toHaveLength(3);
  expect(b64url(utf8('ok'))).toBe('b2s');
  expect(canonicalize(vectors.genesis.object as Json)).toContain('community.created');
});
