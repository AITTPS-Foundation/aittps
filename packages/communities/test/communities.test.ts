import { describe, expect, it } from 'vitest';
import { canonicalize, type Json } from '@aittpsprotocol/core';
import {
  appendEvent,
  authorize,
  communityId,
  createGenesis,
  createMemoryStore,
  validateBody,
  verifyChain,
  verifyGenesis,
  type Actor,
  type CommunityEvent,
  type CommunityRow,
  type Genesis,
} from '../src/index.ts';
import { vectorKey, vectors } from './helpers.ts';
import { communitySuite } from './suite.ts';

communitySuite('memory', async () => createMemoryStore());

describe('vectors: communities', () => {
  const hostKeys = { keys: [vectors.keys.host.public_jwk] };
  const events: CommunityEvent[] = vectors.events.map((e: { event: CommunityEvent }) => e.event);

  it('createGenesis reproduces the vector genesis, id and owner signature', async () => {
    const owner = await vectorKey('owner');
    const recovery = await vectorKey('recovery');
    const made = await createGenesis(
      { name: 'Demo', created: 1798106400, nonce: vectors.genesis.object.nonce, ownerKeys: [owner.jwk, recovery.jwk] },
      owner.key,
    );
    expect(canonicalize(made.genesis as unknown as Json)).toBe(vectors.genesis.jcs);
    expect(made.id).toBe(vectors.genesis.community_id);
    expect(made.ownerSig).toBe(vectors.genesis.owner_sig);
    expect(await communityId(vectors.genesis.object as Genesis)).toBe(vectors.genesis.community_id);
    expect(await verifyGenesis(made.genesis, { kid: 'owner-1', sig: made.ownerSig })).toBe(true);
    expect(await verifyGenesis(made.genesis, { kid: 'owner-recovery-1', sig: made.ownerSig })).toBe(false);
  });

  it('the vector chain verifies', async () => {
    expect(await verifyChain(events, hostKeys)).toEqual({ ok: true });
  });

  it('the vector chain verifies from the middle, and with a stub in place of an event', async () => {
    expect(await verifyChain(events.slice(1), hostKeys)).toEqual({ ok: true });
    const stub = { seq: 1, prev: vectors.events[1].event.prev, hash: vectors.events[1].event_hash };
    expect(await verifyChain([events[0]!, stub, events[2]!], hostKeys)).toEqual({ ok: true });
    expect(await verifyChain([events[0]!, { ...stub, hash: vectors.events[0].event_hash }, events[2]!], hostKeys)).toEqual({ ok: false, brokenAt: 2 });
  });

  it('the vector chain verifies with the post body erased, and not with it changed', async () => {
    const { body: _b, body_salt: _s, ...erased } = events[1]!;
    expect(await verifyChain([events[0]!, erased, events[2]!], hostKeys)).toEqual({ ok: true });
    expect(await verifyChain([events[0]!, { ...events[1]!, body: { text: 'Buy followers  now' } }, events[2]!], hostKeys)).toEqual({ ok: false, brokenAt: 1 });
    expect(await verifyChain([events[0]!, { ...events[1]!, body_salt: 'AAAAAAAAAAAAAAAAAAAAAA' }, events[2]!], hostKeys)).toEqual({ ok: false, brokenAt: 1 });
  });

  it('the genesis event cannot be erased or swapped', async () => {
    const { body: _b, body_salt: _s, ...erased } = events[0]!;
    expect(await verifyChain([erased, events[1]!, events[2]!], hostKeys)).toEqual({ ok: false, brokenAt: 0 });
    expect(await verifyChain([events[1]!, events[0]!, events[2]!], hostKeys)).toMatchObject({ ok: false });
    expect(await verifyChain([{ ...events[0]!, extra: 1 } as unknown as CommunityEvent], hostKeys)).toEqual({ ok: false, brokenAt: 0 });
  });

  it('appendEvent writes events the same shape as the vectors', async () => {
    const store = createMemoryStore();
    const host = await vectorKey('host');
    const g = vectors.genesis;
    const appended = await store.transaction(async (tx) => {
      await tx.createCommunity({
        id: g.community_id, slug: 'demo', name: 'Demo', genesis: g.object, owner_keys: { keys: g.object.owner_keys },
        private: false, head_seq: -1, head_hash: '', status: 'active', moved_to: null,
      });
      const first = await appendEvent(tx, {
        community: g.community_id, type: 'community.created', channel: null, author: 'mem_owner', authorKind: 'human',
        body: { genesis: g.object, owner_sig: { kid: 'owner-1', sig: g.owner_sig } }, time: 1798106400, key: host.key,
      });
      const second = await appendEvent(tx, {
        community: g.community_id, type: 'post.created', channel: 'general', author: 'mem_4f8a', authorKind: 'human',
        body: { text: 'Buy followers now' }, time: 1798106460, key: host.key,
      });
      return [first, second];
    });
    expect(Object.keys(appended[1]!).sort()).toEqual(Object.keys(events[1]!).sort());
    expect(appended[0]).toMatchObject({ seq: 0, prev: null });
    expect(appended[1]).toMatchObject({ seq: 1, channel: 'general', author_kind: 'human' });
    expect(await verifyChain(appended, hostKeys)).toEqual({ ok: true });
  });
});

describe('event bodies', () => {
  const bad = (type: Parameters<typeof validateBody>[0], body: unknown): boolean => {
    try {
      validateBody(type, body);
      return false;
    } catch {
      return true;
    }
  };
  it('rejects unknown and missing fields', () => {
    expect(bad('post.created', { text: 'hi', admin: true })).toBe(true);
    expect(bad('post.created', {})).toBe(true);
    expect(bad('post.hidden', { target: 'evt_1' })).toBe(true);
    expect(bad('post.hidden', { target: 'grt_1', reason: 'x' })).toBe(true);
    expect(bad('member.muted', { member: 'mem_1', until: 'tomorrow', reason: 'x' })).toBe(true);
    expect(bad('role.changed', { member: 'mem_1', role: 'owner' })).toBe(true);
    expect(bad('channel.created', { channel: 'General', name: 'x', archived: false })).toBe(true);
    expect(bad('agent.granted', { agent: 'https://a.example/x', grant: 'grt_1', scope: [], exp: 5 })).toBe(true);
    expect(bad('post.hidden', { target: 'evt_1', reason: 'spam', grant: 'grt_1' })).toBe(false);
    expect(bad('post.created', { text: 'hi', reply_to: 'evt_1' })).toBe(false);
  });
});

describe('authorize: agents', () => {
  const community = { status: 'active' } as CommunityRow;
  const agent = (action: string): Actor => ({ kind: 'agent', agent: 'https://agents.example/modbot/7f3a', grant: 'grt_test1', action });
  const refused = (fn: () => void): boolean => {
    try {
      fn();
      return false;
    } catch {
      return true;
    }
  };

  it('can never manage roles, grant, export or move, whatever its grant says', () => {
    for (const action of ['role.manage', 'agent.grant', 'community.export', 'community.move'] as const) {
      expect(refused(() => authorize(agent(action), action, { community })), action).toBe(true);
    }
  });
  it('ranks above a member and below a moderator', () => {
    expect(refused(() => authorize(agent('member.remove'), 'member.remove', { community, target: 'member' }))).toBe(false);
    expect(refused(() => authorize(agent('member.remove'), 'member.remove', { community, target: 'moderator' }))).toBe(true);
    expect(refused(() => authorize(agent('post.hide'), 'post.hide', { community, target: 'agent' }))).toBe(true);
    const moderator: Actor = { kind: 'human', member: 'mem_1', role: 'moderator', muted: false };
    expect(refused(() => authorize(moderator, 'post.hide', { community, target: 'agent' }))).toBe(false);
  });
  it('is held to the action the verifier checked', () => {
    expect(refused(() => authorize(agent('post.read'), 'post.hide', { community }))).toBe(true);
  });
  it('nothing can be changed in a community that has moved or closed', () => {
    const moved = { status: 'moved' } as CommunityRow;
    const owner: Actor = { kind: 'human', member: 'mem_1', role: 'owner', muted: false };
    expect(refused(() => authorize(owner, 'post.create', { community: moved }))).toBe(true);
    expect(refused(() => authorize(owner, 'post.read', { community: moved }))).toBe(false);
  });
});
