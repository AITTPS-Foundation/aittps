import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AittpsError } from '@aittpsprotocol/core';
import {
  changeRole,
  createChannel,
  createCommunity,
  createGenesis,
  createPost,
  editPost,
  erasePost,
  hidePost,
  muteMember,
  readEvents,
  removeMember,
  rowToEvent,
  verifyChain,
  type CommunityEvent,
  type Stub,
  type Store,
  type Viewer,
} from '../src/index.ts';
import { vectorKey, world, type World } from './helpers.ts';

const code = async (run: () => Promise<unknown>): Promise<string> => {
  try {
    await run();
  } catch (error) {
    if (error instanceof AittpsError) return error.code;
    throw error;
  }
  return 'no error';
};

/**
 * The communities test suite. It is run against every store, so the in-memory store and
 * Postgres are held to exactly the same behaviour.
 */
export function communitySuite(name: string, makeStore: () => Promise<Store>): void {
  describe(`communities on ${name}`, () => {
    let store: Store;
    let w: World;
    const all = async (viewer?: Viewer): Promise<(CommunityEvent | Stub)[]> =>
      (
        await store.transaction(async (tx) =>
          readEvents(tx, viewer ?? { kind: 'human', member: w.owner.id, role: 'owner' }, await w.c(tx), { limit: 200 }),
        )
      ).events;

    beforeAll(async () => {
      store = await makeStore();
      w = await world(store);
    });
    afterAll(async () => {
      await store.close();
    });

    it('creates a community whose id is the hash of its genesis', async () => {
      expect(w.community.id).toMatch(/^aittps:c:[a-z2-7]{52}$/);
      expect(w.community).toMatchObject({ name: 'Demo', status: 'active', head_seq: 2 });
      const events = await all();
      expect(events.map((e) => ('type' in e ? e.type : 'stub'))).toEqual(['community.created', 'channel.created', 'channel.created']);
      expect(await verifyChain(events, w.hostKeys)).toEqual({ ok: true });
    });

    it('refuses a genesis that is unsigned, signed by another key, or reused', async () => {
      const stranger = await vectorKey('owner');
      const recovery = await vectorKey('recovery');
      const { genesis, ownerSig } = await createGenesis({ name: 'Other', ownerKeys: [stranger.jwk, recovery.jwk], created: w.now.t }, stranger.key);
      const make = (slug: string, sig: { kid: string; sig: string }, g: unknown = genesis): Promise<string> =>
        code(() => store.transaction((tx) => createCommunity(w.env, tx, { accountId: 'a', slug, displayName: 'A', genesis: g, ownerSig: sig })));
      const slug = 'other-' + Math.random().toString(36).slice(2, 10);
      expect(await make(slug, { kid: 'owner-1', sig: ownerSig.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) })).toBe('invalid_request');
      expect(await make(slug, { kid: 'owner-recovery-1', sig: ownerSig })).toBe('invalid_request');
      expect(await make(slug, { kid: 'owner-1', sig: ownerSig }, { ...genesis, name: 'Renamed' })).toBe('invalid_request');
      expect(await make('Bad Slug', { kid: 'owner-1', sig: ownerSig })).toBe('invalid_request');
      expect(await make(w.community.slug, { kid: 'owner-1', sig: ownerSig })).toBe('invalid_request');
      expect(await make(slug, { kid: 'owner-1', sig: ownerSig })).toBe('no error');
      expect(await make(slug + 'x', { kid: 'owner-1', sig: ownerSig })).toBe('invalid_request');
    });

    it('100 parallel posts get seq values with no gaps or duplicates', async () => {
      const member = await w.join('acct_parallel');
      const actor = await w.actor(member);
      const before = (await w.fresh()).head_seq;
      const posted = await Promise.all(
        Array.from({ length: 100 }, (_, i) =>
          store.transaction(async (tx) => createPost(w.env, tx, actor, await w.c(tx), 'general', { text: `post ${i}` })),
        ),
      );
      const seqs = posted.map((e) => e.seq).sort((a, b) => a - b);
      expect(seqs).toEqual(Array.from({ length: 100 }, (_, i) => before + 1 + i));
      expect(new Set(posted.map((e) => e.id)).size).toBe(100);
      expect((await w.fresh()).head_seq).toBe(before + 100);
      expect(await verifyChain(await all(), w.hostKeys)).toEqual({ ok: true });
    });

    it('a failed write leaves no event and no gap', async () => {
      const actor = await w.actor(w.owner);
      const before = (await w.fresh()).head_seq;
      await expect(
        store.transaction(async (tx) => {
          await createPost(w.env, tx, actor, await w.c(tx), 'general', { text: 'will be rolled back' });
          throw new Error('boom');
        }),
      ).rejects.toThrow('boom');
      expect((await w.fresh()).head_seq).toBe(before);
      const next = await store.transaction(async (tx) => createPost(w.env, tx, actor, await w.c(tx), 'general', { text: 'kept' }));
      expect(next.seq).toBe(before + 1);
    });

    it('detects a changed, reordered, removed or forged event', async () => {
      const events = await all();
      const full = events.filter((e): e is CommunityEvent => 'id' in e);
      const i = full.findIndex((e) => e.type === 'post.created');
      const swap = <T,>(list: T[], a: number, b: number): T[] => {
        const out = [...list];
        [out[a], out[b]] = [out[b] as T, out[a] as T];
        return out;
      };
      const change = (patch: Partial<CommunityEvent>): CommunityEvent[] => full.map((e, n) => (n === i ? { ...e, ...patch } : e));
      const seq = (full[i] as CommunityEvent).seq;

      expect(await verifyChain(full, w.hostKeys)).toEqual({ ok: true });
      expect(await verifyChain(change({ body: { text: 'edited history' } }), w.hostKeys)).toEqual({ ok: false, brokenAt: seq });
      expect(await verifyChain(change({ author: 'mem_someoneelse' }), w.hostKeys)).toEqual({ ok: false, brokenAt: seq });
      expect(await verifyChain(change({ time: 1 }), w.hostKeys)).toEqual({ ok: false, brokenAt: seq });
      expect(await verifyChain(change({ channel: 'memes' }), w.hostKeys)).toEqual({ ok: false, brokenAt: seq });
      expect((await verifyChain(swap(full, i, i + 1), w.hostKeys)).ok).toBe(false);
      expect(await verifyChain(full.filter((_, n) => n !== i), w.hostKeys)).toEqual({ ok: false, brokenAt: seq + 1 });
      expect((await verifyChain(full, { keys: [(await vectorKey('agent')).jwk] })).ok).toBe(false);
      // A host that re-signs a rewritten event still breaks the next event's `prev`.
      const resigned = await rowToEvent({ ...(await store.transaction((tx) => tx.event((full[i] as CommunityEvent).id)))! }, true);
      expect((await verifyChain(change({ ...resigned, time: resigned.time + 1 }), w.hostKeys)).ok).toBe(false);
    });

    it('the chain still verifies after an erase, and the text is gone', async () => {
      const member = await w.join('acct_erase');
      const actor = await w.actor(member);
      const post = await store.transaction(async (tx) => createPost(w.env, tx, actor, await w.c(tx), 'general', { text: 'my secret' }));
      await store.transaction(async (tx) => editPost(w.env, tx, actor, await w.c(tx), post.id, { text: 'my secret, edited' }));
      await store.transaction(async (tx) => erasePost(w.env, tx, actor, await w.c(tx), post.id));

      const events = await all();
      expect(JSON.stringify(events)).not.toContain('my secret');
      const erased = events.find((e) => 'id' in e && e.id === post.id) as CommunityEvent;
      expect(erased.body).toBeUndefined();
      expect(erased.body_salt).toBeUndefined();
      expect(erased.body_hash).toBe(post.body_hash);
      expect(await verifyChain(events, w.hostKeys)).toEqual({ ok: true });
      const row = await store.transaction((tx) => tx.event(post.id));
      expect(row).toMatchObject({ body: null, body_salt: null });
      expect(await code(() => store.transaction(async (tx) => erasePost(w.env, tx, actor, await w.c(tx), post.id)))).toBe('invalid_request');
    });

    it('a hidden post keeps its body for moderators only', async () => {
      const author = await w.join('acct_spammer');
      const mod = await w.join('acct_mod', 'moderator');
      const other = await w.join('acct_other');
      const post = await store.transaction(async (tx) =>
        createPost(w.env, tx, await w.a(tx, author), await w.c(tx), 'general', { text: 'Buy followers now' }),
      );
      const hidden = await store.transaction(async (tx) => hidePost(w.env, tx, await w.a(tx, mod), await w.c(tx), post.id, { reason: 'spam' }));
      expect(hidden).toMatchObject({ type: 'post.hidden', channel: 'general', author: mod.id, body: { target: post.id, reason: 'spam' } });

      const find = async (viewer: Viewer, id: string): Promise<CommunityEvent> =>
        (await all(viewer)).find((e) => 'id' in e && e.id === id) as CommunityEvent;
      const asMod: Viewer = { kind: 'human', member: mod.id, role: 'moderator' };
      const asOther: Viewer = { kind: 'human', member: other.id, role: 'member' };
      const asAuthor: Viewer = { kind: 'human', member: author.id, role: 'member' };

      expect((await find(asMod, post.id)).body).toEqual({ text: 'Buy followers now' });
      expect((await find(asOther, post.id)).body).toBeUndefined();
      // The reason is shown to moderators and the person affected, nobody else.
      expect((await find(asMod, hidden.id)).body).toMatchObject({ reason: 'spam' });
      expect((await find(asAuthor, hidden.id)).body).toMatchObject({ reason: 'spam' });
      expect((await find(asOther, hidden.id)).body).toBeUndefined();
      expect(await verifyChain(await all(asOther), w.hostKeys)).toEqual({ ok: true });
      expect(await code(() => store.transaction(async (tx) => hidePost(w.env, tx, await w.a(tx, mod), await w.c(tx), post.id, { reason: 'again' })))).toBe('invalid_request');
    });

    it('enforces the role table', async () => {
      const member = await w.join('acct_m1');
      const member2 = await w.join('acct_m2');
      const mod = await w.join('acct_mod2', 'moderator');
      const mod2 = await w.join('acct_mod3', 'moderator');
      const admin = await w.join('acct_admin', 'admin');
      const admin2 = await w.join('acct_admin2', 'admin');
      const post = await store.transaction(async (tx) => createPost(w.env, tx, await w.a(tx, member2), await w.c(tx), 'memes', { text: 'hello' }));
      const adminPost = await store.transaction(async (tx) => createPost(w.env, tx, await w.a(tx, admin), await w.c(tx), 'memes', { text: 'from admin' }));
      const until = w.now.t + 3600;
      const run = (fn: (tx: Parameters<Parameters<Store['transaction']>[0]>[0], c: World['community']) => Promise<unknown>): Promise<string> =>
        code(() => store.transaction(async (tx) => fn(tx, await w.c(tx))));

      // A member can post, and nothing else.
      expect(await run(async (tx, c) => hidePost(w.env, tx, await w.a(tx, member), c, post.id, { reason: 'x' }))).toBe('forbidden');
      expect(await run(async (tx, c) => muteMember(w.env, tx, await w.a(tx, member), c, member2.id, { until, reason: 'x' }))).toBe('forbidden');
      expect(await run(async (tx, c) => removeMember(w.env, tx, await w.a(tx, member), c, member2.id, { reason: 'x' }))).toBe('forbidden');
      expect(await run(async (tx, c) => createChannel(w.env, tx, await w.a(tx, member), c, { id: 'mine', name: 'mine' }))).toBe('forbidden');
      expect(await run(async (tx, c) => changeRole(w.env, tx, await w.a(tx, member), c, member2.id, { role: 'moderator' }))).toBe('forbidden');
      expect(await run(async (tx, c) => editPost(w.env, tx, await w.a(tx, member), c, post.id, { text: 'not mine' }))).toBe('forbidden');
      expect(await run(async (tx, c) => erasePost(w.env, tx, await w.a(tx, member), c, post.id))).toBe('forbidden');

      // A moderator can moderate members, but not manage channels or roles, or act on equals and above.
      expect(await run(async (tx, c) => createChannel(w.env, tx, await w.a(tx, mod), c, { id: 'mods', name: 'mods' }))).toBe('forbidden');
      expect(await run(async (tx, c) => changeRole(w.env, tx, await w.a(tx, mod), c, member.id, { role: 'moderator' }))).toBe('forbidden');
      expect(await run(async (tx, c) => muteMember(w.env, tx, await w.a(tx, mod), c, mod2.id, { until, reason: 'x' }))).toBe('forbidden');
      expect(await run(async (tx, c) => removeMember(w.env, tx, await w.a(tx, mod), c, admin.id, { reason: 'x' }))).toBe('forbidden');
      expect(await run(async (tx, c) => hidePost(w.env, tx, await w.a(tx, mod), c, adminPost.id, { reason: 'x' }))).toBe('forbidden');
      expect(await run(async (tx, c) => muteMember(w.env, tx, await w.a(tx, mod), c, member.id, { until, reason: 'flooding' }))).toBe('no error');

      // A muted member cannot post until the mute ends.
      expect(await run(async (tx, c) => createPost(w.env, tx, await w.a(tx, member), c, 'general', { text: 'x' }))).toBe('forbidden');
      w.now.t = until;
      expect(await run(async (tx, c) => createPost(w.env, tx, await w.a(tx, member), c, 'general', { text: 'x' }))).toBe('no error');

      // An admin can manage roles below their own, never the owner, never an equal.
      expect(await run(async (tx, c) => changeRole(w.env, tx, await w.a(tx, admin), c, member.id, { role: 'moderator' }))).toBe('no error');
      expect(await run(async (tx, c) => changeRole(w.env, tx, await w.a(tx, admin), c, member.id, { role: 'owner' }))).toBe('invalid_request');
      expect(await run(async (tx, c) => changeRole(w.env, tx, await w.a(tx, admin), c, admin2.id, { role: 'member' }))).toBe('forbidden');
      expect(await run(async (tx, c) => changeRole(w.env, tx, await w.a(tx, admin), c, w.owner.id, { role: 'member' }))).toBe('forbidden');
      expect(await run(async (tx, c) => removeMember(w.env, tx, await w.a(tx, admin), c, w.owner.id, { reason: 'coup' }))).toBe('forbidden');
      expect(await run(async (tx, c) => createChannel(w.env, tx, await w.a(tx, admin), c, { id: 'art', name: 'Art' }))).toBe('no error');
      expect(await run(async (tx, c) => removeMember(w.env, tx, await w.a(tx, admin), c, member2.id, { reason: 'spam' }))).toBe('no error');

      // A removed member is gone: they cannot act and cannot be acted on again.
      expect(await run(async (tx, c) => removeMember(w.env, tx, await w.a(tx, admin), c, member2.id, { reason: 'again' }))).toBe('not_found');
      expect(await verifyChain(await all(), w.hostKeys)).toEqual({ ok: true });
    });

    it('validates posts', async () => {
      const actor = await w.actor(w.owner);
      const post = (input: { text: unknown; reply_to?: unknown }, channel = 'general'): Promise<string> =>
        code(() => store.transaction(async (tx) => createPost(w.env, tx, actor, await w.c(tx), channel, input)));
      expect(await post({ text: '' })).toBe('invalid_request');
      expect(await post({ text: 'x'.repeat(10_001) })).toBe('invalid_request');
      expect(await post({ text: 42 })).toBe('invalid_request');
      expect(await post({ text: 'x'.repeat(10_000) })).toBe('no error');
      expect(await post({ text: 'hi' }, 'no-such-channel')).toBe('not_found');
      expect(await post({ text: 'hi', reply_to: 'evt_doesnotexist' })).toBe('not_found');
      const parent = await store.transaction(async (tx) => createPost(w.env, tx, actor, await w.c(tx), 'general', { text: 'parent' }));
      expect(await post({ text: 'reply', reply_to: parent.id })).toBe('no error');
      expect(await post({ text: 'reply', reply_to: parent.id }, 'memes')).toBe('invalid_request');
    });

    it('pages through events and gives stubs outside the requested channel', async () => {
      const viewer: Viewer = { kind: 'human', member: w.owner.id, role: 'owner' };
      const community = await w.fresh();
      const collected: (CommunityEvent | Stub)[] = [];
      let after = -1;
      for (;;) {
        const page = await store.transaction((tx) => readEvents(tx, viewer, community, { after, limit: 37 }));
        collected.push(...page.events);
        if (page.next === null) break;
        expect(page.events).toHaveLength(37);
        after = page.next;
      }
      expect(collected).toHaveLength(community.head_seq + 1);
      expect(collected.map((e) => e.seq)).toEqual(Array.from({ length: community.head_seq + 1 }, (_, i) => i));

      const memes = (await store.transaction((tx) => readEvents(tx, viewer, community, { limit: 200, channel: 'memes' }))).events;
      expect(memes.length).toBeGreaterThan(0);
      for (const e of memes) {
        if ('id' in e) expect(e.channel).toBe('memes');
        else expect(Object.keys(e).sort()).toEqual(['hash', 'prev', 'seq']);
      }
      expect(memes.some((e) => 'id' in e)).toBe(true);
      expect(memes.some((e) => !('id' in e))).toBe(true);
      expect(await verifyChain(memes, w.hostKeys)).toEqual({ ok: true });

      // An agent limited to one channel must name it, and sees nothing else.
      const agent: Viewer = { kind: 'agent', agent: 'https://agents.example/modbot/7f3a', channel: 'general' };
      expect(await code(() => store.transaction((tx) => readEvents(tx, agent, community, { limit: 10 })))).toBe('insufficient_scope');
      expect(await code(() => store.transaction((tx) => readEvents(tx, agent, community, { limit: 10, channel: 'memes' })))).toBe('insufficient_scope');
      const seen = (await store.transaction((tx) => readEvents(tx, agent, community, { limit: 200, channel: 'general' }))).events;
      expect(seen.filter((e) => 'id' in e).every((e) => (e as CommunityEvent).channel === 'general')).toBe(true);
      expect(await code(() => store.transaction((tx) => readEvents(tx, viewer, community, { limit: 201 })))).toBe('invalid_request');
    });
  });
}
