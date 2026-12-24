import { readFileSync } from 'node:fs';
import { generateSigningKey, hexDecode, signingKeyFromSeed, type Jwk, type Jwks, type SigningKey } from '@aittpsprotocol/core';
import {
  createChannel,
  createCommunity,
  createGenesis,
  humanActor,
  joinCommunity,
  type Actor,
  type CommunityRow,
  type Env,
  type MemberRow,
  type Store,
  type Tx,
} from '../src/index.ts';

// The vectors are the contract. Never edit them to make a test pass.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const vectors: any = JSON.parse(readFileSync(new URL('../../../test/vectors/vectors.json', import.meta.url), 'utf8'));

export async function vectorKey(name: 'agent' | 'host' | 'owner' | 'recovery'): Promise<{ key: SigningKey; jwk: Jwk }> {
  return signingKeyFromSeed(vectors.keys[name].public_jwk.kid, hexDecode(vectors.keys[name].seed_hex));
}

export interface World {
  env: Env;
  now: { t: number };
  hostKeys: Jwks;
  ownerKey: SigningKey;
  community: CommunityRow;
  owner: MemberRow;
  /** Adds a member and optionally gives them a role. */
  join(account: string, role?: 'admin' | 'moderator'): Promise<MemberRow>;
  actor(member: MemberRow): Promise<Actor>;
  fresh(): Promise<CommunityRow>;
  /** As `fresh` and `actor`, for use inside a transaction that is already open. */
  c(tx: Tx): Promise<CommunityRow>;
  a(tx: Tx, member: MemberRow): Promise<Actor>;
  notices: string[];
}

/** A community called Demo with channels `general` and `memes`, owned by account `acct_owner`. */
export async function world(store: Store): Promise<World> {
  const now = { t: 1_798_106_400 };
  const host = await vectorKey('host');
  const owner = await generateSigningKey('owner-1');
  const recovery = await generateSigningKey('owner-recovery-1');
  const notices: string[] = [];
  const env: Env = {
    hostKey: host.key,
    origin: 'https://host.example',
    clock: () => now.t,
    notifyAdmins: (_community, message) => notices.push(message),
  };
  const { genesis, ownerSig } = await createGenesis({ name: 'Demo', ownerKeys: [owner.jwk, recovery.jwk], created: now.t }, owner.key);
  const slug = 'demo-' + Math.random().toString(36).slice(2, 10);
  const created = await store.transaction((tx) =>
    createCommunity(env, tx, { accountId: 'acct_owner', slug, displayName: 'Olive', genesis, ownerSig: { kid: 'owner-1', sig: ownerSig } }),
  );
  const fresh = async (): Promise<CommunityRow> =>
    (await store.transaction((tx) => tx.community(created.community.id))) as CommunityRow;
  const actor = async (member: MemberRow): Promise<Actor> =>
    humanActor((await store.transaction((tx) => tx.member(member.id))) as MemberRow, now.t);
  const ownerActor = humanActor(created.member, now.t);
  const c = async (tx: Tx): Promise<CommunityRow> => (await tx.community(created.community.id)) as CommunityRow;
  const a = async (tx: Tx, member: MemberRow): Promise<Actor> => humanActor((await tx.member(member.id)) as MemberRow, now.t);
  for (const id of ['general', 'memes']) {
    await store.transaction(async (tx) => createChannel(env, tx, ownerActor, await c(tx), { id, name: id }));
  }
  return {
    env,
    now,
    hostKeys: { keys: [host.jwk] },
    ownerKey: owner.key,
    community: await fresh(),
    owner: created.member,
    notices,
    fresh,
    actor,
    c,
    a,
    async join(account, role) {
      const member = await store.transaction(async (tx) =>
        joinCommunity(env, tx, await c(tx), { accountId: account, displayName: account }),
      );
      if (role) await store.transaction((tx) => tx.updateMember(member.id, { role }));
      return { ...member, role: role ?? 'member' };
    },
  };
}
