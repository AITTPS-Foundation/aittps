import {
  AittpsError,
  canonicalize,
  findKey,
  isObject,
  onlyKeys,
  parseJson,
  sha256Tag,
  signDomain,
  utf8,
  utf8Decode,
  verifyDomain,
  type Json,
  type JsonObject,
  type Jwks,
  type SigningKey,
} from '@aittpsprotocol/core';
import { appendEvent, eventHash, envelopeOf, rowToEvent, verifyChain } from './events.ts';
import { communityId } from './genesis.ts';
import { communityAddress, listAgents, type Env } from './ops.ts';
import { authorize, type Actor } from './roles.ts';
import type { Tx } from './store.ts';
import { COMMUNITIES_VERSION, type CommunityEvent, type CommunityRow, type Genesis, type Move } from './types.ts';

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

async function pipe(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const piped = new Blob([bytes as BlobPart]).stream().pipeThrough(stream);
  return new Uint8Array(await new Response(piped).arrayBuffer());
}
export const gzip = (bytes: Uint8Array): Promise<Uint8Array> => pipe(bytes, new CompressionStream('gzip'));
export const gunzip = (bytes: Uint8Array): Promise<Uint8Array> => pipe(bytes, new DecompressionStream('gzip'));

/**
 * Builds a community export (section 11.4): one JSON object per line, ending with a signature
 * line. The hash covers every byte before the signature line, newlines included.
 *
 * It leaves out contact details, account links, erased bodies, reports and grant JWTs. Bodies
 * under a child-safety quarantine are left out too.
 */
export async function buildExport(
  env: Env,
  tx: Tx,
  community: CommunityRow,
): Promise<{ text: string; hash: string }> {
  const lines: string[] = [];
  const add = (value: JsonObject): void => {
    lines.push(JSON.stringify(value));
  };
  add({
    kind: 'manifest',
    version: COMMUNITIES_VERSION,
    community: community.id,
    created: env.clock(),
    head: { seq: community.head_seq, hash: community.head_hash },
  });
  add({
    kind: 'community',
    id: community.id,
    name: community.name,
    address: communityAddress(env, community.slug),
    host: env.origin,
    genesis: community.genesis as unknown as JsonObject,
    owner_keys: community.owner_keys as unknown as JsonObject,
    status: community.status,
  });
  for (const channel of await tx.channels(community.id)) {
    add({ kind: 'channel', id: channel.id, name: channel.name, archived: channel.archived });
  }
  // ID, display name and role only. The account link never leaves the host.
  for (const member of await tx.members(community.id)) {
    add({ kind: 'member', id: member.id, display_name: member.display_name, role: member.role });
  }
  for (const agent of await listAgents(env, tx, community)) add(agent as unknown as JsonObject);
  for (let after = -1; ; ) {
    const rows = await tx.events(community.id, after, 500);
    for (const row of rows) add({ kind: 'event', event: rowToEvent(row, !row.quarantined) as unknown as JsonObject });
    const last = rows[rows.length - 1];
    if (rows.length < 500 || !last) break;
    after = last.seq;
  }

  const signedPart = lines.join('\n') + '\n';
  const hash = await sha256Tag(utf8(signedPart));
  const signature: JsonObject = {
    kind: 'signature',
    hash,
    kid: env.hostKey.kid,
    sig: await signDomain('export', hash, env.hostKey),
  };
  return { text: signedPart + JSON.stringify(signature) + '\n', hash };
}

export interface VerifiedExport {
  ok: boolean;
  reason?: string;
  community?: string;
  events?: number;
}

/**
 * Checks an export file: the signature, that the community ID is the hash of its genesis, that
 * the event chain verifies, and that the chain ends at the head the manifest names.
 * Pass the host's current and retired keys together.
 */
export async function verifyExport(input: string | Uint8Array, hostKeys: Jwks): Promise<VerifiedExport> {
  const fail = (reason: string): VerifiedExport => ({ ok: false, reason });
  let text: string;
  try {
    text = typeof input === 'string' ? input : utf8Decode(await gunzip(input));
  } catch {
    return fail('The file is not a gzipped text file.');
  }
  if (!text.endsWith('\n')) return fail('The file does not end with a newline.');
  const cut = text.lastIndexOf('\n', text.length - 2);
  if (cut < 0) return fail('The file has no signature line.');
  const signedPart = text.slice(0, cut + 1);
  const limits = { maxBytes: 16 * 1024 * 1024 };

  let signature: Json;
  let records: Json[];
  try {
    signature = parseJson(text.slice(cut + 1, -1), limits);
    records = signedPart.slice(0, -1).split('\n').map((line) => parseJson(line, limits));
  } catch {
    return fail('A line is not valid JSON.');
  }
  if (!isObject(signature) || signature.kind !== 'signature' || !onlyKeys(signature, ['kind', 'hash', 'kid', 'sig'])) {
    return fail('The last line is not a signature.');
  }
  if (signature.hash !== (await sha256Tag(utf8(signedPart)))) return fail('The file does not match its hash.');
  const key = typeof signature.kid === 'string' ? findKey(hostKeys, signature.kid) : undefined;
  if (!key || typeof signature.sig !== 'string' || !(await verifyDomain('export', signature.hash, signature.sig, key))) {
    return fail('The signature is not valid.');
  }

  const [manifest, community, ...rest] = records;
  if (!isObject(manifest) || manifest.kind !== 'manifest' || manifest.version !== COMMUNITIES_VERSION) {
    return fail('The first line is not a manifest.');
  }
  if (!isObject(community) || community.kind !== 'community' || community.id !== manifest.community) {
    return fail('The second line is not the community.');
  }
  try {
    if ((await communityId(community.genesis as unknown as Genesis)) !== community.id) {
      return fail('The community ID is not the hash of its genesis.');
    }
  } catch {
    return fail('The genesis is not valid.');
  }
  const events: CommunityEvent[] = [];
  for (const record of rest) {
    if (!isObject(record) || typeof record.kind !== 'string') return fail('A line has no kind.');
    if (record.kind === 'event') events.push(record.event as unknown as CommunityEvent);
    else if (!['channel', 'member', 'agent'].includes(record.kind)) return fail(`Unknown line kind: ${record.kind}.`);
  }
  const first = events[0];
  const last = events[events.length - 1];
  if (!first || !last || first.seq !== 0 || first.community !== community.id) return fail('The event log does not start at the genesis.');
  const chain = await verifyChain(events, hostKeys);
  if (!chain.ok) return fail(`The event chain is broken at ${chain.brokenAt}.`);
  const head = manifest.head;
  if (!isObject(head) || head.seq !== last.seq || head.hash !== (await eventHash(envelopeOf(last)))) {
    return fail('The event log does not end at the head the manifest names.');
  }
  return { ok: true, community: community.id as string, events: events.length };
}

export function validateMove(value: unknown): Move {
  if (!isObject(value) || !onlyKeys(value, ['community', 'from', 'to', 'time'])) return bad('Move is not valid.');
  if (typeof value.community !== 'string' || typeof value.from !== 'string' || typeof value.to !== 'string') bad('Move is not valid.');
  if (!Number.isSafeInteger(value.time)) bad('Move time is not valid.');
  return value as unknown as Move;
}

/** Signs a move on the owner's device. */
export function signMove(move: Move, ownerKey: SigningKey): Promise<string> {
  return signDomain('move', canonicalize(validateMove(move) as unknown as Json), ownerKey);
}

/**
 * Moves a community (section 11.5). The move must be signed by one of the community's owner
 * keys: the host alone cannot move a community, and it cannot refuse a move by keeping quiet,
 * because the owner holds the proof. Afterwards the community is read-only.
 */
export async function moveCommunity(
  env: Env,
  tx: Tx,
  actor: Actor,
  community: CommunityRow,
  input: { move: unknown; ownerSig: unknown },
): Promise<CommunityEvent> {
  authorize(actor, 'community.move', { community, channel: null });
  if (actor.kind !== 'human') throw new AittpsError('forbidden', 'Only the owner can move a community.');
  const move = validateMove(input.move);
  const sig = input.ownerSig;
  if (!isObject(sig) || typeof sig.kid !== 'string' || typeof sig.sig !== 'string') return bad('Owner signature is not valid.');

  if (move.community !== community.id) bad('Move names a different community.');
  if (move.from !== communityAddress(env, community.slug)) bad('Move does not start at this address.');
  let to: URL;
  try {
    to = new URL(move.to);
  } catch {
    return bad('Move destination is not valid.');
  }
  if (to.protocol !== 'https:' || to.href !== move.to || move.to === move.from) bad('Move destination is not valid.');
  if (Math.abs(move.time - env.clock()) > 300) bad('Move time is too far from now.');
  const key = findKey(community.owner_keys, sig.kid);
  if (!key || !(await verifyDomain('move', canonicalize(move as unknown as Json), sig.sig, key))) {
    throw new AittpsError('forbidden', 'Move is not signed by an owner key.');
  }

  const event = await appendEvent(tx, {
    community: community.id,
    type: 'community.moved',
    channel: null,
    author: actor.member,
    authorKind: 'human',
    body: { move: move as unknown as JsonObject, owner_sig: { kid: sig.kid, sig: sig.sig } },
    time: env.clock(),
    key: env.hostKey,
  });
  await tx.updateCommunity(community.id, { status: 'moved', moved_to: move.to });
  return event;
}
