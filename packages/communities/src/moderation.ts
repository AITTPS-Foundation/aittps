import {
  AittpsError,
  b64url,
  b64urlDecode,
  isId,
  newId,
  parseJson,
  utf8,
  utf8Decode,
  type JsonObject,
} from '@aittpsprotocol/core';
import { appendEvent, bodyHash } from './events.ts';
import { eraseBodies, requirePost, type Env } from './ops.ts';
import type { Tx } from './store.ts';
import { REPORT_REASONS, type CommunityEvent, type CommunityRow, type ReportReason, type ReportRow } from './types.ts';

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

const optionalText = (value: unknown, max: number, what: string): string | null => {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || [...value].length > max) bad(`${what} is not valid.`);
  return value;
};

export interface ModerationEnv extends Env {
  /** Alerts the host's safety contact. Called for every `child_safety` report. Never given content. */
  safetyAlert?: (alert: { report: string; community: string; target: string }) => void;
  /** 32-byte AES-256-GCM key for legal holds. Without it, a takedown that asks for a hold is refused. */
  legalHoldKey?: Uint8Array;
  /** Records access to restricted data. Never given content. */
  audit?: (entry: { action: string; staff: string; community: string; target: string; time: number }) => void;
}

/**
 * Files a report (section 11.3). Open to anyone. Reports are stored apart from the event log.
 * A `child_safety` report hides the target straight away, from moderators too, and alerts the
 * host's safety contact.
 */
export async function fileReport(
  env: ModerationEnv,
  tx: Tx,
  community: CommunityRow,
  input: { target: unknown; reason: unknown; details?: unknown; contact?: unknown },
): Promise<ReportRow> {
  if (!isId('evt', input.target)) bad('Report target is not valid.');
  if (typeof input.reason !== 'string' || !(REPORT_REASONS as readonly string[]).includes(input.reason)) {
    bad('Report reason is not valid.');
  }
  const target = await tx.event(input.target);
  if (!target || target.community_id !== community.id) throw new AittpsError('not_found', 'Report target not found.');

  const report: ReportRow = {
    id: newId('rpt', env.clock() * 1000),
    community_id: community.id,
    target: target.id,
    reason: input.reason as ReportReason,
    details: optionalText(input.details, 2000, 'Details'),
    contact: optionalText(input.contact, 320, 'Contact'),
    status: 'open',
    created: env.clock(),
  };
  await tx.createReport(report);
  if (report.reason === 'child_safety') {
    await tx.updateEvent(target.id, { hidden: true, quarantined: true });
    env.safetyAlert?.({ report: report.id, community: community.id, target: target.id });
  }
  return report;
}

async function holdKey(env: ModerationEnv): Promise<CryptoKey> {
  if (!env.legalHoldKey || env.legalHoldKey.length !== 32) {
    throw new AittpsError('invalid_request', 'This host has no legal hold key, so a hold cannot be placed.');
  }
  return crypto.subtle.importKey('raw', env.legalHoldKey as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

interface HeldBody {
  id: string;
  body: JsonObject;
  body_salt: string;
}

/**
 * Applies a takedown. Only host staff may call this. The content is erased from the target and
 * from every earlier edit. With `legalHold`, an encrypted copy is kept first, apart from the
 * event log, to be read only as the law requires.
 */
export async function applyTakedown(
  env: ModerationEnv,
  tx: Tx,
  community: CommunityRow,
  staff: string,
  input: { target: unknown; reason: unknown; report?: unknown; legalHold?: boolean },
): Promise<CommunityEvent> {
  if (typeof input.target !== 'string') bad('Takedown target is not valid.');
  if (typeof input.reason !== 'string' || input.reason === '' || [...input.reason].length > 500) bad('Takedown reason is not valid.');
  const post = await requirePost(tx, community, input.target);
  const now = env.clock();

  if (input.legalHold) {
    const held: HeldBody[] = [];
    for (const row of [post, ...(await tx.editsOf(community.id, post.id))]) {
      if (row.body !== null && row.body_salt !== null) held.push({ id: row.id, body: row.body, body_salt: row.body_salt });
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(post.id) as BufferSource },
      await holdKey(env),
      utf8(JSON.stringify(held)) as BufferSource,
    );
    await tx.putLegalHold({
      event_id: post.id,
      community_id: community.id,
      ciphertext: b64url(new Uint8Array(ciphertext)),
      iv: b64url(iv),
      reason: input.reason,
      created: now,
    });
    env.audit?.({ action: 'legal_hold.placed', staff, community: community.id, target: post.id, time: now });
  }

  await eraseBodies(tx, community, post);
  await tx.updateEvent(post.id, { hidden: true });

  if (input.report !== undefined) {
    const report = isId('rpt', input.report) ? await tx.report(input.report) : undefined;
    if (!report || report.community_id !== community.id || report.target !== post.id) {
      throw new AittpsError('not_found', 'Report not found.');
    }
    if (report.status === 'open') {
      await tx.setReportStatus(report.id, 'upheld');
      // Counted per account so a repeat-offender policy can use it. The account never leaves the host.
      if (report.reason === 'copyright' && post.author_kind === 'human') {
        const author = await tx.member(post.author);
        if (author) await tx.addCopyrightStrike(author.account_id);
      }
    }
  }
  env.audit?.({ action: 'takedown.applied', staff, community: community.id, target: post.id, time: now });
  return appendEvent(tx, {
    community: community.id,
    type: 'takedown.applied',
    channel: post.channel,
    author: env.origin,
    authorKind: 'human',
    body: { target: post.id, reason: input.reason },
    time: now,
    key: env.hostKey,
  });
}

/**
 * Reverses a takedown. If a legal hold kept the content it is restored, and each restored body
 * is checked against the hash in its envelope first. Without a hold the content is gone for
 * good and only the reversal is recorded.
 */
export async function reverseTakedown(
  env: ModerationEnv,
  tx: Tx,
  community: CommunityRow,
  staff: string,
  input: { target: unknown; reason: unknown },
): Promise<{ event: CommunityEvent; restored: boolean }> {
  if (typeof input.target !== 'string') bad('Takedown target is not valid.');
  if (typeof input.reason !== 'string' || input.reason === '' || [...input.reason].length > 500) bad('Reason is not valid.');
  const post = await requirePost(tx, community, input.target);
  const now = env.clock();
  let restored = false;

  const hold = await tx.legalHold(post.id);
  if (hold) {
    let held: HeldBody[];
    try {
      const plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64urlDecode(hold.iv) as BufferSource, additionalData: utf8(post.id) as BufferSource },
        await holdKey(env),
        b64urlDecode(hold.ciphertext) as BufferSource,
      );
      held = parseJson(utf8Decode(new Uint8Array(plain)), { maxBytes: 16 * 1024 * 1024 }) as unknown as HeldBody[];
    } catch {
      throw new AittpsError('invalid_request', 'The legal hold copy could not be read.');
    }
    env.audit?.({ action: 'legal_hold.read', staff, community: community.id, target: post.id, time: now });
    for (const item of held) {
      const row = await tx.event(item.id);
      if (!row || row.community_id !== community.id) continue;
      if ((await bodyHash(item.body_salt, item.body)) !== row.body_hash) continue;
      await tx.updateEvent(row.id, { body: item.body, body_salt: item.body_salt });
      restored = true;
    }
  }
  await tx.updateEvent(post.id, { hidden: false, quarantined: false });
  env.audit?.({ action: 'takedown.reversed', staff, community: community.id, target: post.id, time: now });
  const event = await appendEvent(tx, {
    community: community.id,
    type: 'takedown.reversed',
    channel: post.channel,
    author: env.origin,
    authorKind: 'human',
    body: { target: post.id, reason: input.reason },
    time: now,
    key: env.hostKey,
  });
  return { event, restored };
}
