import type { Store, Tx } from './store.ts';
import type {
  ChannelRow,
  CommunityRow,
  EventRow,
  ExportRow,
  GrantRow,
  GrantRequestRow,
  IdempotencyRow,
  LegalHoldRow,
  MemberRow,
  ReceiptRow,
  ReportRow,
  PortableGrantRow,
} from './types.ts';

/** A map that copies itself on the first write of a transaction, so a failed one can be dropped. */
class Table<V> {
  private committed = new Map<string, V>();
  private draft: Map<string, V> | undefined;

  get(key: string): V | undefined {
    return (this.draft ?? this.committed).get(key);
  }
  set(key: string, value: V): void {
    this.draft ??= new Map(this.committed);
    this.draft.set(key, value);
  }
  delete(key: string): void {
    this.draft ??= new Map(this.committed);
    this.draft.delete(key);
  }
  values(): V[] {
    return [...(this.draft ?? this.committed).values()];
  }
  commit(): void {
    if (this.draft) this.committed = this.draft;
    this.draft = undefined;
  }
  rollback(): void {
    this.draft = undefined;
  }
}

const copy = <T>(value: T): T => structuredClone(value);

/**
 * In-memory store for tests and the demo. One transaction runs at a time, which gives the
 * same guarantees the Postgres store gets from row locks.
 */
export function createMemoryStore(): Store {
  const communities = new Table<CommunityRow>();
  const members = new Table<MemberRow>();
  const channels = new Table<ChannelRow>();
  const events = new Table<EventRow>();
  const eventsBySeq = new Table<string>();
  const grants = new Table<GrantRow>();
  const uses = new Table<number>();
  const receipts = new Table<ReceiptRow>();
  const nonces = new Table<number>();
  const idempotency = new Table<IdempotencyRow>();
  const reports = new Table<ReportRow>();
  const holds = new Table<LegalHoldRow>();
  const strikes = new Table<number>();
  const exports = new Table<ExportRow>();
  const grantRequests = new Table<GrantRequestRow>();
  const portable = new Table<PortableGrantRow>();
  const pairwise = new Table<string>();
  const tables = [communities, members, channels, events, eventsBySeq, grants, uses, receipts, nonces, idempotency,
    reports, holds, strikes, exports, grantRequests, portable, pairwise];

  const need = <V>(row: V | undefined, what: string): V => {
    if (row === undefined) throw new Error(`${what} does not exist.`);
    return row;
  };
  const unique = (exists: boolean, what: string): void => {
    if (exists) throw new Error(`${what} already exists.`);
  };

  const tx: Tx = {
    async createCommunity(row) {
      unique(communities.get(row.id) !== undefined, 'Community');
      unique(communities.values().some((c) => c.slug === row.slug), 'Slug');
      communities.set(row.id, copy(row));
    },
    async community(id) {
      return copy(communities.get(id));
    },
    async communityBySlug(slug) {
      return copy(communities.values().find((c) => c.slug === slug));
    },
    async lockCommunity(id) {
      return copy(communities.get(id));
    },
    async updateCommunity(id, patch) {
      communities.set(id, { ...need(communities.get(id), 'Community'), ...copy(patch) });
    },

    async createMember(row) {
      unique(members.get(row.id) !== undefined, 'Member');
      unique(
        members.values().some((m) => m.community_id === row.community_id && m.account_id === row.account_id),
        'Membership',
      );
      members.set(row.id, copy(row));
    },
    async member(id) {
      return copy(members.get(id));
    },
    async memberByAccount(communityId, accountId) {
      return copy(members.values().find((m) => m.community_id === communityId && m.account_id === accountId));
    },
    async updateMember(id, patch) {
      members.set(id, { ...need(members.get(id), 'Member'), ...copy(patch) });
    },
    async members(communityId) {
      return copy(members.values().filter((m) => m.community_id === communityId));
    },

    async putChannel(row) {
      channels.set(`${row.community_id}\n${row.id}`, copy(row));
    },
    async channel(communityId, id) {
      return copy(channels.get(`${communityId}\n${id}`));
    },
    async channels(communityId) {
      return copy(channels.values().filter((c) => c.community_id === communityId));
    },

    async createEvent(row) {
      const seqKey = `${row.community_id}\n${row.seq}`;
      unique(events.get(row.id) !== undefined, 'Event');
      unique(eventsBySeq.get(seqKey) !== undefined, 'Event sequence number');
      events.set(row.id, copy(row));
      eventsBySeq.set(seqKey, row.id);
    },
    async event(id) {
      return copy(events.get(id));
    },
    async events(communityId, after, limit) {
      const out: EventRow[] = [];
      for (let seq = after + 1; out.length < limit; seq++) {
        const id = eventsBySeq.get(`${communityId}\n${seq}`);
        if (id === undefined) break;
        out.push(copy(need(events.get(id), 'Event')));
      }
      return out;
    },
    async editsOf(communityId, target) {
      return copy(
        events
          .values()
          .filter((e) => e.community_id === communityId && e.type === 'post.edited' && e.body?.target === target),
      );
    },
    async updateEvent(id, patch) {
      events.set(id, { ...need(events.get(id), 'Event'), ...copy(patch) });
    },

    async createGrant(row) {
      unique(grants.get(row.jti) !== undefined, 'Grant');
      grants.set(row.jti, copy(row));
      row.scope.forEach((_, index) => uses.set(`${row.jti}\n${index}`, 0));
    },
    async grant(jti) {
      return copy(grants.get(jti));
    },
    async setGrantStatus(jti, status) {
      grants.set(jti, { ...need(grants.get(jti), 'Grant'), status });
    },
    async grants(communityId) {
      return copy(grants.values().filter((g) => g.community_id === communityId));
    },
    async spendUses(jti, scopeIndex, n, limit) {
      const key = `${jti}\n${scopeIndex}`;
      const used = uses.get(key);
      if (used === undefined || used + n > limit) return false;
      uses.set(key, used + n);
      return true;
    },

    async createReceipt(row) {
      unique(receipts.get(row.jti) !== undefined, 'Receipt');
      receipts.set(row.jti, copy(row));
    },
    async receipts(communityId, limit) {
      return copy(
        receipts
          .values()
          .filter((r) => r.community_id === communityId)
          .sort((a, b) => b.created - a.created || (a.jti < b.jti ? 1 : -1))
          .slice(0, limit),
      );
    },

    async insertNonce(agent, nonce, expires, now) {
      const key = `${agent}\n${nonce}`;
      const until = nonces.get(key);
      if (until !== undefined && until > now) return false;
      nonces.set(key, expires);
      return true;
    },

    async idempotency(agent, key, now) {
      const row = idempotency.get(`${agent}\n${key}`);
      return row && row.expires > now ? copy(row) : undefined;
    },
    async claimIdempotency(agent, key, requestHash, expires, now) {
      const id = `${agent}
${key}`;
      const row = idempotency.get(id);
      if (row && row.expires > now) return false;
      idempotency.set(id, { agent, key, request_hash: requestHash, status: 0, response: {}, expires });
      return true;
    },
    async putIdempotency(row) {
      idempotency.set(`${row.agent}\n${row.key}`, copy(row));
    },

    async createReport(row) {
      reports.set(row.id, copy(row));
    },
    async report(id) {
      return copy(reports.get(id));
    },
    async reports(communityId) {
      return copy(reports.values().filter((r) => r.community_id === communityId));
    },
    async setReportStatus(id, status) {
      reports.set(id, { ...need(reports.get(id), 'Report'), status });
    },
    async putLegalHold(row) {
      holds.set(row.event_id, copy(row));
    },
    async legalHold(eventId) {
      return copy(holds.get(eventId));
    },
    async addCopyrightStrike(accountId) {
      const total = (strikes.get(accountId) ?? 0) + 1;
      strikes.set(accountId, total);
      return total;
    },

    async createPortableGrant(row) {
      unique(portable.get(row.jti) !== undefined, 'Grant');
      portable.set(row.jti, copy(row));
    },
    async portableGrant(jti) {
      return copy(portable.get(jti));
    },
    async setPortableGrantStatus(jti, status) {
      portable.set(jti, { ...need(portable.get(jti), 'Grant'), status });
    },
    async portableGrants(accountId) {
      return copy(portable.values().filter((g) => g.account_id === accountId));
    },
    async pairwiseSubject(accountId, audience, fresh) {
      const key = `${accountId}\n${audience}`;
      const known = pairwise.get(key);
      if (known !== undefined) return known;
      pairwise.set(key, fresh);
      return fresh;
    },

    async createGrantRequest(row) {
      unique(grantRequests.get(row.id) !== undefined, 'Grant request');
      grantRequests.set(row.id, copy(row));
    },
    async grantRequest(id) {
      return copy(grantRequests.get(id));
    },
    async grantRequests(communityId) {
      return copy(grantRequests.values().filter((r) => r.community_id === communityId));
    },
    async decideGrantRequest(id, patch) {
      const row = grantRequests.get(id);
      if (!row || row.status !== 'pending') return false;
      grantRequests.set(id, { ...row, ...patch });
      return true;
    },

    async createExport(row) {
      exports.set(row.id, copy(row));
    },
    async export(id, now) {
      const row = exports.get(id);
      return row && row.expires > now ? copy(row) : undefined;
    },
  };

  let queue: Promise<unknown> = Promise.resolve();

  return {
    transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T> {
      const run = queue.then(async () => {
        try {
          const result = await fn(tx);
          for (const table of tables) table.commit();
          return result;
        } catch (error) {
          for (const table of tables) table.rollback();
          throw error;
        }
      });
      queue = run.catch(() => undefined);
      return run;
    },
    async close() {},
  };
}
