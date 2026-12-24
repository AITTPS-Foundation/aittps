import { AittpsError } from '@aittpsprotocol/core';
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
  Store,
  Tx,
  PortableGrantRow,
} from '@aittpsprotocol/communities';

type Row = Record<string, unknown>;

export interface SqlClient {
  query(text: string, params?: unknown[]): Promise<{ rows: Row[] }>;
}

/** The part of `pg.Pool` this store uses. A `pg.Pool` can be passed as it is. */
export interface SqlPool {
  connect(): Promise<SqlClient & { release(): void }>;
  end?(): Promise<void>;
}

/**
 * The tables of section 12.2, plus what this implementation adds:
 * `moved_to`, `quarantined`, `agent_name`, `agent_operator`, and the `legal_holds`,
 * `copyright_strikes` and `exports` tables. Row level security is enabled on every table with
 * no policies, so only the owning server role can read or write them.
 */
export const SCHEMA = `
create table if not exists communities (
  id text primary key, slug text unique not null, name text not null,
  genesis jsonb not null, owner_keys jsonb not null, private boolean not null default false,
  head_seq bigint not null, head_hash text not null,
  status text not null default 'active' check (status in ('active','moved','closed')),
  moved_to text
);
create table if not exists members (
  id text primary key, community_id text not null references communities,
  account_id text not null, display_name text not null, role text not null,
  muted_until bigint, status text not null default 'active',
  unique (community_id, account_id)
);
create table if not exists channels (
  community_id text not null references communities, id text not null,
  name text not null, archived boolean not null default false,
  primary key (community_id, id)
);
create table if not exists events (
  id text primary key, community_id text not null references communities,
  seq bigint not null, prev text, type text not null, channel text,
  author text not null, author_kind text not null check (author_kind in ('human','agent')),
  time bigint not null, body_hash text not null, body jsonb, body_salt text,
  host_kid text not null, host_sig text not null, hidden boolean not null default false,
  quarantined boolean not null default false,
  unique (community_id, seq)
);
create table if not exists grants (
  jti text primary key, community_id text not null references communities,
  agent text not null, scope text[] not null, issued_by text not null,
  iat bigint not null, exp bigint not null,
  status text not null default 'active' check (status in ('active','revoked')),
  agent_name text not null, agent_operator text not null
);
create table if not exists grant_uses (
  jti text not null references grants, scope_index int not null,
  used bigint not null default 0, primary key (jti, scope_index)
);
create table if not exists receipts (
  jti text primary key, community_id text not null references communities,
  agent text not null, grant_jti text not null, event_id text not null,
  jwt text not null, created bigint not null
);
create table if not exists nonces (agent text not null, nonce text not null, expires bigint not null, primary key (agent, nonce));
create table if not exists idempotency (
  agent text not null, key text not null, request_hash text not null,
  status int not null, response jsonb not null, expires bigint not null,
  primary key (agent, key)
);
create table if not exists reports (
  id text primary key, community_id text not null references communities, target text not null,
  reason text not null, details text, contact text, status text not null default 'open', created bigint not null
);
create table if not exists legal_holds (
  event_id text primary key, community_id text not null references communities,
  ciphertext text not null, iv text not null, reason text not null, created bigint not null
);
create table if not exists copyright_strikes (account_id text primary key, count bigint not null default 0);
create table if not exists exports (
  id text primary key, community_id text not null references communities,
  data text not null, expires bigint not null
);
create table if not exists grant_requests (
  id text primary key, community_id text not null references communities,
  agent text not null, agent_name text not null, agent_operator text not null,
  scope jsonb not null, reason text, lifetime bigint,
  status text not null default 'pending' check (status in ('pending','approved','denied')),
  created bigint not null, expires bigint not null,
  decided_by text, grant_jti text references grants, grant_sub text
);
alter table grants add column if not exists for_member text;
create table if not exists portable_grants (
  jti text primary key, account_id text not null, agent text not null, audience text not null,
  scope jsonb not null, sub text not null, iat bigint not null, exp bigint not null,
  status text not null default 'active' check (status in ('active','revoked')),
  agent_name text not null, agent_operator text not null
);
create index if not exists portable_grants_account on portable_grants (account_id);
create table if not exists pairwise_subjects (
  account_id text not null, audience text not null, sub text not null,
  primary key (account_id, audience)
);
alter table portable_grants enable row level security;
alter table pairwise_subjects enable row level security;
create index if not exists grant_requests_community on grant_requests (community_id, created);
create index if not exists events_edits on events (community_id, (body->>'target')) where type = 'post.edited';
create index if not exists grants_community on grants (community_id);
create index if not exists receipts_community on receipts (community_id, created desc);
create index if not exists nonces_expires on nonces (expires);
alter table communities enable row level security;
alter table members enable row level security;
alter table channels enable row level security;
alter table events enable row level security;
alter table grants enable row level security;
alter table grant_uses enable row level security;
alter table receipts enable row level security;
alter table nonces enable row level security;
alter table idempotency enable row level security;
alter table reports enable row level security;
alter table legal_holds enable row level security;
alter table copyright_strikes enable row level security;
alter table exports enable row level security;
alter table grant_requests enable row level security
`;

/** Creates the tables if they do not exist. Safe to run at every start. */
export async function migrate(pool: SqlPool): Promise<void> {
  const client = await pool.connect();
  try {
    for (const statement of SCHEMA.split(';')) {
      if (statement.trim() !== '') await client.query(statement);
    }
  } finally {
    client.release();
  }
}

const num = (value: unknown): number => Number(value);
const numOrNull = (value: unknown): number | null => (value === null || value === undefined ? null : Number(value));
const jsonParam = (value: unknown): string | null => (value === null || value === undefined ? null : JSON.stringify(value));

const community = (r: Row): CommunityRow => ({
  id: r.id as string,
  slug: r.slug as string,
  name: r.name as string,
  genesis: r.genesis as CommunityRow['genesis'],
  owner_keys: r.owner_keys as CommunityRow['owner_keys'],
  private: r.private as boolean,
  head_seq: num(r.head_seq),
  head_hash: r.head_hash as string,
  status: r.status as CommunityRow['status'],
  moved_to: (r.moved_to as string | null) ?? null,
});
const member = (r: Row): MemberRow => ({
  id: r.id as string,
  community_id: r.community_id as string,
  account_id: r.account_id as string,
  display_name: r.display_name as string,
  role: r.role as MemberRow['role'],
  muted_until: numOrNull(r.muted_until),
  status: r.status as MemberRow['status'],
});
const channel = (r: Row): ChannelRow => ({
  community_id: r.community_id as string,
  id: r.id as string,
  name: r.name as string,
  archived: r.archived as boolean,
});
const event = (r: Row): EventRow => ({
  id: r.id as string,
  community_id: r.community_id as string,
  seq: num(r.seq),
  prev: (r.prev as string | null) ?? null,
  type: r.type as EventRow['type'],
  channel: (r.channel as string | null) ?? null,
  author: r.author as string,
  author_kind: r.author_kind as EventRow['author_kind'],
  time: num(r.time),
  body_hash: r.body_hash as string,
  body: (r.body as EventRow['body']) ?? null,
  body_salt: (r.body_salt as string | null) ?? null,
  host_kid: r.host_kid as string,
  host_sig: r.host_sig as string,
  hidden: r.hidden as boolean,
  quarantined: r.quarantined as boolean,
});
const grant = (r: Row): GrantRow => ({
  jti: r.jti as string,
  community_id: r.community_id as string,
  agent: r.agent as string,
  scope: r.scope_json as string[],
  issued_by: r.issued_by as string,
  for_member: (r.for_member as string | null) ?? null,
  iat: num(r.iat),
  exp: num(r.exp),
  status: r.status as GrantRow['status'],
  agent_name: r.agent_name as string,
  agent_operator: r.agent_operator as string,
});
const portableGrant = (r: Row): PortableGrantRow => ({
  jti: r.jti as string,
  account_id: r.account_id as string,
  agent: r.agent as string,
  audience: r.audience as string,
  scope: r.scope as string[],
  sub: r.sub as string,
  iat: num(r.iat),
  exp: num(r.exp),
  status: r.status as PortableGrantRow['status'],
  agent_name: r.agent_name as string,
  agent_operator: r.agent_operator as string,
});
const GRANT_COLUMNS = 'jti, community_id, agent, to_jsonb(scope) as scope_json, issued_by, for_member, iat, exp, status, agent_name, agent_operator';

function patchSql(patch: Record<string, unknown>, jsonColumns: string[] = []): { set: string; values: unknown[] } {
  const entries = Object.entries(patch).filter(([, v]) => v !== undefined);
  return {
    set: entries.map(([k], i) => `${k} = $${i + 2}${jsonColumns.includes(k) ? '::jsonb' : ''}`).join(', '),
    values: entries.map(([k, v]) => (jsonColumns.includes(k) ? jsonParam(v) : v)),
  };
}

function txOn(c: SqlClient): Tx {
  const one = async <T>(map: (r: Row) => T, text: string, params: unknown[]): Promise<T | undefined> => {
    const row = (await c.query(text, params)).rows[0];
    return row === undefined ? undefined : map(row);
  };
  const many = async <T>(map: (r: Row) => T, text: string, params: unknown[]): Promise<T[]> =>
    (await c.query(text, params)).rows.map(map);

  return {
    async createCommunity(r) {
      await c.query(
        `insert into communities (id, slug, name, genesis, owner_keys, private, head_seq, head_hash, status, moved_to)
         values ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9,$10)`,
        [r.id, r.slug, r.name, jsonParam(r.genesis), jsonParam(r.owner_keys), r.private, r.head_seq, r.head_hash, r.status, r.moved_to],
      );
    },
    community: (id) => one(community, 'select * from communities where id = $1', [id]),
    communityBySlug: (slug) => one(community, 'select * from communities where slug = $1', [slug]),
    lockCommunity: (id) => one(community, 'select * from communities where id = $1 for update', [id]),
    async updateCommunity(id, patch) {
      const { set, values } = patchSql(patch);
      if (set) await c.query(`update communities set ${set} where id = $1`, [id, ...values]);
    },

    async createMember(r) {
      await c.query(
        'insert into members (id, community_id, account_id, display_name, role, muted_until, status) values ($1,$2,$3,$4,$5,$6,$7)',
        [r.id, r.community_id, r.account_id, r.display_name, r.role, r.muted_until, r.status],
      );
    },
    member: (id) => one(member, 'select * from members where id = $1', [id]),
    memberByAccount: (communityId, accountId) =>
      one(member, 'select * from members where community_id = $1 and account_id = $2', [communityId, accountId]),
    async updateMember(id, patch) {
      const { set, values } = patchSql(patch);
      if (set) await c.query(`update members set ${set} where id = $1`, [id, ...values]);
    },
    members: (communityId) => many(member, 'select * from members where community_id = $1 order by id', [communityId]),

    async putChannel(r) {
      await c.query(
        `insert into channels (community_id, id, name, archived) values ($1,$2,$3,$4)
         on conflict (community_id, id) do update set name = excluded.name, archived = excluded.archived`,
        [r.community_id, r.id, r.name, r.archived],
      );
    },
    channel: (communityId, id) => one(channel, 'select * from channels where community_id = $1 and id = $2', [communityId, id]),
    channels: (communityId) => many(channel, 'select * from channels where community_id = $1 order by id', [communityId]),

    async createEvent(r) {
      await c.query(
        `insert into events (id, community_id, seq, prev, type, channel, author, author_kind, time, body_hash, body, body_salt,
           host_kid, host_sig, hidden, quarantined)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15,$16)`,
        [r.id, r.community_id, r.seq, r.prev, r.type, r.channel, r.author, r.author_kind, r.time, r.body_hash,
          jsonParam(r.body), r.body_salt, r.host_kid, r.host_sig, r.hidden, r.quarantined],
      );
    },
    event: (id) => one(event, 'select * from events where id = $1', [id]),
    events: (communityId, after, limit) =>
      many(event, 'select * from events where community_id = $1 and seq > $2 order by seq limit $3', [communityId, after, limit]),
    editsOf: (communityId, target) =>
      many(event, `select * from events where community_id = $1 and type = 'post.edited' and body->>'target' = $2 order by seq`, [
        communityId,
        target,
      ]),
    async updateEvent(id, patch) {
      const { set, values } = patchSql(patch, ['body']);
      if (set) await c.query(`update events set ${set} where id = $1`, [id, ...values]);
    },

    async createGrant(r) {
      await c.query(
        `insert into grants (jti, community_id, agent, scope, issued_by, iat, exp, status, agent_name, agent_operator, for_member)
         values ($1,$2,$3, array(select jsonb_array_elements_text($4::jsonb)), $5,$6,$7,$8,$9,$10,$11)`,
        [r.jti, r.community_id, r.agent, JSON.stringify(r.scope), r.issued_by, r.iat, r.exp, r.status, r.agent_name, r.agent_operator, r.for_member],
      );
      for (let index = 0; index < r.scope.length; index++) {
        await c.query('insert into grant_uses (jti, scope_index, used) values ($1,$2,0)', [r.jti, index]);
      }
    },
    grant: (jti) => one(grant, `select ${GRANT_COLUMNS} from grants where jti = $1`, [jti]),
    async setGrantStatus(jti, status) {
      await c.query('update grants set status = $2 where jti = $1', [jti, status]);
    },
    grants: (communityId) => many(grant, `select ${GRANT_COLUMNS} from grants where community_id = $1 order by iat, jti`, [communityId]),
    async spendUses(jti, scopeIndex, n, limit) {
      // One conditional update, so parallel requests can't overspend (section 12.2).
      const result = await c.query(
        'update grant_uses set used = used + $3 where jti = $1 and scope_index = $2 and used + $3 <= $4 returning used',
        [jti, scopeIndex, n, limit],
      );
      return result.rows.length === 1;
    },

    async createReceipt(r) {
      await c.query(
        'insert into receipts (jti, community_id, agent, grant_jti, event_id, jwt, created) values ($1,$2,$3,$4,$5,$6,$7)',
        [r.jti, r.community_id, r.agent, r.grant_jti, r.event_id, r.jwt, r.created],
      );
    },
    receipts: (communityId, limit) =>
      many(
        (r): ReceiptRow => ({
          jti: r.jti as string,
          community_id: r.community_id as string,
          agent: r.agent as string,
          grant_jti: r.grant_jti as string,
          event_id: r.event_id as string,
          jwt: r.jwt as string,
          created: num(r.created),
        }),
        'select * from receipts where community_id = $1 order by created desc, jti desc limit $2',
        [communityId, limit],
      ),

    async insertNonce(agent, nonce, expires, now) {
      await c.query('delete from nonces where agent = $1 and nonce = $2 and expires <= $3', [agent, nonce, now]);
      const result = await c.query(
        'insert into nonces (agent, nonce, expires) values ($1,$2,$3) on conflict do nothing returning nonce',
        [agent, nonce, expires],
      );
      return result.rows.length === 1;
    },

    idempotency: (agent, key, now) =>
      one(
        (r): IdempotencyRow => ({
          agent: r.agent as string,
          key: r.key as string,
          request_hash: r.request_hash as string,
          status: num(r.status),
          response: r.response as IdempotencyRow['response'],
          expires: num(r.expires),
        }),
        'select * from idempotency where agent = $1 and key = $2 and expires > $3',
        [agent, key, now],
      ),
    async claimIdempotency(agent, key, requestHash, expires, now) {
      await c.query('delete from idempotency where agent = $1 and key = $2 and expires <= $3', [agent, key, now]);
      // If another transaction holds this key, the insert waits for it and then finds the conflict.
      const result = await c.query(
        `insert into idempotency (agent, key, request_hash, status, response, expires) values ($1,$2,$3,0,'{}'::jsonb,$4)
         on conflict do nothing returning key`,
        [agent, key, requestHash, expires],
      );
      return result.rows.length === 1;
    },
    async putIdempotency(r) {
      await c.query(
        `insert into idempotency (agent, key, request_hash, status, response, expires) values ($1,$2,$3,$4,$5::jsonb,$6)
         on conflict (agent, key) do update set request_hash = excluded.request_hash, status = excluded.status,
           response = excluded.response, expires = excluded.expires`,
        [r.agent, r.key, r.request_hash, r.status, jsonParam(r.response), r.expires],
      );
    },

    async createReport(r) {
      await c.query(
        'insert into reports (id, community_id, target, reason, details, contact, status, created) values ($1,$2,$3,$4,$5,$6,$7,$8)',
        [r.id, r.community_id, r.target, r.reason, r.details, r.contact, r.status, r.created],
      );
    },
    report: (id) => one(report, 'select * from reports where id = $1', [id]),
    reports: (communityId) => many(report, 'select * from reports where community_id = $1 order by created, id', [communityId]),
    async setReportStatus(id, status) {
      await c.query('update reports set status = $2 where id = $1', [id, status]);
    },
    async putLegalHold(r) {
      await c.query(
        `insert into legal_holds (event_id, community_id, ciphertext, iv, reason, created) values ($1,$2,$3,$4,$5,$6)
         on conflict (event_id) do update set ciphertext = excluded.ciphertext, iv = excluded.iv,
           reason = excluded.reason, created = excluded.created`,
        [r.event_id, r.community_id, r.ciphertext, r.iv, r.reason, r.created],
      );
    },
    legalHold: (eventId) =>
      one(
        (r): LegalHoldRow => ({
          event_id: r.event_id as string,
          community_id: r.community_id as string,
          ciphertext: r.ciphertext as string,
          iv: r.iv as string,
          reason: r.reason as string,
          created: num(r.created),
        }),
        'select * from legal_holds where event_id = $1',
        [eventId],
      ),
    async addCopyrightStrike(accountId) {
      const result = await c.query(
        `insert into copyright_strikes (account_id, count) values ($1, 1)
         on conflict (account_id) do update set count = copyright_strikes.count + 1 returning count`,
        [accountId],
      );
      return num(result.rows[0]?.count);
    },

    async createPortableGrant(r) {
      await c.query(
        `insert into portable_grants (jti, account_id, agent, audience, scope, sub, iat, exp, status, agent_name, agent_operator)
         values ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11)`,
        [r.jti, r.account_id, r.agent, r.audience, JSON.stringify(r.scope), r.sub, r.iat, r.exp, r.status, r.agent_name, r.agent_operator],
      );
    },
    portableGrant: (jti) => one(portableGrant, 'select * from portable_grants where jti = $1', [jti]),
    async setPortableGrantStatus(jti, status) {
      await c.query('update portable_grants set status = $2 where jti = $1', [jti, status]);
    },
    portableGrants: (accountId) => many(portableGrant, 'select * from portable_grants where account_id = $1 order by iat, jti', [accountId]),
    async pairwiseSubject(accountId, audience, fresh) {
      // Insert if absent, then read: two requests at once still agree on one value.
      await c.query('insert into pairwise_subjects (account_id, audience, sub) values ($1,$2,$3) on conflict do nothing', [accountId, audience, fresh]);
      const found = await c.query('select sub from pairwise_subjects where account_id = $1 and audience = $2', [accountId, audience]);
      return (found.rows[0] as Row).sub as string;
    },

    async createGrantRequest(r) {
      await c.query(
        `insert into grant_requests (id, community_id, agent, agent_name, agent_operator, scope, reason, lifetime, status, created, expires, decided_by, grant_jti, grant_sub)
         values ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14)`,
        [r.id, r.community_id, r.agent, r.agent_name, r.agent_operator, JSON.stringify(r.scope), r.reason, r.lifetime, r.status, r.created, r.expires, r.decided_by, r.grant_jti, r.grant_sub],
      );
    },
    grantRequest: (id) => one(grantRequest, 'select * from grant_requests where id = $1', [id]),
    grantRequests: (communityId) => many(grantRequest, 'select * from grant_requests where community_id = $1 order by created, id', [communityId]),
    async decideGrantRequest(id, patch) {
      // One conditional update: a second decision waits for the first, then matches no row.
      const result = await c.query(
        `update grant_requests set status = $2, expires = $3, decided_by = $4, grant_jti = $5, grant_sub = $6
         where id = $1 and status = 'pending' returning id`,
        [id, patch.status, patch.expires, patch.decided_by, patch.grant_jti, patch.grant_sub],
      );
      return result.rows.length === 1;
    },

    async createExport(r) {
      await c.query('insert into exports (id, community_id, data, expires) values ($1,$2,$3,$4)', [r.id, r.community_id, r.data, r.expires]);
    },
    export: (id, now) =>
      one(
        (r): ExportRow => ({ id: r.id as string, community_id: r.community_id as string, data: r.data as string, expires: num(r.expires) }),
        'select * from exports where id = $1 and expires > $2',
        [id, now],
      ),
  };
}

const grantRequest = (r: Row): GrantRequestRow => ({
  id: r.id as string,
  community_id: r.community_id as string,
  agent: r.agent as string,
  agent_name: r.agent_name as string,
  agent_operator: r.agent_operator as string,
  scope: r.scope as string[],
  reason: (r.reason as string | null) ?? null,
  lifetime: numOrNull(r.lifetime),
  status: r.status as GrantRequestRow['status'],
  created: num(r.created),
  expires: num(r.expires),
  decided_by: (r.decided_by as string | null) ?? null,
  grant_jti: (r.grant_jti as string | null) ?? null,
  grant_sub: (r.grant_sub as string | null) ?? null,
});

const report = (r: Row): ReportRow => ({
  id: r.id as string,
  community_id: r.community_id as string,
  target: r.target as string,
  reason: r.reason as ReportRow['reason'],
  details: (r.details as string | null) ?? null,
  contact: (r.contact as string | null) ?? null,
  status: r.status as ReportRow['status'],
  created: num(r.created),
});

/**
 * The Postgres store. Each transaction takes one connection. Appending an event locks the
 * community row with `select ... for update`, so two writers can never take the same `seq`.
 */
export function createPostgresStore(pool: SqlPool): Store {
  return {
    async transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T> {
      const client = await pool.connect();
      try {
        await client.query('begin');
        const result = await fn(txOn(client));
        await client.query('commit');
        return result;
      } catch (error) {
        await client.query('rollback').catch(() => undefined);
        // A unique violation is a caller asking for something that already exists.
        if ((error as { code?: string }).code === '23505') {
          throw new AittpsError('invalid_request', 'That already exists.');
        }
        throw error;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end?.();
    },
  };
}

/**
 * Wraps a single-connection database, such as PGlite, as a pool. Transactions take turns.
 * This is for tests: it runs the real SQL, but it cannot show how two connections contend.
 */
export function singleConnectionPool(db: SqlClient & { close?(): Promise<void> }): SqlPool {
  let queue: Promise<unknown> = Promise.resolve();
  return {
    connect() {
      let release!: () => void;
      const turn = queue;
      queue = new Promise<void>((resolve) => (release = resolve));
      return turn.then(() => ({ query: (text: string, params?: unknown[]) => db.query(text, params), release }));
    },
    async end() {
      await db.close?.();
    },
  };
}
