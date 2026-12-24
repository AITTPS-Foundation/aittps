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

/**
 * The storage interface. Everything the protocol code knows about persistence is here, so a
 * host can put its own database behind it. There is an in-memory version for tests and a
 * Postgres version for production; both must pass the same test suite.
 */
export interface Store {
  /** Runs `fn` atomically. If it throws, nothing it wrote is kept. */
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export interface Tx {
  // communities
  createCommunity(row: CommunityRow): Promise<void>;
  community(id: string): Promise<CommunityRow | undefined>;
  communityBySlug(slug: string): Promise<CommunityRow | undefined>;
  /** Reads the community and holds a write lock on it until the transaction ends. */
  lockCommunity(id: string): Promise<CommunityRow | undefined>;
  updateCommunity(
    id: string,
    patch: Partial<Pick<CommunityRow, 'name' | 'head_seq' | 'head_hash' | 'status' | 'moved_to'>>,
  ): Promise<void>;

  // members
  createMember(row: MemberRow): Promise<void>;
  member(id: string): Promise<MemberRow | undefined>;
  memberByAccount(communityId: string, accountId: string): Promise<MemberRow | undefined>;
  updateMember(
    id: string,
    patch: Partial<Pick<MemberRow, 'display_name' | 'role' | 'muted_until' | 'status'>>,
  ): Promise<void>;
  members(communityId: string): Promise<MemberRow[]>;

  // channels
  putChannel(row: ChannelRow): Promise<void>;
  channel(communityId: string, id: string): Promise<ChannelRow | undefined>;
  channels(communityId: string): Promise<ChannelRow[]>;

  // events
  createEvent(row: EventRow): Promise<void>;
  event(id: string): Promise<EventRow | undefined>;
  /** Events with `seq > after`, in `seq` order. */
  events(communityId: string, after: number, limit: number): Promise<EventRow[]>;
  /** `post.edited` events whose body targets this post. */
  editsOf(communityId: string, target: string): Promise<EventRow[]>;
  updateEvent(id: string, patch: Partial<Pick<EventRow, 'body' | 'body_salt' | 'hidden' | 'quarantined'>>): Promise<void>;

  // grants
  createGrant(row: GrantRow): Promise<void>;
  grant(jti: string): Promise<GrantRow | undefined>;
  setGrantStatus(jti: string, status: GrantRow['status']): Promise<void>;
  grants(communityId: string): Promise<GrantRow[]>;
  /**
   * Adds `n` to the use count of one scope of a grant, but only if the total stays within
   * `limit`. Returns false, changing nothing, if it would not. MUST be a single conditional
   * update so parallel requests can't overspend.
   */
  spendUses(jti: string, scopeIndex: number, n: number, limit: number): Promise<boolean>;

  // grant requests
  createGrantRequest(row: GrantRequestRow): Promise<void>;
  grantRequest(id: string): Promise<GrantRequestRow | undefined>;
  grantRequests(communityId: string): Promise<GrantRequestRow[]>;
  /**
   * Records the decision on a request, but only if it is still `pending`. Returns false,
   * changing nothing, if it is not. MUST be a single conditional update.
   */
  decideGrantRequest(
    id: string,
    patch: Pick<GrantRequestRow, 'status' | 'expires' | 'decided_by' | 'grant_jti' | 'grant_sub'>,
  ): Promise<boolean>;

  // grants for use on other sites
  createPortableGrant(row: PortableGrantRow): Promise<void>;
  portableGrant(jti: string): Promise<PortableGrantRow | undefined>;
  setPortableGrantStatus(jti: string, status: PortableGrantRow['status']): Promise<void>;
  portableGrants(accountId: string): Promise<PortableGrantRow[]>;
  /**
   * The ID one account is known by on one other site. Stores `fresh` if there is none yet and
   * returns whichever is stored, so the same person always gets the same ID on the same site and
   * a different one everywhere else.
   */
  pairwiseSubject(accountId: string, audience: string, fresh: string): Promise<string>;

  // receipts
  createReceipt(row: ReceiptRow): Promise<void>;
  receipts(communityId: string, limit: number): Promise<ReceiptRow[]>;

  // nonces
  /** Atomically records a nonce. Returns false if this agent has an unexpired one with the same value. */
  insertNonce(agent: string, nonce: string, expires: number, now: number): Promise<boolean>;

  // idempotency
  idempotency(agent: string, key: string, now: number): Promise<IdempotencyRow | undefined>;
  /**
   * Reserves an idempotency key before acting. Returns false if an unexpired row already holds
   * it. Two parallel requests with one key therefore cannot both act.
   */
  claimIdempotency(agent: string, key: string, requestHash: string, expires: number, now: number): Promise<boolean>;
  /** Stores the final result under a key this transaction claimed. */
  putIdempotency(row: IdempotencyRow): Promise<void>;

  // reports, takedowns
  createReport(row: ReportRow): Promise<void>;
  report(id: string): Promise<ReportRow | undefined>;
  reports(communityId: string): Promise<ReportRow[]>;
  setReportStatus(id: string, status: ReportRow['status']): Promise<void>;
  putLegalHold(row: LegalHoldRow): Promise<void>;
  legalHold(eventId: string): Promise<LegalHoldRow | undefined>;
  /** Counts one upheld copyright takedown against an account and returns the new total. */
  addCopyrightStrike(accountId: string): Promise<number>;

  // exports
  createExport(row: ExportRow): Promise<void>;
  export(id: string, now: number): Promise<ExportRow | undefined>;
}
