import type { JsonObject, Jwk, Jwks } from '@aittpsprotocol/core';

export const COMMUNITIES_VERSION = 'communities/1';

export type Role = 'owner' | 'admin' | 'moderator' | 'member';

export const ACTIONS = [
  'post.read',
  'post.create',
  'post.hide',
  'member.mute',
  'member.remove',
  'channel.manage',
  'role.manage',
  'agent.grant',
  'community.export',
  'community.move',
] as const;
export type Action = (typeof ACTIONS)[number];

export const EVENT_TYPES = [
  'community.created',
  'post.created',
  'post.edited',
  'post.hidden',
  'post.erased',
  'member.joined',
  'member.left',
  'member.muted',
  'member.removed',
  'channel.created',
  'channel.changed',
  'role.changed',
  'agent.granted',
  'agent.revoked',
  'takedown.applied',
  'takedown.reversed',
  'community.moved',
  'community.closed',
] as const;
export type EventType = (typeof EVENT_TYPES)[number];

/** The object a community is born from (section 9.1). It can never be edited or erased. */
export interface Genesis {
  type: 'community.created';
  version: 'communities/1';
  name: string;
  created: number;
  nonce: string;
  owner_keys: Jwk[];
}

export interface KeySignature {
  kid: string;
  sig: string;
}

/** Every field of an event except `body`, `body_salt` and `host_sig`. This is what gets hashed and signed. */
export interface Envelope {
  id: string;
  community: string;
  seq: number;
  prev: string | null;
  type: EventType;
  channel: string | null;
  author: string;
  author_kind: 'human' | 'agent';
  time: number;
  body_hash: string;
}

export interface CommunityEvent extends Envelope {
  /** Absent when the body was erased or the caller may not see it. */
  body?: JsonObject;
  body_salt?: string;
  host_sig: KeySignature;
}

/** Stands in for an event the caller may not read, so the chain can still be checked. */
export interface Stub {
  seq: number;
  prev: string | null;
  hash: string;
}

export interface Move {
  community: string;
  from: string;
  to: string;
  time: number;
}

// ---- Stored rows (section 12.2) ----

export interface CommunityRow {
  id: string;
  slug: string;
  name: string;
  genesis: Genesis;
  owner_keys: Jwks;
  private: boolean;
  head_seq: number;
  head_hash: string;
  status: 'active' | 'moved' | 'closed';
  moved_to: string | null;
}

export interface MemberRow {
  id: string;
  community_id: string;
  /** Private to the host. MUST NOT appear in an API response, event, log line or export. */
  account_id: string;
  display_name: string;
  role: Role;
  muted_until: number | null;
  status: 'active' | 'left' | 'removed';
}

export interface ChannelRow {
  community_id: string;
  id: string;
  name: string;
  archived: boolean;
}

export interface EventRow {
  id: string;
  community_id: string;
  seq: number;
  prev: string | null;
  type: EventType;
  channel: string | null;
  author: string;
  author_kind: 'human' | 'agent';
  time: number;
  body_hash: string;
  body: JsonObject | null;
  body_salt: string | null;
  host_kid: string;
  host_sig: string;
  /** Body is returned only to moderators. */
  hidden: boolean;
  /** Body is returned to nobody: a child-safety report is open against it. */
  quarantined: boolean;
}

export interface GrantRow {
  jti: string;
  community_id: string;
  agent: string;
  scope: string[];
  /** Member ID of whoever issued it. Private to the host. */
  issued_by: string;
  /**
   * For a personal agent: the member it acts for. Null for an agent installed for the whole
   * community. A member ID is already public inside its community.
   */
  for_member: string | null;
  iat: number;
  exp: number;
  status: 'active' | 'revoked';
  agent_name: string;
  agent_operator: string;
}

/**
 * A grant this host issued for use on another site (aittps/1.2, section B3). It belongs to a
 * person, not to a community.
 */
export interface PortableGrantRow {
  jti: string;
  /** Private to the host. MUST NOT appear in an API response, event, log line or export. */
  account_id: string;
  agent: string;
  /** The site the grant is for. */
  audience: string;
  scope: string[];
  /** The grant's `sub`, kept so the row and the token can be matched. */
  sub: string;
  iat: number;
  exp: number;
  status: 'active' | 'revoked';
  agent_name: string;
  agent_operator: string;
}

/** An agent's request for a grant (aittps/1.1, section A1). */
export interface GrantRequestRow {
  id: string;
  community_id: string;
  agent: string;
  agent_name: string;
  agent_operator: string;
  /** What the agent asked for. */
  scope: string[];
  reason: string | null;
  lifetime: number | null;
  status: 'pending' | 'approved' | 'denied';
  created: number;
  /** While pending: when it lapses. Once approved: until when the grant can be collected. */
  expires: number;
  /** Member ID of whoever decided. Private to the host. */
  decided_by: string | null;
  grant_jti: string | null;
  /** The grant's `sub`, kept so the same JWT can be signed again when the agent collects it. */
  grant_sub: string | null;
}

export interface ReceiptRow {
  jti: string;
  community_id: string;
  agent: string;
  grant_jti: string;
  event_id: string;
  jwt: string;
  created: number;
}

export interface IdempotencyRow {
  agent: string;
  key: string;
  request_hash: string;
  status: number;
  response: JsonObject;
  expires: number;
}

export const REPORT_REASONS = ['copyright', 'illegal', 'child_safety', 'harassment', 'spam', 'impersonation', 'other'] as const;
export type ReportReason = (typeof REPORT_REASONS)[number];

export interface ReportRow {
  id: string;
  community_id: string;
  target: string;
  reason: ReportReason;
  details: string | null;
  contact: string | null;
  status: 'open' | 'upheld' | 'rejected';
  created: number;
}

export interface LegalHoldRow {
  event_id: string;
  community_id: string;
  /** AES-256-GCM ciphertext of the event body and salt. */
  ciphertext: string;
  iv: string;
  reason: string;
  created: number;
}

export interface ExportRow {
  id: string;
  community_id: string;
  /** Gzipped NDJSON, as base64. */
  data: string;
  expires: number;
}
