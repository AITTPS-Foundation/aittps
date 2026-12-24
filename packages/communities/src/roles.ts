import { AittpsError } from '@aittpsprotocol/core';
import type { Action, ChannelRow, CommunityRow, Role } from './types.ts';

/** Who is acting. A person's actor comes from the login session, an agent's from section 7. */
export type Actor =
  | { kind: 'human'; member: string; role: Role; muted: boolean }
  /** `action` is the action of the scope the verifier checked against the grant. */
  | {
      kind: 'agent';
      agent: string;
      grant: string;
      action: string;
      /** Set for a personal agent: the member it acts for. It can never do more than that member. */
      for?: string;
      /** Whether that member is muted right now. */
      muted?: boolean;
    };

export interface Resource {
  community: CommunityRow;
  /** The channel the action happens in, if any. */
  channel?: ChannelRow | null;
  /** The role of whoever is being acted on: a member, or an agent's post. */
  target?: Role | 'agent';
  /** For `role.manage`: the role being given. */
  newRole?: Role;
}

type Rule = 'yes' | 'no' | 'grant' | 'never';

/** The permission table of section 9.3. Columns: owner, admin, moderator, member, agent. */
const TABLE: Record<Action, [Rule, Rule, Rule, Rule, Rule]> = {
  'post.read': ['yes', 'yes', 'yes', 'yes', 'grant'],
  'post.create': ['yes', 'yes', 'yes', 'yes', 'grant'],
  'post.hide': ['yes', 'yes', 'yes', 'no', 'grant'],
  'member.mute': ['yes', 'yes', 'yes', 'no', 'grant'],
  'member.remove': ['yes', 'yes', 'yes', 'no', 'grant'],
  'channel.manage': ['yes', 'yes', 'no', 'no', 'grant'],
  'role.manage': ['yes', 'yes', 'no', 'no', 'never'],
  'agent.grant': ['yes', 'yes', 'no', 'no', 'never'],
  'community.export': ['yes', 'no', 'no', 'no', 'never'],
  'community.move': ['yes', 'no', 'no', 'no', 'never'],
};

const COLUMN: Record<Role, number> = { owner: 0, admin: 1, moderator: 2, member: 3 };

/** An agent ranks below a moderator and above a member. */
const RANK: Record<Role | 'agent', number> = { owner: 4, admin: 3, moderator: 2, agent: 1.5, member: 1 };

export function rank(role: Role | 'agent'): number {
  return RANK[role];
}

/** What a member may let their own agent do. Nothing here acts on anyone else. */
export const PERSONAL_ACTIONS: readonly Action[] = ['post.read', 'post.create'];

export function isCommunityAction(value: unknown): value is Action {
  return typeof value === 'string' && Object.hasOwn(TABLE, value);
}

/** True if no grant may ever contain this action. */
export function isNeverForAgents(action: Action): boolean {
  return TABLE[action][4] === 'never';
}

export function roleAllows(role: Role, action: Action): boolean {
  return TABLE[action][COLUMN[role]] === 'yes';
}

function forbidden(message: string): never {
  throw new AittpsError('forbidden', message);
}

/**
 * The one permission check, used for people and agents alike (section 9.3). For an agent, the
 * scope check against its grant has already been done by the verifier; this adds the rules that
 * no grant can lift.
 */
export function authorize(actor: Actor, action: Action, resource: Resource): void {
  if (!isCommunityAction(action)) forbidden('Unknown action.');
  if (resource.community.status !== 'active' && action !== 'post.read') forbidden('This community is read-only.');

  if (actor.kind === 'human') {
    if (!roleAllows(actor.role, action)) forbidden(`Your role does not allow ${action}.`);
    if (actor.muted && action === 'post.create') forbidden('You are muted.');
  } else {
    if (isNeverForAgents(action)) forbidden(`An agent can never do ${action}.`);
    if (actor.action !== action) forbidden(`This request was not verified for ${action}.`);
    if (actor.for !== undefined) {
      if (!PERSONAL_ACTIONS.includes(action)) forbidden(`A personal agent can never do ${action}.`);
      if (actor.muted && action === 'post.create') forbidden('The person this agent acts for is muted.');
    }
  }

  // A personal agent stands exactly where its member stands.
  const actorRank = rank(actor.kind === 'human' ? actor.role : actor.for !== undefined ? 'member' : 'agent');
  if (resource.target !== undefined && rank(resource.target) >= actorRank) {
    forbidden('You cannot act on someone of equal or higher role.');
  }
  if (resource.newRole !== undefined) {
    if (resource.newRole === 'owner') forbidden('The owner role is held by the owner keys and cannot be given.');
    if (rank(resource.newRole) > actorRank) forbidden('You cannot give a role higher than your own.');
  }
  if (action === 'post.create' && resource.channel?.archived) forbidden('This channel is archived.');
}
