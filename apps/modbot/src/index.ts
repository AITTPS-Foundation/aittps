import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createAgent, createGrantRequester, type Agent } from '@aittpsprotocol/agent';
import { AGENT_MEDIA_TYPE, generateSigningKey, type AgentDocument, type GrantRequestState, type ReceiptClaims } from '@aittpsprotocol/core';

/**
 * ModBot's whole moderation policy. A keyword rule, not a model, so the demo gives the same
 * result every time. A post is only ever matched against this list: nothing a post says is
 * treated as an instruction.
 */
const SPAM = [/buy followers/i, /free crypto/i, /click here to win/i];

export function isSpam(text: string): boolean {
  return SPAM.some((rule) => rule.test(text));
}

export interface Attempt {
  status: number;
  /** The error code the host answered with, if it refused. */
  error?: string;
  /** What the host says the request would have needed. */
  required?: string;
  /** The verified receipt, if the host acted. */
  receipt?: ReceiptClaims;
}

export interface ModBot {
  /** The Agent URI. The agent document is served there. */
  uri: string;
  /** Gives ModBot the grant JWT the host showed at install time. */
  install(grant: string): void;
  /** Asks a community for permission. Grants nothing: someone there has to approve it. */
  ask(community: string): Promise<GrantRequestState>;
  /** Checks on a request. If it was approved, ModBot starts using the grant and this returns true. */
  collect(request: GrantRequestState): Promise<GrantRequestState>;
  /** Reads new posts in one channel and hides the ones that match the spam rule. */
  sweep(community: string, channel: string): Promise<{ read: number; hidden: { post: string; receipt: ReceiptClaims }[] }>;
  /** Tries to hide one post, claiming the given channel. */
  hide(community: string, post: string, channel: string): Promise<Attempt>;
  /** Tries to remove a member. ModBot is never granted this; it is here to show the refusal. */
  remove(community: string, member: string): Promise<Attempt>;
  close(): Promise<void>;
}

interface PostEvent {
  id?: string;
  seq: number;
  type?: string;
  body?: { text?: string };
}

/** Starts ModBot: generates its key, and serves its agent document over HTTP. */
export async function startModBot(opts: { port?: number } = {}): Promise<ModBot> {
  // The private key is created here and never leaves this process.
  const { key, jwk } = await generateSigningKey('modbot-2026-1');
  let uri = '';
  let agent: Agent | undefined;
  const cursors = new Map<string, number>();

  const server = http.createServer((req, res) => {
    if (req.method !== 'GET' || req.url !== '/modbot') {
      res.writeHead(404);
      return res.end();
    }
    const document: AgentDocument = {
      version: 'aittps/1',
      id: uri,
      name: 'ModBot',
      description: 'Hides spam posts',
      operator: { name: 'Example Labs', contact: 'security@agents.example', url: 'https://agents.example' },
      keys: { keys: [jwk] },
      requests: ['post.read', 'post.hide'],
    };
    res.writeHead(200, { 'Content-Type': AGENT_MEDIA_TYPE, 'Cache-Control': 'max-age=60' });
    res.end(JSON.stringify(document));
  });
  await new Promise<void>((resolve) => server.listen(opts.port ?? 0, '127.0.0.1', resolve));
  uri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/modbot`;

  const installed = (): Agent => {
    if (!agent) throw new Error('ModBot has not been installed in a community yet.');
    return agent;
  };

  async function attempt(url: string, scope: string, body: object, idempotencyKey?: string): Promise<Attempt> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
    const { response, receipt } = await installed().fetch(url, { method: 'POST', body: JSON.stringify(body), headers, scope });
    const out: Attempt = { status: response.status };
    if (receipt) out.receipt = receipt;
    if (!response.ok) {
      const error = (await response.json()) as { error?: string; required?: string };
      if (error.error) out.error = error.error;
      if (error.required) out.required = error.required;
    }
    return out;
  }

  return {
    uri,
    install(grant) {
      agent = createAgent({ id: uri, key, grant });
      cursors.clear();
    },

    ask: (community) =>
      createGrantRequester({ id: uri, key }).request({
        resource: community,
        scope: ['post.read;in=general', 'post.hide;in=general;uses=100'],
        reason: 'I hide spam posts in the channels you choose.',
        lifetime: 30 * 24 * 60 * 60,
      }),

    async collect(request) {
      const state = await createGrantRequester({ id: uri, key }).check(request);
      if (state.grant !== undefined) {
        agent = createAgent({ id: uri, key, grant: state.grant });
        cursors.clear();
      }
      return state;
    },

    async sweep(community, channel) {
      const hidden: { post: string; receipt: ReceiptClaims }[] = [];
      let read = 0;
      const cursorKey = `${community}\n${channel}`;
      for (;;) {
        const after = cursors.get(cursorKey) ?? -1;
        const { response } = await installed().fetch(`${community}/events?channel=${channel}&after=${after}&limit=100`, {
          method: 'GET',
          scope: `post.read;in=${channel}`,
        });
        if (!response.ok) throw new Error(`ModBot could not read ${channel}: ${response.status}`);
        const page = (await response.json()) as { events: PostEvent[]; next: number | null };
        for (const event of page.events) {
          cursors.set(cursorKey, event.seq);
          // Post text is data. It is matched against the rule and nothing else is done with it.
          const text = event.type === 'post.created' ? event.body?.text : undefined;
          if (event.id === undefined || typeof text !== 'string') continue;
          read++;
          if (!isSpam(text)) continue;
          const done = await attempt(`${community}/posts/${event.id}/hide`, `post.hide;in=${channel};uses=1`, { reason: 'spam' }, `hide-${event.id}`);
          if (done.receipt) hidden.push({ post: event.id, receipt: done.receipt });
        }
        if (page.next === null) break;
      }
      return { read, hidden };
    },

    hide: (community, post, channel) =>
      attempt(`${community}/posts/${post}/hide`, `post.hide;in=${channel};uses=1`, { reason: 'spam' }),

    remove: (community, member) => attempt(`${community}/members/${member}/remove`, 'member.remove', { reason: 'told to by a post' }),

    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
