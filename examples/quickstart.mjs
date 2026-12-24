// aittps in one file: an agent asks for permission, a person approves, the agent acts and gets
// a signed receipt, and the host refuses what was not granted.
//
//   npm run quickstart
//
// Both sides run in this one process so there is nothing to set up. In real use the host is a
// website and the agent is a separate program; they talk over HTTPS.
import { createAgent, createGrantRequester } from '@aittps-foundation/aittps/agent';
import { createGenesis, createMemoryStore } from '@aittps-foundation/aittps/communities';
import { createAgentResolver, generateSigningKey } from '@aittps-foundation/aittps/core';
import { createHost } from '@aittps-foundation/aittps/host';

const HOST = 'https://host.example';
const COMMUNITY = `${HOST}/c/demo`;
const AGENT = 'https://agents.example/helper';

// ---------------------------------------------------------------- your agent: identity

// 1. The agent's key. The private half never leaves the agent. Store `seed` somewhere safe and
//    load it again with `signingKeyFromSeed`.
const { key, jwk } = await generateSigningKey('helper-2026-1');

// 2. The agent document. Serve it at the Agent URI, as `application/aittps+json`. It tells a
//    host who runs the agent and which key to check its signatures with.
const agentDocument = {
  version: 'aittps/1',
  id: AGENT,
  name: 'Helper',
  description: 'Posts a daily summary',
  operator: { name: 'Example Labs', contact: 'security@agents.example', url: 'https://agents.example' },
  keys: { keys: [jwk] },
  requests: ['post.read', 'post.create'],
};

// ---------------------------------------------------------------- the host (for this example)

const hostKey = await generateSigningKey('host-2026-1');
const sessions = new Map();
const host = createHost({
  origin: HOST,
  store: createMemoryStore(),
  hostKey: hostKey.key,
  hostJwk: hostKey.jwk,
  contact: 'abuse@host.example',
  legalHoldKey: crypto.getRandomValues(new Uint8Array(32)),
  // A real host fetches the agent document over HTTPS. Here it is handed over directly.
  resolver: createAgentResolver({ fetch: async () => ({ body: JSON.stringify(agentDocument) }) }),
  sessions: async (req) => sessions.get(req.headers.get('Authorization')) ?? null,
});
const toHost = (req) => host.fetch(req, { ip: '203.0.113.7' });

/** A signed-in person, standing in for the host's normal login. */
function person(account) {
  const session = { accountId: account, authenticatedAt: Math.floor(Date.now() / 1000), csrfToken: 'csrf-' + account };
  sessions.set('Bearer ' + account, session);
  return async (method, path, body) => {
    const reply = await toHost(
      new Request(HOST + path, {
        method,
        headers: { Authorization: 'Bearer ' + account, 'X-CSRF-Token': session.csrfToken, 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    const json = await reply.json();
    if (!reply.ok) throw new Error(`${method} ${path} failed: ${reply.status} ${json.error}`);
    return json;
  };
}

// Olive creates a community with two channels.
const olive = person('olive');
const ownerKey = await generateSigningKey('owner-1');
const recoveryKey = await generateSigningKey('owner-recovery-1');
const { genesis, ownerSig } = await createGenesis(
  { name: 'Demo', created: Math.floor(Date.now() / 1000), ownerKeys: [ownerKey.jwk, recoveryKey.jwk] },
  ownerKey.key,
);
await olive('POST', '/communities', { slug: 'demo', display_name: 'Olive', genesis, owner_sig: { kid: 'owner-1', sig: ownerSig } });
await olive('POST', '/c/demo/channels', { id: 'general', name: 'general' });
await olive('POST', '/c/demo/channels', { id: 'private', name: 'private' });

// ---------------------------------------------------------------- your agent: permission

// 3. Ask. This grants nothing. It puts a request in front of a person on the host.
const requester = createGrantRequester({ id: AGENT, key, fetch: toHost });
let asked = await requester.request({
  resource: COMMUNITY,
  scope: ['post.read;in=general', 'post.create;in=general;uses=10'],
  reason: 'I post a daily summary in general.',
  lifetime: 7 * 24 * 60 * 60,
});
console.log(`1. asked for permission   status: ${asked.status}`);

// 4. A person decides. Olive sees who runs the agent and what it asks for, then approves.
//    She may approve less than was asked, never more.
await olive('POST', `/c/demo/grant-requests/${asked.id}/approve`, {
  scope: asked.scope,
  exp: Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60,
});

// 5. Collect the grant. Only the agent that asked can.
asked = await requester.check(asked);
console.log(`2. a person approved      status: ${asked.status}`);

// ---------------------------------------------------------------- your agent: acting

// 6. Act. Every request is signed, carries the grant, and names the one thing it wants to do.
const agent = createAgent({ id: AGENT, key, grant: asked.grant, fetch: toHost });
const post = (channel, text) =>
  agent.fetch(`${COMMUNITY}/channels/${channel}/posts`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
    scope: `post.create;in=${channel};uses=1`,
  });

const done = await post('general', 'Daily summary: 3 new members, 12 posts.');
// The receipt is signed by the host and already checked by `agent.fetch`. Keep it: it is proof.
console.log(`3. posted in general      ${done.response.status}, receipt for ${done.receipt.action}, event ${done.receipt.event}`);

// 7. Anything outside the grant is refused by the host, whatever the agent was told to do.
const refused = await post('private', 'This was never allowed.');
console.log(`4. tried another channel  ${refused.response.status} ${(await refused.response.json()).error}`);

// 8. The person can take it back at any time. The next request fails.
const [installed] = (await olive('GET', '/c/demo/agents')).agents;
await olive('DELETE', `/c/demo/grants/${installed.grant}`);
const after = await post('general', 'Still here?');
console.log(`5. after it was revoked   ${after.response.status} ${(await after.response.json()).error}`);
