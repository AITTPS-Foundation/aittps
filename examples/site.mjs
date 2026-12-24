// Add aittps to a website you already have.
//
//   npm run example:site
//
// A small shop lets a customer's agent cancel an order. The shop's own code is the `route`
// function; everything aittps needs is three calls on `site`. The agent runs in the same process
// here so there is nothing to set up.
import { createAgent } from '@aittps-foundation/aittps/agent';
import { createAgentResolver, generateSigningKey } from '@aittps-foundation/aittps/core';
import { createSite } from '@aittps-foundation/aittps/site';

const SHOP = 'https://shop.example';
const AGENT = 'https://agents.example/helper';
const CANCEL = 'shop.example:order.cancel';
const READ = 'shop.example:order.read';

// ---------------------------------------------------------------- the agent (for this example)

const agentKey = await generateSigningKey('helper-2026-1');
const agentDocument = {
  version: 'aittps/1',
  id: AGENT,
  name: 'Helper',
  operator: { name: 'Example Labs', contact: 'security@agents.example' },
  keys: { keys: [agentKey.jwk] },
  requests: [READ, CANCEL],
};

// ---------------------------------------------------------------- your site

// 1. One key for the site. Store `seed` as a secret and load it with `signingKeyFromSeed`.
const { key, jwk } = await generateSigningKey('shop-2026-1');

// 2. Say what agents can be allowed to do here.
const site = createSite({
  origin: SHOP,
  key,
  jwk,
  contact: 'abuse@shop.example',
  actions: {
    [READ]: 'Read your orders.',
    [CANCEL]: 'Cancel an order.',
  },
  endpoints: [{ method: 'POST', path: '/orders/{id}/cancel', action: CANCEL }],
  // On a real server: `resolver: nodeResolver()` from '@aittps-foundation/aittps/site/node'.
  resolver: createAgentResolver({ fetch: async () => ({ body: JSON.stringify(agentDocument) }) }),
});

// 3. Your routes. `site.handle` serves /.well-known/aittps. `site.act` guards one route.
const orders = new Map([['1001', { owner: 'user-42', status: 'open' }]]);
async function route(req) {
  const wellKnown = site.handle(req);
  if (wellKnown) return wellKnown;

  const cancel = /^\/orders\/(\w+)\/cancel$/.exec(new URL(req.url).pathname);
  if (cancel && req.method === 'POST') {
    return site.act(req, { action: CANCEL }, (agent) => {
      // This runs only for an agent with a valid, unrevoked grant that covers this action.
      // `agent.account` is your own ID for the person who gave the permission.
      const order = orders.get(cancel[1]);
      if (!order || order.owner !== agent.account) return Response.json({ error: 'not_found' }, { status: 404 });
      order.status = 'cancelled';
      return Response.json({ order: cancel[1], status: order.status });
    });
  }
  return new Response('Not found', { status: 404 });
}

// 4. When a signed-in customer says yes, issue the grant. Show them who the agent is first.
const shown = await site.preview(AGENT);
console.log(`1. the customer is shown   ${shown.name}, run by ${shown.operator.name} (${shown.domain})`);
const issued = await site.grant({ account: 'user-42', agent: AGENT, scope: [`${CANCEL};uses=3`], expiresIn: 7 * 24 * 60 * 60 });
console.log(`2. the customer says yes   grant ${issued.jti}`);

// ---------------------------------------------------------------- the agent acts

const agent = createAgent({ id: AGENT, key: agentKey.key, grant: issued.grant, fetch: route });
const call = (path, scope) => agent.fetch(SHOP + path, { method: 'POST', scope });

const done = await call('/orders/1001/cancel', `${CANCEL};uses=1`);
console.log(`3. the agent cancels       ${done.response.status} ${JSON.stringify(await done.response.json())}, receipt ${done.receipt.jti}`);

const other = await call('/orders/2002/cancel', `${CANCEL};uses=1`);
console.log(`4. someone else's order    ${other.response.status}: the shop's own rule still applies`);

// 5. The customer changes their mind. The agent's next request is refused.
await site.revoke(issued.jti, 'user-42');
const after = await call('/orders/1001/cancel', `${CANCEL};uses=1`);
console.log(`5. after it was revoked    ${after.response.status} ${(await after.response.json()).error}`);
