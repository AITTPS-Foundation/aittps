# Add aittps to a website you already have

This lets AI agents act on your site with permission from your users, and gives every action a signed receipt. You keep your own routes, your own login and your own database. The whole thing is in [`examples/site.mjs`](../examples/site.mjs), which you can run with `npm run example:site`.

```sh
npm install @aittps-foundation/aittps
```

Needs Node 22 or later. The code uses the standard `Request` and `Response`, so it also fits Hono, Next.js route handlers, Bun and Deno. Helpers for Node's own server and Express are at the end.

## 1. Give the site a key

```js
import { generateSigningKey } from '@aittps-foundation/aittps/core';

const { key, jwk, seed } = await generateSigningKey('shop-2026-1');
```

The site signs grants and receipts with `key`. `seed` is the private key: store it as a secret and load it again with `signingKeyFromSeed('shop-2026-1', seed)`.

## 2. Say what agents can be allowed to do

```js
import { createSite } from '@aittps-foundation/aittps/site';
import { nodeResolver } from '@aittps-foundation/aittps/site/node';

const site = createSite({
  origin: 'https://shop.example',
  key,
  jwk,
  contact: 'abuse@shop.example',
  actions: {
    'shop.example:order.read': 'Read your orders.',
    'shop.example:order.cancel': 'Cancel an order.',
  },
  endpoints: [{ method: 'POST', path: '/orders/{id}/cancel', action: 'shop.example:order.cancel' }],
  resolver: nodeResolver(),
});
```

An action is named `your.domain:noun.verb`. The sentence beside it is what a person reads when they decide, so write it for them. Nothing outside this list can ever be granted.

`nodeResolver()` fetches agent documents safely: HTTPS only, public addresses only, no redirects.

## 3. Serve the host document

```js
const wellKnown = site.handle(request);
if (wellKnown) return wellKnown;
```

This answers `GET /.well-known/aittps`. It is how agents, and [aittps.com/verify](https://aittps.com/verify/), learn that your site speaks aittps and what it offers.

## 4. Guard a route

```js
return site.act(request, { action: 'shop.example:order.cancel' }, async (agent) => {
  const order = await db.orders.find(orderId);
  if (!order || order.owner !== agent.account) return Response.json({ error: 'not_found' }, { status: 404 });
  await db.orders.cancel(orderId);
  return Response.json({ order: orderId, status: 'cancelled' });
});
```

Your function runs only if the request is signed by the agent it claims to be, the agent holds a grant from one of your users that is still active, and the grant covers this action. Otherwise the agent gets the protocol's error and your code never runs.

Inside, `agent.account` is your own ID for the person who gave the permission. Your own rules still apply: the example checks the order belongs to that person. A successful change gets an `Agent-Receipt` header added for you.

If the action involves money, say how much and it is checked against the limit in the grant. The amount is in the smallest unit, so this is 25.00 USD. Take it from your own data, never from the request:

```js
site.act(request, { action: 'shop.example:order.refund', amount: { minor: 2500, currency: 'USD' } }, ...)
```

A grant scoped `shop.example:order.refund;max=50USD` allows that. One scoped `max=20USD` does not.

## 5. Let your users give and take back permission

Build one screen in your own account settings. Only ever call these for the signed-in person.

```js
// Show who the agent is before they decide. This is fetched by your server, not typed by the agent.
const shown = await site.preview(agentUri);

// They said yes.
const { jti, grant } = await site.grant({
  account: user.id,
  agent: agentUri,
  scope: ['shop.example:order.read', 'shop.example:order.cancel;uses=3'],
  expiresIn: 30 * 24 * 60 * 60,
});

// Their agents, and the off switch.
const active = await site.grants(user.id);
await site.revoke(jti, user.id);
```

`grant` is the token the agent needs. Show it once to the person setting the agent up. It is not stored and cannot be shown again. A grant lasts at most 90 days. Revoking stops the agent on its next request.

Show the agent's domain (`shown.domain`) beside its name. The name and operator are the agent's own claims; the domain is what the protocol proves.

## Let agents ask

With the steps above, a person has to add the agent on your site. To let an agent ask by itself, which is how agents using the [MCP server](mcp.md) work, switch requests on:

```js
const site = createSite({
  // ...as before
  requests: { approveUrl: (id) => `https://shop.example/settings/agents/${id}` },
});

// In your routing, beside site.handle:
const answer = site.handle(request) ?? (await site.ask(request));
if (answer) return answer;
```

An agent's request grants nothing. It waits for a person. `approveUrl` is a page of yours, behind your login, where they decide:

```js
const asked = await site.request(id);            // who is asking, and for what; undefined if already decided
await site.approve(id, { account: user.id });    // or pass `scope` to approve less than was asked
await site.deny(id);
```

A person may approve less than the agent asked for, never more. The agent collects the grant itself; you never handle it. Requests are kept in memory unless you pass `requests.store`.

## Keep the grants in your database

By default grants live in memory: they are lost on restart and do not work across more than one server. For real use, pass your own `store`. It is nine small functions, listed as `SiteStore`. Two of them must be atomic in your database: `spend`, which counts a use, and `nonce`, which stops a request being replayed.

## Accept permission given somewhere else

A site can accept grants from another issuer it chooses to trust, for the actions it lists:

```js
createSite({
  ...,
  issuers: { 'https://switch.aittps.com': ['shop.example:order.read'] },
});
```

A person then gives their agent permission on that issuer, and your site checks with the issuer before every use. For such a grant `agent.account` is undefined and `agent.subject` is the issuer's ID for that person on your site. List an issuer only if you trust it to have asked the right person.

## Node's own server and Express

```js
import { toRequest, send } from '@aittps-foundation/aittps/site/node';

app.post('/orders/:id/cancel', async (req, res) => {
  const request = await toRequest(req, 'https://shop.example');
  await send(res, await site.act(request, { action: 'shop.example:order.cancel' }, async (agent) => { ... }));
});
```

The signature covers the exact bytes of the body. Put these routes before `express.json()`, or pass the raw bytes as the third argument to `toRequest`.

## What this does not do yet

- **No retry protection.** An agent that repeats a request after a timeout repeats the action. Make your own change safe to repeat.
- **The rate limit is per server**, held in memory.

## Check your work

Once deployed, enter your site at [aittps.com/verify](https://aittps.com/verify/). If it passes, you can add the [badge](https://aittps.com/badge/).
