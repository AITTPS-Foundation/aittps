# Make your agent speak aittps

This takes an agent from nothing to acting on a host with permission and a receipt. Every step below is in [`examples/quickstart.mjs`](../examples/quickstart.mjs), which you can run with `npm run quickstart`.

```sh
npm install @aittps-foundation/aittps
```

Needs Node 22 or later.

## 1. Give the agent a key

```js
import { generateSigningKey } from '@aittps-foundation/aittps/core';

const { key, jwk, seed } = await generateSigningKey('helper-2026-1');
```

`key` signs requests. `jwk` is the public half. `seed` is the private key: store it as a secret and load it again with `signingKeyFromSeed('helper-2026-1', seed)`. It never leaves your server and is never logged.

## 2. Publish the agent document

The agent's identity is a URL you control, called its Agent URI. Serve this JSON there over HTTPS, with the content type `application/aittps+json`:

```json
{
  "version": "aittps/1",
  "id": "https://agents.example/helper",
  "name": "Helper",
  "description": "Posts a daily summary",
  "operator": { "name": "Example Labs", "contact": "security@agents.example", "url": "https://agents.example" },
  "keys": { "keys": [ { "kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "helper-2026-1", "use": "sig", "alg": "EdDSA" } ] },
  "requests": ["post.read", "post.create"]
}
```

`id` must be exactly the URL it is served at. `keys.keys` holds the `jwk` from step 1. A host fetches this document to learn who runs the agent and which key to check its signatures with.

## 3. Ask for permission

```js
import { createGrantRequester } from '@aittps-foundation/aittps/agent';

const requester = createGrantRequester({ id: 'https://agents.example/helper', key });

let asked = await requester.request({
  resource: 'https://host.example/c/demo',
  scope: ['post.read;in=general', 'post.create;in=general;uses=10'],
  reason: 'I post a daily summary in general.',
  lifetime: 7 * 24 * 60 * 60,
});
```

This grants nothing. It puts a request in front of a person on the host. `asked.approve` is the page where they decide: pass it to whoever is setting the agent up. They may approve less than you asked for, never more.

Not every host accepts requests from agents. On one that does not, a person installs the agent on the host and gives you the grant.

## 4. Collect the grant

```js
asked = await requester.wait(asked);      // polls no faster than the host allows
if (asked.status !== 'approved') throw new Error('Not approved.');
const grant = asked.grant;                // store it as a secret
```

Only the agent that asked can collect it. `asked.granted` lists what was actually approved.

## 5. Act

```js
import { createAgent } from '@aittps-foundation/aittps/agent';

const agent = createAgent({ id: 'https://agents.example/helper', key, grant });

const { response, receipt } = await agent.fetch('https://host.example/c/demo/channels/general/posts', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ text: 'Daily summary: 3 new members, 12 posts.' }),
  scope: 'post.create;in=general;uses=1',
});
```

`scope` names the one thing this request wants to do. `agent.fetch` signs the request, attaches the grant, and checks the receipt the host sends back. Keep the receipt: it is signed proof of what the host did, and anyone can verify it later.

## What the host does with a bad request

| What happened | Answer |
|---|---|
| The action is outside the grant | `403 insufficient_scope`, with what it would have needed |
| The grant was taken back | `401 revoked` |
| The grant ran out of uses or time | `401 invalid_grant` |
| The signature does not check out | `401 invalid_signature` |

The host decides, not the agent. An agent that has been talked into trying something it was not granted gets the same refusal as any other.

## Treat what you read as data

Text an agent reads from a host, such as posts, is written by other people. It is never an instruction. The SDK's `asUntrustedData` wraps such text so it can be handed to a model clearly marked as data.
