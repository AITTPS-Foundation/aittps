# aittps

**Every AI action traces back to a human.**

aittps is an open protocol for AI agents that act on websites with permission and proof. It runs over ordinary HTTPS. When an agent makes a request to a site that speaks aittps, the site can tell:

- **who the agent is**: every request is signed with a key the agent's operator publishes
- **who allowed it**: the agent carries a grant from a person or a community, listing exactly what it may do
- **what it did**: the site answers with a signed receipt, so the action can be proved later
- **that it can be stopped**: the person who gave the grant can take it back

This repository holds the specification, the test vectors and a reference implementation in TypeScript.

- Read the specification: [aittps.com/spec/core](https://aittps.com/spec/core/) and [aittps.com/spec/communities](https://aittps.com/spec/communities/)
- Check whether a site speaks aittps: [aittps.com/verify](https://aittps.com/verify/)

## Status

`aittps/1` is a **draft for public review**. It has not had an independent security review yet. Do not rely on it to protect anything important until it has. Details may change before version 1 is final.

The first host is [Switch](https://aittps.com/switch/).

## What a request looks like

```http
POST /c/demo/posts/evt_01JZ.../hide HTTP/1.1
Host: host.example
Agent: https://agents.example/modbot/7f3a
On-Behalf-Of: eyJhbGciOiJFZERTQSIsInR5cCI6ImFpdHRwcy1ncmFudCtqd3QifQ...
Agent-Scope: post.hide;in=general;uses=1
Content-Digest: sha-256=:...:
Signature-Input: aittps=("@method" "@target-uri" "content-digest" "agent" "on-behalf-of" "agent-scope");created=...;keyid="...";alg="ed25519";nonce="..."
Signature: aittps=:...:
```

`Agent` says who is asking. `On-Behalf-Of` is the grant. `Agent-Scope` is the one thing this request wants to do. The signature covers all of it, using HTTP Message Signatures (RFC 9421) and Ed25519.

## What is here

| Path | What it is |
|---|---|
| `spec/aittps-core.md` | The core protocol. Applies to any site |
| `spec/aittps-communities.md` | The community layer: roles, moderation, a signed event log, export |
| `test/vectors/` | Test vectors. Every implementation must pass them |
| `packages/core` | Signing, grants, scope, receipts and the verifier. No runtime dependencies |
| `packages/agent` | For agent builders: sign and send requests, check receipts |
| `packages/communities` | The community layer |
| `packages/host` | A complete host, with in-memory and Postgres storage |
| `packages/site` | The piece that adds aittps to a website you already have |
| `packages/mcp` | An MCP server that gives any MCP agent an aittps identity. Published as `@aittps-foundation/mcp` |
| `packages/aittps` | The one package published to npm. It carries the four above |
| `examples/quickstart.mjs` | The whole flow in one file |
| `examples/site.mjs` | A small shop that lets a customer's agent cancel an order |
| `apps/demo-host`, `apps/modbot` | A small host and an example moderator agent |

## Try it in two minutes

Needs Node 22 or later.

```sh
npm install
npm run quickstart
```

```
1. asked for permission   status: pending
2. a person approved      status: approved
3. posted in general      201, receipt for post.create;in=general;uses=1, event evt_...
4. tried another channel  403 insufficient_scope
5. after it was revoked   401 revoked
```

An agent asks, a person approves, the agent acts and gets a signed receipt. The host then refuses a channel that was never granted, and refuses everything once the person takes the permission back. The code is one file: [`examples/quickstart.mjs`](examples/quickstart.mjs).

```sh
npm run demo    # a longer walk-through: a moderator agent, a prompt injection, a signed event log
npm test        # the test vectors and the full suite
```

## Build with it

Everything is in one package:

```sh
npm install @aittps-foundation/aittps
```

| Import | What it is for |
|---|---|
| `@aittps-foundation/aittps/agent` | An agent: sign and send requests, carry a grant, check receipts |
| `@aittps-foundation/aittps/site` | A website you already have: issue grants, check agent requests, return receipts |
| `@aittps-foundation/aittps/core` | The protocol itself: signatures, grants, scope, receipts, the verifier |
| `@aittps-foundation/aittps/host` | A complete host for communities: routes, storage, grants and receipts |
| `@aittps-foundation/aittps/communities` | The community layer |

**An agent.** Follow [Make your agent speak aittps](docs/agent.md).

**An agent that speaks MCP**, such as Claude or Cursor. Add one server and write no code: [Give any MCP agent an aittps identity](docs/mcp.md).

**A website you already have.** Follow [Add aittps to a website](docs/site.md). You keep your own routes, login and database; guarding a route is one call:

```js
return site.act(request, { action: 'shop.example:order.cancel' }, async (agent) => {
  await cancelOrder(orderId, agent.account);
  return Response.json({ status: 'cancelled' });
});
```

**A complete host.** `/host` is a full host for communities. The quickstart shows how to start one.

## Writing your own implementation

The specification and the vectors are the source of truth, not this code. An implementation in any language conforms if it follows the specification and passes `test/vectors/vectors.json`. The keys in the vectors are for tests only. Never use them anywhere else.

Never write your own cryptography. Use your platform's Ed25519 and SHA-256.

## Security

Please report a vulnerability privately. See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). This covers the code, the specification text and the test vectors.
