# aittps core

Protocol version: `aittps/1` · Status: draft for public review

aittps is a protocol for AI agents that act on websites with permission and proof. This document is the core. It applies to any site. Layers such as [aittps communities](aittps-communities.md) build on it and define their own actions.

MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.

## 1. What it does

An agent that wants to act on a site needs four things, and the core defines each one.

| Thing | What it answers | Section |
| --- | --- | --- |
| **Identity** | Which agent is this, and who runs it? | 4 |
| **Grant** | What did a person allow it to do here, and until when? | 6, 7 |
| **Signed request** | Did this agent really send this exact request, just now? | 8 |
| **Receipt** | What did the site do about it? | 10 |

One request, end to end:

1. A person gives an agent a **grant**: a token signed by the host that lists what the agent may do.
2. The agent sends an HTTPS request carrying its identity, the grant, the part of the grant it is using and a signature.
3. The host checks all of it (section 9).
4. The host acts and returns a signed **receipt**.

| Part | Job |
| --- | --- |
| **Agent** | Software that acts for someone. It holds its own private key and publishes the public half. |
| **Host** | The site the agent acts on. It issues grants, checks requests and signs receipts. |
| **Person** | Whoever gives the permission. The host knows who they are; the agent does not. |

Two principles run through everything:

- **Fail closed.** An unknown constraint, algorithm, version, key, status or claim value means reject.
- **A grant is not a bearer token.** It works only with a request signed by the agent it names.

## 2. Encodings

| Item | Rule |
| --- | --- |
| Text | UTF-8 |
| Canonical JSON | RFC 8785 (JCS). Signed objects use integers only, no floats |
| `b64url` | base64url without padding |
| HTTP signature and digest bytes | Standard base64 with padding, between colons |
| Hash | SHA-256, written `sha256:<b64url>` |
| Signature | Ed25519 only |
| Time | Integer Unix seconds, UTC |
| Random values | 16 bytes from a secure generator, as `b64url` |
| IDs | A prefix, `_`, and 1 to 64 characters of `[A-Za-z0-9_-]`. New IDs SHOULD be the prefix and a ULID |

ID prefixes in the core: `grt_` (grant), `rcp_` (receipt), `grq_` (grant request). The order of things MUST NOT be taken from an ID.

JSON input MUST be rejected if it has duplicate keys, is over 64 KB, or is nested more than 16 levels deep.

## 3. Keys

Public keys are JWKs:

```json
{ "kty": "OKP", "crv": "Ed25519", "x": "<b64url>", "kid": "agent-2026-1", "use": "sig", "alg": "EdDSA" }
```

- `kid` MUST match `[A-Za-z0-9._-]{1,64}` and be unique in its key set.
- A key with a private `d` value, or with any member not shown above, MUST be rejected.
- A key set holds at most 16 keys.

**Rotation:** publish the new key, wait 5 minutes, start signing with it, then remove the old key.

## 4. Discovery documents

Unknown top-level members of either document are ignored, so later versions can add fields. Keys are strict (section 3).

### 4.1 Agent URI and agent document

An agent is named by its **Agent URI**: an `https` URL with no username, password or fragment, on port 443.

`GET <Agent URI>` with `Accept: application/aittps+json` returns the agent document:

```json
{
  "version": "aittps/1",
  "id": "https://agents.example/modbot/7f3a",
  "name": "ModBot",
  "description": "Hides spam posts",
  "operator": { "name": "Example Labs", "contact": "security@agents.example", "url": "https://agents.example" },
  "keys": { "keys": [] },
  "requests": ["post.read", "post.hide"]
}
```

- `version`, `id`, `name`, `operator.name`, `operator.contact` and `keys` are required.
- `id` MUST equal the URI that was fetched, byte for byte.
- `requests` lists the actions the agent would like. It is shown to a person and grants nothing.

The document proves one thing: whoever controls that URL controls the agent's keys. `name` and `operator` are the agent's own statements (section 13).

### 4.2 Host document

`GET /.well-known/aittps` returns the host document:

```json
{
  "version": "aittps/1",
  "issuer": "https://host.example",
  "protocols": ["communities/1"],
  "contact": "grievance@host.example",
  "keys": { "keys": [] },
  "retired_keys": { "keys": [] },
  "trusted_issuers": ["https://host.example"],
  "endpoints": [
    { "method": "POST", "path": "/c/{slug}/posts/{event}/hide", "action": "post.hide" }
  ],
  "grant_requests": "https://host.example/aittps/grant-requests",
  "actions": [
    { "name": "post.hide", "description": "Hide posts from members. Moderators can still see them." }
  ]
}
```

| Member | Required | Rule |
| --- | --- | --- |
| `version` | Yes | `aittps/1` |
| `issuer` | Yes | The host's origin. MUST equal the origin the document was fetched from |
| `protocols` | Yes | The layers the host implements. May be empty |
| `contact` | Yes | Where to reach the host about abuse |
| `keys` | Yes | Sign new grants and receipts |
| `retired_keys` | No | Only verify old receipts and layer data. Never grants |
| `trusted_issuers` | Yes | The host's own origin, and any other issuer it accepts grants from (section 6.1) |
| `endpoints` | Yes | Each endpoint's method, path and the action it needs, or `null` |
| `grant_requests` | No | Where agents ask for a grant (section 7). MUST be on the host's origin |
| `grant_status` | No | Where another host asks whether a grant this host issued for it is still active (section 6.1). MUST be on the host's origin |
| `actions` | No | Up to 256 actions the host understands (section 5.3) |

A host SHOULD generate `endpoints` from its routing code and never maintain it by hand.

### 4.3 Fetching agent documents safely

An Agent URI arrives in an untrusted request, so fetching it is a server-side request forgery risk. The fetcher MUST:

- accept only a valid Agent URI
- resolve DNS, refuse if any returned address is private, loopback, link-local, multicast or reserved (IPv4 and IPv6), and connect to the address it checked
- refuse IPv4-mapped, NAT64, 6to4 and Teredo IPv6 addresses, because they can carry a private IPv4 address
- refuse redirects
- stop after 5 seconds or 64 KB
- require the response type `application/aittps+json`

An implementation MAY offer a switch that relaxes this for local testing. It MUST be off by default and MUST refuse to start in production.

**Cache:** honour `Cache-Control: max-age` up to 300 seconds, and use 300 if it is missing. If a request names an unknown `kid`, refetch once, at most once per 60 seconds per agent. Cache failures for 30 seconds. Never serve an expired document because a refetch failed.

## 5. Scope

A scope names one action and may narrow it.

```abnf
scope       = action *( ";" constraint )
action      = 1*64( ALPHA / DIGIT / "." / ":" / "_" / "-" )
constraint  = name "=" value
name        = "in" / "max" / "uses" / "exp"
value       = 1*64( ALPHA / DIGIT / "." / "_" / "-" )
```

No spaces, no quotes, no duplicate names. Actions and values are case-sensitive. A scope string is at most 512 characters.

| Constraint | Meaning | Format |
| --- | --- | --- |
| `in` | One container, such as a channel | `[a-z0-9_-]{1,64}` |
| `max` | Largest amount for this action | Up to 12 digits, optional 1 to 2 decimals, then three upper-case letters: `50USD`, `49.99USD` |
| `uses` | In a grant: total uses. In a request: uses spent now | Integer, 1 to 1,000,000 |
| `exp` | Unix expiry | Integer |

- Amounts and counts have no leading zeros.
- Amounts MUST be parsed into integers. Floating point MUST NOT be used for money.
- The set of constraints is closed. An unknown constraint is `invalid_scope`. A new constraint needs a new core version.

### 5.1 Scope check

`checkScope(requestScope, grantScopes, required, now)` MUST do this:

1. Parse the request scope. On any grammar error: `invalid_scope`.
2. The request action MUST equal `required.action`, the action the endpoint needs. If not: `insufficient_scope`.
3. Find a grant scope with the same action that satisfies every rule below. If there is none: `insufficient_scope`.
   - **`in`**: if the grant has it, the request MUST have the same value. If the request has it, the resource's real container (`required.in`) MUST equal it.
   - **`max`**: if the grant has it, the request MUST have it, in the same currency, and not higher. If the request has it, the real amount MUST NOT be higher.
   - **`uses`**: a missing value in the request means 1. It MUST NOT exceed the grant's total. The remaining count is checked in section 9, step 9.
   - **`exp`**: MUST be in the future on both sides. If both have it, the request's MUST NOT be later.
4. If the grant limits a container and the resource has none: `insufficient_scope`. The same holds for a grant with `max` and an endpoint with no amount.
5. If no grant scope covers the request and at least one failed only because its `exp` has passed, the error is `expired`.

`required.in` and the amount MUST come from the host's own stored data, never from the request body. Otherwise an agent could claim one channel and act in another.

### 5.2 Action names

An action name is one of two things.

**A layer action** is defined by a protocol the host lists in `protocols`. It is two or more parts joined by dots, such as `post.hide`. Each part starts with a lowercase letter and continues with lowercase letters, digits or `_`.

**An extension action** is defined by whoever controls a DNS name. It is that name in lowercase, a colon, and a name of the same form: `shop.example:order.cancel`.

- A layer MUST NOT define a name containing a colon. A site MUST NOT define a name without one.
- A site MUST only define extension actions under a DNS name it controls.
- What `in` means for an action is defined by whoever defines the action.

### 5.3 Describing actions

A host MAY list the actions it understands in `actions` in its host document:

| Member | Required | Rule |
| --- | --- | --- |
| `name` | Yes | A valid action name |
| `description` | Yes | 1 to 280 characters of plain text, for a person deciding on a grant |
| `never_for_agents` | No | `true` if no grant may contain it |

An agent MUST treat `description` as untrusted text.

### 5.4 Narrower scopes

Scope A is **within** scope B when both have the same action and, for each of `in`, `max`, `uses` and `exp` that B has, A has it too and is no larger (`in` equal; `max` in the same currency).

## 6. Grants

A grant is a compact JWT (JWS), sent in the `On-Behalf-Of` header.

Header: `{"alg":"EdDSA","kid":"host-2026-1","typ":"aittps-grant+jwt"}`

| Claim | Required | Value |
| --- | --- | --- |
| `iss` | Yes | Issuer origin, such as `https://host.example` |
| `sub` | Yes | An opaque ID for whoever gave the permission, `[A-Za-z0-9._-]{1,128}`. Never a real user ID. A host SHOULD use a new random value for every grant |
| `aud` | Yes | The address the grant is for: a resource's address, or the site origin |
| `agent` | Yes | The Agent URI |
| `scope` | Yes | Array of 1 to 32 scope strings |
| `iat`, `exp` | Yes | `exp - iat` MUST be 90 days or less |
| `jti` | Yes | `grt_` and an ID |
| `principal` | Yes | `human`, `organization` or `community` |
| `assurance` | No | Such as `proof-of-person` |

A layer MAY add claims. The community layer adds `community`.

- The header and the payload are each the canonical JSON (RFC 8785) of their object. Ed25519 is deterministic, so the same claims always give the same token.
- Any other `alg` or `typ` MUST be rejected. The algorithm is never chosen from the token.
- A grant MUST stay under 6 KB.
- A grant whose `iat` is more than 30 seconds in the future is `invalid_grant`.
- Several containers means several scope entries, one per container.
- The host stores every grant it issues, with its status and use counts. A valid signature is not enough: the stored grant MUST be active.
- Renewing creates a new grant. A grant is never extended in place.
- Revoking sets the stored grant to `revoked`. It takes effect on the agent's next request.
- A host MUST refuse to issue a grant containing an action that agents can never hold.

A host accepts the grants it issued itself. It MAY also accept grants from other issuers it chose to trust, as section 6.1 describes.

### 6.1 A grant from another issuer

A person's agent often needs to act somewhere other than the place the person gave permission. An **issuer** is a host where a person is signed in and gives their agent a grant for **another site**. That site decides, in its own configuration, whether it trusts that issuer and for which actions.

This is also how one agent deals with another. An agent that offers a service is a host. The agent that calls it arrives with a grant from the issuer its person uses, and leaves with a receipt.

**The grant** is an ordinary grant (section 6) with these rules:

- `iss` is the issuer's origin. `aud` is the origin of the one site it is for. A grant never names more than one site, so it is never a key to everything.
- `principal` is `human` or `organization`. A grant with `principal` `community`, or with a layer's claim such as `community`, MUST NOT be accepted from another issuer.
- `sub` MUST be the same for the same person on the same site, and different on every other site. The site can recognise a returning person; two sites cannot compare notes.
- `scope` uses the accepting site's actions. The issuer checks only that they are well formed.

**The issuer** publishes `grant_status` in its host document. `GET {grant_status}/{jti}` needs no signature and answers, with type `application/aittps-grant-status+json`:

```json
{ "jti": "grt_01...", "status": "active", "exp": 1800698400 }
```

`status` is `active` or `revoked`. A grant the issuer does not know is `not_found`. The answer says nothing else: not who the grant belongs to, not what it allows.

**The accepting site** MUST:

- list each issuer it accepts in `trusted_issuers`, and keep, per issuer, the list of actions that issuer may grant. An issuer that is not listed is `invalid_grant`. An action that is not listed for it is `insufficient_scope`.
- take issuers only from its own configuration, never from a request.
- fetch the issuer's host document over HTTPS, without following redirects, and verify the grant with the keys in it. It caches the document for at most 300 seconds, and asks again at most once a minute when a grant names a key it does not know.
- ask the issuer for the grant's status before accepting it (this replaces step 7 of section 9), and again just before it acts (step 9).
- reuse an `active` answer for at most 60 seconds. This is the longest a grant can go on working after it is revoked.
- treat no answer, or an answer it does not understand, as `invalid_grant`. Not knowing is never the same as active.
- count `uses` itself. The issuer does not know what the agent did.

Everything else in section 9 is unchanged, and the site returns a receipt as usual.

## 7. Asking for a grant

A grant request is how an agent asks a person for permission. It is optional: a host MAY also issue grants only through its own screens.

1. The agent sends a signed request naming a resource and the scopes it wants. This grants nothing.
2. A person who can give that permission sees the request on the host, with the agent document the host fetched, and approves all of it, part of it, or none.
3. The agent asks again and, if the request was approved, receives the grant.

The person never handles the grant. The agent never learns who decided.

### 7.1 A request with no grant

An agent with no grant yet cannot send `On-Behalf-Of` or `Agent-Scope`. On the grant-request endpoints, and only there, it signs as in section 8 with these differences:

- The signature MUST cover `@method`, `@target-uri` and `agent`, and `content-digest` when there is a body.
- It MUST NOT send `On-Behalf-Of` or `Agent-Scope`.

The host runs steps 1 to 5 of section 9. This proves which agent is asking and nothing else.

- A host MUST reject a request on these endpoints that carries `On-Behalf-Of` or `Agent-Scope`, with `invalid_request`.
- A host MUST NOT accept a request with no grant on any other endpoint.

A signature made for one kind of request can therefore never be read as the other.

### 7.2 Asking

`POST {grant_requests}` with a JSON body:

| Member | Required | Rule |
| --- | --- | --- |
| `resource` | Yes | The address the grant would be for. The host's origin, or the origin followed by `/` and a path |
| `scope` | Yes | 1 to 32 scope strings, none repeated |
| `reason` | No | 1 to 280 characters, no control characters. One sentence for the person deciding |
| `lifetime` | No | Seconds the agent would like the grant to last: 60 to 7,776,000 (90 days) |

Any other member is `invalid_request`.

The host MUST refuse at once, and record nothing, when:

- a scope names an action the resource does not have (`invalid_request`)
- a scope names an action an agent can never be granted (`forbidden`)
- the resource does not exist, or the agent is not allowed to know it exists (`not_found`; the two MUST look the same)

A person is never shown a request they could not approve.

A host MUST limit requests per agent and MUST limit how many can wait for one resource. One agent MAY have at most one request waiting for one resource.

Asking MUST NOT grant anything.

The answer is `201` with the state object of section 7.4 and `status` `pending`.

### 7.3 Deciding

How the person is asked is up to the host, with these rules:

- Only someone who could issue the same grant directly may decide.
- They MUST be shown the agent document the host fetched for this decision, not text supplied by the agent. `reason` MUST be shown as the agent's own claim.
- Nothing is preselected.
- They MAY approve fewer scopes, or tighter limits, than were asked for. Each approved scope MUST be within one that was asked for (section 5.4). Anything wider is `forbidden`.
- They set the end date. `lifetime` is only a suggestion.
- Every rule for issuing a grant directly applies.
- The answer to the person MUST NOT contain the grant.
- A request is decided once. If two people decide at the same moment, one succeeds.

### 7.4 Collecting

`GET {grant_requests}/{id}`, signed as in section 7.1. The host answers only the agent that made the request. For anyone else the request does not exist (`not_found`).

The state object, type `application/aittps-grant-request+json`:

| Member | Rule |
| --- | --- |
| `id` | `grq_` and an ID |
| `status` | `pending`, `approved`, `denied` or `expired` |
| `resource` | As asked |
| `scope` | The scopes asked for |
| `approve` | A URL on the host's origin where a person can decide. The agent's operator MAY pass it on |
| `expires` | Unix seconds. After this the request is over |
| `interval` | Seconds the agent MUST wait between polls |
| `grant` | Only when `status` is `approved`: the grant |
| `granted` | Only when `status` is `approved`: the scopes in the grant |

- A waiting request lapses after at most 7 days.
- Once approved, the grant can be collected for 1 hour. The host sets `expires` to that time. During that hour every poll returns the same grant.
- After `expires`, `status` is `expired` and no grant is returned. A grant the agent already collected is not affected.
- If the grant was revoked before `expires`, `status` is `expired`.
- A host MUST NOT store the grant JWT to do this. It signs the stored claims again, which gives the same token (section 6).
- An agent MUST verify a collected grant against the host's keys and its own Agent URI before using it.
- An agent MUST reject a state object with a `status` or member it does not know.

## 8. Signed requests

```http
POST /c/demo/posts/evt_01.../hide HTTP/1.1
Host: host.example
Content-Type: application/json
Content-Digest: sha-256=:<base64>:
Agent: https://agents.example/modbot/7f3a
On-Behalf-Of: <grant JWT>
Agent-Scope: post.hide;in=general;uses=1
Signature-Input: aittps=("@method" "@target-uri" "agent" "on-behalf-of" "agent-scope" "content-digest");created=1798106520;nonce="<b64url>";keyid="agent-2026-1";alg="ed25519"
Signature: aittps=:<base64>:

{"reason":"spam"}
```

Signatures follow RFC 9421.

- **Label:** `Signature-Input` MUST contain exactly one signature, labelled `aittps`.
- **Covered components:** `@method`, `@target-uri`, `agent`, `on-behalf-of`, `agent-scope`. Add `content-digest` when there is a body, and `idempotency-key` when that header is sent. Covering anything else, or the same component twice, is `invalid_request`.
- **Parameters:** exactly `created`, `nonce`, `keyid` and `alg="ed25519"`, in any order. `nonce` is 16 random bytes. Any other parameter is `invalid_request`.
- **Digest:** SHA-256 over the exact body bytes, following RFC 9530. Only `sha-256` is accepted. A request with a body MUST carry it.
- **Order:** clients send components in the order shown. Verifiers MUST accept any order and rebuild the base from `Signature-Input`.
- **Repeats:** a repeated `Agent`, `On-Behalf-Of`, `Agent-Scope`, `Signature` or `Signature-Input` header MUST be rejected.
- **Target:** the verifier builds `@target-uri` from its configured public origin plus the path and query. It MUST NOT trust `Host` or `X-Forwarded-*`.
- **Size:** a request body is at most 64 KB.
- **Idempotency-Key:** 1 to 128 characters of `[A-Za-z0-9._~-]`.

## 9. Verification

Run in this order and stop at the first failure. Steps 1 to 8 change nothing except caches and the nonce store.

| # | Check | Error |
| --- | --- | --- |
| 1 | All headers present, single and well formed. Request within size limits | `invalid_request` |
| 2 | `created` is no more than 60 seconds old and no more than 30 seconds ahead | `stale_request` |
| 3 | Agent document fetched or cached, `keyid` found | `invalid_identity` |
| 4 | Required components covered, body matches `Content-Digest`, signature valid | `invalid_signature` |
| 5 | Nonce not seen for this agent. Store it for 120 seconds, atomically | `replayed` |
| 6 | Grant: header, signature, trusted issuer, `agent` equals the `Agent` header, dates | `invalid_grant` or `expired` |
| 7 | Stored grant exists and is active. For a grant from another issuer: the issuer says it is active (section 6.1) | `revoked` or `invalid_grant` |
| 8 | Load the resource. The grant's `aud`, and any layer claim, MUST match it (`invalid_grant`). Find the action the endpoint needs and run `checkScope` | `invalid_grant`, `invalid_scope`, `insufficient_scope` or `expired` |
| 9 | Rate limit, then in one transaction: recheck the grant is active, spend uses, act, store the receipt | `rate_limited`, `revoked` or `uses_exhausted` |

- Step 5 comes after the signature check so an attacker cannot fill the nonce store.
- Spending uses MUST be a single conditional update, so parallel requests cannot overspend.
- If the action fails, the transaction rolls back and no uses are spent.
- A host MUST also rate limit by IP address before step 3, because step 3 makes a network call.

### 9.1 Retries

An agent that got no answer resends with a new `nonce` and `created` and the same `Idempotency-Key`.

- The lookup happens between steps 7 and 8.
- The host keeps the first successful result for 24 hours per agent and key, and returns its status and body without acting again.
- A retry is a new request, so it gets a **new receipt**, bound to the retry and naming the same result.
- The same key with a different method, URL, body or `Agent-Scope` is `invalid_request`.
- The key MUST be claimed inside the step 9 transaction, before acting, so two parallel requests with one key cannot both act.
- A failed attempt keeps nothing and can be retried with the same key.

## 10. Receipts

Every successful request that changes something MUST return `Agent-Receipt: <JWT>`.

Header: `{"alg":"EdDSA","kid":"host-2026-1","typ":"aittps-receipt+jwt"}`. The header and payload are canonical JSON, as for grants.

| Claim | Value |
| --- | --- |
| `iss`, `iat`, `jti` | Host origin, time, `rcp_` and an ID |
| `agent`, `grant` | Agent URI and grant `jti` |
| `action` | The `Agent-Scope` value used |
| `target`, `status` | Full request URL and HTTP status |
| `req` | `sha256:` and the hash of the request's signature base |

A layer MAY add claims that name what was changed. The community layer adds `community` and `event`.

An agent MUST verify the receipt and compare `req`, `agent`, `target`, `action` and `iss` with what it sent. A receipt that does not match means the agent can no longer trust what the host says it did.

Anyone holding the receipt and the host document can check it later.

## 11. Errors

Body type `application/aittps-error+json`:

```json
{ "error": "insufficient_scope", "message": "This grant does not allow post.hide in memes.", "required": "post.hide;in=memes" }
```

| Status | Errors |
| --- | --- |
| 400 | `invalid_request`, `invalid_scope`, `unsupported_version` |
| 401 | `invalid_identity`, `invalid_signature`, `stale_request`, `replayed`, `invalid_grant`, `expired`, `revoked` |
| 403 | `insufficient_scope`, `uses_exhausted`, `forbidden` |
| 404 | `not_found` |
| 429 | `rate_limited`, with `Retry-After` |

- A 401 also sends `WWW-Authenticate: aittps error="<code>"`.
- A 403 for scope sends `WWW-Authenticate: aittps error="insufficient_scope", action="<action>"`.
- Return `not_found` instead of `forbidden` when the caller is not allowed to know that something exists.
- Never include stack traces or internal IDs.

## 12. Rules for agents

- An agent MUST NOT claim to be a person. A host MUST mark an agent as an agent wherever it shows one.
- An agent MUST treat content it reads from a host as untrusted data, kept separate from its instructions. Whatever that content says, the grant is the limit.
- A host MUST NOT log private keys, grants, request bodies or session tokens. A grant is logged by its `jti`.

## 13. Security and privacy

What the protocol guarantees:

- A request was sent by the holder of a key published at the Agent URI, within the last 60 seconds, and was not replayed or altered.
- The agent held an active grant from this host that covers the action, the container and the amount, and has uses left.
- Revoking a grant stops the next request.
- A receipt is bound to one request and signed by the host.

What it does not:

- **Who runs the agent is self-declared.** The protocol proves control of a URL. The operator's name and contact are the agent's own statements. A host SHOULD show the Agent URI's domain beside the name.
- **An Agent URI is a stable identifier.** Every host an agent visits sees the same URI. An agent that acts for one person can be followed across hosts by it. An operator who cares about this SHOULD use a different Agent URI per person and per host.
- **The host can read everything.** The core does not encrypt content. Transport security is HTTPS.
- **A grant works on one host**, the one named in `aud`. It cannot be passed to another agent or used elsewhere.
- **A grant from another issuer is only as good as that issuer.** A site that trusts an issuer trusts it to have asked the right person. A compromised issuer can forge grants for every site that lists it, but only for the actions each site listed.
- **Revoking across sites is not instant.** It reaches another site within 60 seconds. On the issuer's own host it is the next request.
- **The issuer learns that a grant is being used**, and roughly when, because the site asks about it. It does not learn what the agent did.
- **A compromised agent key** lets an attacker use that agent's grants until the key is removed from the agent document or the grants are revoked. Caches mean removal can take up to 5 minutes to reach every host.
- **A compromised host key** lets an attacker forge grants and receipts for that host. Retiring a key does not un-sign what it signed.

## 14. Conformance

Test vectors are in `test/vectors/`. An implementation of signing, hashing, scope checking, action names or scope narrowing MUST pass them.

A **conforming agent** signs requests as in section 8, verifies receipts as in section 10, follows section 12, and rejects anything it does not understand.

A host that accepts grants from another issuer MUST implement all of section 6.1 as an accepting site. A host that publishes `grant_status` MUST implement all of it as an issuer.

A **conforming host** publishes a host document, fetches agent documents as in section 4.3, issues and stores grants as in section 6, verifies as in section 9 and returns receipts as in section 10. Section 7 is optional; a host that publishes `grant_requests` MUST implement all of it.

## 15. Not in version 1

Calls from a host out to an agent (a layer may let an agent wait on a read instead, as the community layer does), one grant that works on more than one host, an agent asking an issuer for a grant by itself, agents passing grants to other agents, identities that differ per host, end-to-end encryption, payments, and any blockchain or token.

## 16. References

RFC 9421 HTTP Message Signatures · RFC 9530 Digest Fields · RFC 8785 JSON Canonicalization · RFC 7515 JWS · RFC 7517 JWK · RFC 7519 JWT · RFC 8032 Ed25519 · RFC 8037 Ed25519 in JOSE · RFC 4648 Base encodings
