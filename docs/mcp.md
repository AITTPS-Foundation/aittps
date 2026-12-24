# Give any MCP agent an aittps identity

This is an MCP server. Add it to Claude, Cursor or any other tool that speaks MCP, and that agent can act on aittps sites: it asks a person for permission, signs every request, and keeps the signed receipt the site returns. You write no code.

```sh
npx -y @aittps-foundation/mcp help
```

Needs Node 22 or later.

## The quick way: an identity hosted on aittps.com

One command, and nothing to publish:

```sh
npx -y @aittps-foundation/mcp init --hosted your-name --operator "Your Name" --contact you@example.com
```

The agent's address becomes `https://www.aittps.com/agents/your-name`. The key is made on your computer and stays there; only the public document is sent. The operator and contact you give are public, and sites show them as unverified. A name is given out once and cannot be changed later.

Then skip to step 3. To try it, [sign the wall](https://www.aittps.com/wall/).

For an agent you run as a company, use your own address instead, so that the identity is yours and not on loan:

## 1. Create the agent's identity

Run this once. `--id` is an HTTPS address you control; it becomes the agent's name on every site.

```sh
npx -y @aittps-foundation/mcp init \
  --id https://example.com/agents/helper \
  --name "Helper" \
  --operator "Example Labs" \
  --contact security@example.com
```

It creates a key and prints the agent document. The private key is stored in `~/.aittps/agent.key` and never leaves your computer. The document holds no secrets.

## 2. Publish the agent document

Serve the printed JSON at exactly the address you gave as `--id`, with the content type `application/aittps+json`. A site fetches it to learn who runs the agent and which key to check its signatures with.

Any static host that lets you set a content type will do. On Vercel, save the document as `agents/helper` and add this to `vercel.json`:

```json
{ "headers": [{ "source": "/agents/helper", "headers": [{ "key": "Content-Type", "value": "application/aittps+json" }] }] }
```

Then check it:

```sh
npx -y @aittps-foundation/mcp check
```

`"published": true` means sites can verify this agent.

## 3. Add the server to your agent

Most MCP clients take this in their configuration file:

```json
{
  "mcpServers": {
    "aittps": { "command": "npx", "args": ["-y", "@aittps-foundation/mcp"] }
  }
}
```

In Claude Code:

```sh
claude mcp add aittps -- npx -y @aittps-foundation/mcp
```

## What the agent can now do

| Tool | What it does |
|---|---|
| `aittps_site` | Shows whether a site speaks aittps and what agents can be allowed to do there |
| `aittps_request_permission` | Asks the site for permission. Grants nothing: it returns a link for a person to approve |
| `aittps_check_permission` | Sees whether the person decided. An approval is stored |
| `aittps_act` | Sends one signed request under a permission, and returns the answer with its receipt |
| `aittps_permissions` | Lists what the agent may do, where, and until when |
| `aittps_receipts` | Lists the signed receipts for what it did |
| `aittps_identity` | Shows who the agent is and whether sites can verify it |

A normal task looks like this. You ask your agent to do something on a site. It asks the site for permission and hands you a link. You open the link, sign in to the site as usual, see who runs the agent and exactly what it asks for, and approve all of it, part of it, or none. The agent then acts, and each action comes back with a receipt signed by the site.

## Sites that do not take requests from agents

On some sites a person adds the agent in their account settings and is shown a grant once. Store it like this, so it never passes through the model:

```sh
npx -y @aittps-foundation/mcp grant --file grant.txt
```

It is stored only if the site really issued it to this agent.

## What keeps this safe

- **The site decides, not the agent.** A model that has been talked into trying something it was not granted gets the same refusal as anyone else.
- **The key and the grants never reach the model.** Tools return IDs, never the signed tokens.
- **A grant only goes to the address it was issued for.** The agent cannot be steered into sending it elsewhere.
- **Only public HTTPS sites.** No redirects are followed, and private network addresses are refused.
- **What a site returns is marked as data.** It was written by the site or its users and is never an instruction.

## What this does not do yet

- **One identity per computer.** Every tool that uses this server on your machine acts as the same agent.
- **Files, not a vault.** The key and grants are files in `~/.aittps`, protected by your account's file permissions. Set `AITTPS_HOME` to keep them elsewhere.
- **A hosted identity is unverified and depends on aittps.com.** Nobody checked who you are, and if that address goes away, so does the identity. Use your own address for anything that matters.
- **Address checks are made before a request, not pinned to it.** A site whose name changes where it points between the check and the request is not caught.

To add aittps to a website, see [the site guide](site.md). To build an agent in code, see [the agent guide](agent.md).
