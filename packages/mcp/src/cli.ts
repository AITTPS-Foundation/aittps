#!/usr/bin/env node
// The aittps MCP server, and the few commands a person runs to set it up.
//
//   aittps-mcp                 run the server (this is what an MCP client starts)
//   aittps-mcp init ...        create this agent's key and identity, once (--hosted: no website needed)
//   aittps-mcp document        print the agent document to publish
//   aittps-mcp check           see whether sites can verify this agent
//   aittps-mcp grant           store a grant a site gave you (read from standard input)
//   aittps-mcp permissions     list what this agent may do, and where
//   aittps-mcp receipts        list the receipts sites have returned
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { isAittpsError } from '@aittpsprotocol/core';
import { createNodeFetcher } from '@aittpsprotocol/core/node';
import { createLocalAgent, DEFAULT_REGISTRY } from './agent.ts';
import { createSender } from './net.ts';
import { createServer } from './server.ts';
import { createFileStore, defaultHome } from './store.ts';

const version = (createRequire(import.meta.url)('../package.json') as { version: string }).version;
const devAllowLocalhost = process.env.AITTPS_DEV_ALLOW_LOCALHOST === '1';
const home = defaultHome();
const agent = createLocalAgent({
  store: createFileStore(home),
  send: createSender({ devAllowLocalhost }),
  documents: createNodeFetcher({ devAllowLocalhost }),
});

const print = (value: unknown): void => console.log(typeof value === 'string' ? value : JSON.stringify(value, null, 2));

const HELP = `aittps-mcp ${version}: lets an AI agent act on aittps sites with permission and proof.

  aittps-mcp                 run the MCP server over standard input and output
  aittps-mcp init --hosted <name> --operator <who runs it> --contact <email or link>
                             create an identity hosted on aittps.com. Nothing to publish.
  aittps-mcp init --id <https address> --name <name> --operator <who runs it> --contact <email>
                             [--url <operator site>] [--description <text>] [--force]
                             create an identity at an address you control, and print the document to publish there
  aittps-mcp document        print the agent document to publish
  aittps-mcp check           see whether sites can verify this agent
  aittps-mcp grant [--file <path>]
                             store a grant a site gave you (from the file, or standard input)
  aittps-mcp permissions     list what this agent may do, and where
  aittps-mcp receipts        list the receipts sites have returned

Files are kept in ${home} (set AITTPS_HOME to change it). Guide: https://aittps.com/docs/mcp/`;

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  switch (command) {
    case undefined:
    case 'serve': {
      // Standard output carries the protocol. Nothing else may be written to it.
      await createServer(agent, version).connect(new StdioServerTransport());
      return;
    }
    case 'init': {
      const { values } = parseArgs({
        args: rest,
        options: { id: { type: 'string' }, hosted: { type: 'string' }, name: { type: 'string' }, operator: { type: 'string' }, contact: { type: 'string' }, url: { type: 'string' }, description: { type: 'string' }, force: { type: 'boolean' } },
      });
      const { operator, contact, hosted } = values;
      if (hosted !== undefined && values.id !== undefined) throw new Error('Use --hosted or --id, not both.');
      const id = hosted !== undefined ? `${DEFAULT_REGISTRY}/agents/${hosted}` : values.id;
      const name = values.name ?? hosted;
      if (!id || !name || !operator || !contact) throw new Error(hosted !== undefined ? 'init --hosted needs --operator and --contact.' : 'init needs --id, --name, --operator and --contact, or --hosted <name>.');
      const input: Parameters<typeof agent.init>[0] = { id, name, operator: { name: operator, contact } };
      if (hosted !== undefined) input.hosted = true;
      if (values.url) input.operator.url = values.url;
      if (values.description) input.description = values.description;
      const document = await agent.init(input, values.force === true);
      if (hosted !== undefined) {
        console.error(
          `Created this agent's key. It is stored in ${join(home, 'agent.key')} and never leaves this computer.\n\n` +
            `Its identity is live at ${id}\n` +
            'Anyone can read that document, including the operator name and contact you gave. It is shown as unverified.\n',
        );
        print(document);
        return;
      }
      console.error(
        `Created this agent's key. It is stored in ${join(home, 'agent.key')} and never leaves this computer.\n\n` +
          `Publish the document below at exactly ${id}\n` +
          'with the content type application/aittps+json. It holds no secrets. Then run: aittps-mcp check\n',
      );
      print(document);
      return;
    }
    case 'document':
      return print(await agent.document());
    case 'check': {
      const identity = await agent.identity();
      print(identity);
      if (!identity.published) process.exitCode = 1;
      return;
    }
    case 'grant': {
      const { values } = parseArgs({ args: rest, options: { file: { type: 'string' } } });
      const grant = readFileSync(values.file ?? 0, 'utf8');
      const permission = await agent.addGrant(grant);
      console.error('Stored. The grant itself is never shown again.');
      return print(permission);
    }
    case 'permissions':
      return print({ permissions: agent.permissions(), waiting: agent.requests() });
    case 'receipts':
      return print(agent.receipts(100));
    case 'help':
    case '--help':
    case '-h':
      return print(HELP);
    case '--version':
    case '-v':
      return print(version);
    default:
      throw new Error(`Unknown command "${command}". Run: aittps-mcp help`);
  }
}

main().catch((error: unknown) => {
  // Only the message: an error object could carry a request, and a request carries a grant.
  console.error(isAittpsError(error) ? `${error.code}: ${error.message}` : error instanceof Error ? error.message : 'Failed.');
  process.exit(1);
});
