// Builds what is published to npm into build/aittps/ and build/mcp/, ready for `npm publish`.
//
//   node scripts/build-packages.mjs
//
// Inside this repository the code is four workspaces that run straight from TypeScript source.
// What is published is one package, @aittps-foundation/aittps, as plain JavaScript with type
// declarations. Each workspace becomes a subpath of it: /core, /agent, /site, /host, /communities.
// The MCP server is a second package, @aittps-foundation/mcp, so that only people who want it
// install what it needs.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PARTS = ['core', 'agent', 'communities', 'host', 'site'];
const own = JSON.parse(readFileSync(join(root, 'packages', 'aittps', 'package.json'), 'utf8'));
const out = join(root, 'build', 'aittps');
const mcp = JSON.parse(readFileSync(join(root, 'packages', 'mcp', 'package.json'), 'utf8'));
const mcpOut = join(root, 'build', 'mcp');

rmSync(join(root, '.build'), { recursive: true, force: true });
rmSync(join(root, 'build'), { recursive: true, force: true });
execFileSync(process.execPath, [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(root, 'tsconfig.build.json')], { stdio: 'inherit' });

for (const part of PARTS) cpSync(join(root, '.build', part, 'src'), join(out, 'dist', part), { recursive: true });
cpSync(join(root, '.build', 'mcp', 'src'), join(mcpOut, 'dist'), { recursive: true });
rmSync(join(root, '.build'), { recursive: true, force: true });

// Inside the one package, a part reaches another part through the package's own name. The MCP
// server reaches them the same way, as an ordinary dependency.
for (const dist of [join(out, 'dist'), join(mcpOut, 'dist')]) (function rewrite(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) rewrite(p);
    else writeFileSync(p, readFileSync(p, 'utf8').replaceAll("'@aittpsprotocol/", `'${own.name}/`).replaceAll('"@aittpsprotocol/', `"${own.name}/`));
  }
})(dist);

const entry = (file) => ({ types: `./dist/${file}.d.ts`, default: `./dist/${file}.js` });
const pkg = {
  name: own.name,
  version: own.version,
  description: own.description,
  license: 'Apache-2.0',
  homepage: 'https://aittps.com',
  repository: { type: 'git', url: 'git+https://github.com/AITTPS-Foundation/aittps.git' },
  bugs: { url: 'https://github.com/AITTPS-Foundation/aittps/issues' },
  keywords: ['aittps', 'ai-agents', 'agents', 'http-message-signatures', 'authorization', 'protocol'],
  type: 'module',
  engines: { node: '>=22' },
  sideEffects: false,
  exports: {
    '.': entry('core/index'),
    './core': entry('core/index'),
    './core/node': entry('core/node/fetcher'),
    './agent': entry('agent/index'),
    './communities': entry('communities/index'),
    './host': entry('host/index'),
    './host/node': entry('host/node'),
    './host/postgres': entry('host/postgres'),
    './site': entry('site/index'),
    './site/node': entry('site/node'),
  },
  files: ['dist', 'README.md', 'LICENSE', 'NOTICE'],
  peerDependencies: { pg: '>=8' },
  peerDependenciesMeta: { pg: { optional: true } },
  publishConfig: { access: 'public' },
};
for (const target of Object.values(pkg.exports)) {
  for (const file of Object.values(target)) if (!existsSync(join(out, file))) throw new Error(`The build has no ${file}.`);
}
// What the published package offers must be what the workspace offers.
const offered = Object.keys(own.exports).sort().join(' ');
if (offered !== Object.keys(pkg.exports).sort().join(' ')) throw new Error('The published exports and packages/aittps/package.json differ.');

mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
for (const name of ['LICENSE', 'NOTICE']) {
  const from = [name, join('public', name)].map((p) => join(root, p)).find(existsSync);
  if (from) cpSync(from, join(out, name));
}
writeFileSync(
  join(out, 'README.md'),
  `# aittps

**Every AI action traces back to a human.**

aittps is an open protocol for AI agents that act on websites with permission and proof. It runs over ordinary HTTPS. A site that speaks aittps can tell who an agent is, who allowed it and what it may do, and answers with a signed receipt of what it did.

\`\`\`sh
npm install ${own.name}
\`\`\`

Needs Node 22 or later.

| Import | What it is for |
|---|---|
| \`${own.name}/agent\` | An agent: sign and send requests, carry a grant, check receipts |
| \`${own.name}/site\` | A website you already have: issue grants, check agent requests, return receipts |
| \`${own.name}/core\` | The protocol itself: signatures, grants, scope, receipts, the verifier. Also the main entry |
| \`${own.name}/host\` | A complete host: HTTP routes, with in-memory and Postgres storage |
| \`${own.name}/communities\` | The community layer: roles, moderation, a signed event log, export |

## An agent, in short

\`\`\`js
import { generateSigningKey } from '${own.name}/core';
import { createAgent, createGrantRequester } from '${own.name}/agent';

const { key } = await generateSigningKey('helper-2026-1');
const id = 'https://agents.example/helper';      // where the agent document is served

// Ask for permission. A person on the host decides.
const requester = createGrantRequester({ id, key });
let asked = await requester.request({
  resource: 'https://host.example/c/demo',
  scope: ['post.create;in=general;uses=10'],
  reason: 'I post a daily summary in general.',
});
asked = await requester.wait(asked);

// Act. The request is signed, and the host's receipt is checked.
const agent = createAgent({ id, key, grant: asked.grant });
const { response, receipt } = await agent.fetch('https://host.example/c/demo/channels/general/posts', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ text: 'Daily summary: 3 new members, 12 posts.' }),
  scope: 'post.create;in=general;uses=1',
});
\`\`\`

- Source: https://github.com/AITTPS-Foundation/aittps
- Specification: https://aittps.com/spec/core/
- Check whether a site speaks aittps: https://aittps.com/verify/

## Status

\`aittps/1\` is a **draft for public review**. It has not had an independent security review yet. Do not rely on it to protect anything important until it has. Details may change before version 1 is final.

## License

Apache-2.0.
`,
);
// ---- the MCP server ----
const mcpName = '@aittps-foundation/mcp';
if (!readFileSync(join(mcpOut, 'dist', 'cli.js'), 'utf8').startsWith('#!/usr/bin/env node')) throw new Error('The MCP entry lost its first line.');
writeFileSync(
  join(mcpOut, 'package.json'),
  JSON.stringify(
    {
      name: mcpName,
      version: mcp.version,
      description: mcp.description,
      license: 'Apache-2.0',
      homepage: 'https://aittps.com/docs/mcp/',
      repository: pkg.repository,
      bugs: pkg.bugs,
      keywords: ['aittps', 'mcp', 'mcp-server', 'model-context-protocol', 'ai-agents', 'authorization'],
      type: 'module',
      engines: { node: '>=22' },
      bin: { 'aittps-mcp': './dist/cli.js' },
      exports: { '.': { types: './dist/index.d.ts', default: './dist/index.js' } },
      files: ['dist', 'README.md', 'LICENSE', 'NOTICE'],
      dependencies: {
        [own.name]: '^' + own.version,
        '@modelcontextprotocol/sdk': mcp.dependencies['@modelcontextprotocol/sdk'],
        zod: mcp.dependencies.zod,
      },
      publishConfig: { access: 'public' },
    },
    null,
    2,
  ) + '\n',
);
for (const name of ['LICENSE', 'NOTICE']) if (existsSync(join(out, name))) cpSync(join(out, name), join(mcpOut, name));
const guide = [join('public', 'docs', 'mcp.md'), join('docs', 'mcp.md')].map((p) => join(root, p)).find(existsSync);
if (!guide) throw new Error('The MCP guide is missing.');
writeFileSync(
  join(mcpOut, 'README.md'),
  readFileSync(guide, 'utf8').replaceAll('](site.md)', '](https://aittps.com/docs/site/)').replaceAll('](agent.md)', '](https://aittps.com/docs/agent/)') +
    '\n## Status\n\n`aittps/1` is a **draft for public review**. It has not had an independent security review yet. Do not rely on it to protect anything important until it has.\n\n## License\n\nApache-2.0.\n',
);
console.log(`built ${own.name}@${own.version} and ${mcpName}@${mcp.version}`);
