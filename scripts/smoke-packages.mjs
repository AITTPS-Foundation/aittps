// Checks the package the way an outside developer meets it: builds it, packs it as npm would
// publish it, installs the packed file into an empty folder, and runs the quickstart there with
// plain Node.
//
//   node scripts/smoke-packages.mjs
import { execFileSync, execSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
execFileSync(process.execPath, [join(root, 'scripts', 'build-packages.mjs')], { stdio: 'inherit' });

const work = mkdtempSync(join(tmpdir(), 'aittps-smoke-'));
try {
  const tarballs = [];
  for (const name of readdirSync(join(root, 'build'))) {
    const out = execSync(`npm pack --silent --pack-destination "${work}"`, { cwd: join(root, 'build', name), encoding: 'utf8' });
    tarballs.push(join(work, out.trim().split('\n').pop()));
  }
  writeFileSync(join(work, 'package.json'), JSON.stringify({ name: 'smoke', private: true, type: 'module' }));
  execSync(`npm install --no-audit --no-fund --silent ${tarballs.map((t) => `"${t}"`).join(' ')}`, { cwd: work, stdio: 'inherit' });
  cpSync(join(root, 'examples', 'quickstart.mjs'), join(work, 'quickstart.mjs'));
  const output = execFileSync(process.execPath, ['quickstart.mjs'], { cwd: work, encoding: 'utf8' });
  process.stdout.write(output);
  for (const expected of ['status: approved', '201, receipt for post.create', '403 insufficient_scope', '401 revoked']) {
    if (!output.includes(expected)) throw new Error(`The quickstart did not print "${expected}".`);
  }
  cpSync(join(root, 'examples', 'site.mjs'), join(work, 'site.mjs'));
  const siteOutput = execFileSync(process.execPath, ['site.mjs'], { cwd: work, encoding: 'utf8' });
  process.stdout.write(siteOutput);
  for (const expected of ['200 {"order":"1001","status":"cancelled"}', 'receipt rcp_', '401 revoked']) {
    if (!siteOutput.includes(expected)) throw new Error(`The site example did not print "${expected}".`);
  }
  // The MCP server, started the way an MCP client starts it.
  const home = join(work, 'home');
  const env = { ...process.env, AITTPS_HOME: home };
  const bin = join(work, 'node_modules', '@aittps-foundation', 'mcp', 'dist', 'cli.js');
  execFileSync(process.execPath, [bin, 'init', '--id', 'https://agents.example/helper', '--name', 'Helper', '--operator', 'Example Labs', '--contact', 'security@agents.example'], { cwd: work, env, stdio: ['ignore', 'pipe', 'pipe'] });
  writeFileSync(
    join(work, 'mcp.mjs'),
    `import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
const client = new Client({ name: 'smoke', version: '0.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [process.argv[2]], env: process.env }));
const tools = (await client.listTools()).tools.map((t) => t.name).sort();
const who = await client.callTool({ name: 'aittps_identity', arguments: {} });
console.log(tools.length + ' tools: ' + tools.join(' '));
console.log(JSON.parse(who.content[0].text).id);
await client.close();
`,
  );
  const mcpOutput = execFileSync(process.execPath, ['mcp.mjs', bin], { cwd: work, env, encoding: 'utf8' });
  process.stdout.write(mcpOutput);
  for (const expected of ['7 tools:', 'aittps_act', 'https://agents.example/helper']) {
    if (!mcpOutput.includes(expected)) throw new Error(`The MCP server did not print "${expected}".`);
  }
  console.log('ok: the packed packages installed, both examples ran, and the MCP server answered');
} finally {
  rmSync(work, { recursive: true, force: true });
}
