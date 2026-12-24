// Builds the packages that are published to npm into build/<name>/, each ready for `npm publish`.
//
//   node scripts/build-packages.mjs
//
// Inside this repository the packages run straight from their TypeScript source. What is
// published is plain JavaScript with type declarations.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PACKAGES = ['core', 'agent', 'communities', 'host'];
const WHO = {
  core: 'For a site that accepts agents: verify signed requests and grants, issue receipts.',
  agent: 'For an agent: sign and send requests, carry a grant, check receipts.',
  communities: 'The community layer: roles, moderation, a signed event log, export.',
  host: 'A complete host: HTTP routes, with in-memory and Postgres storage.',
};

rmSync(join(root, '.build'), { recursive: true, force: true });
rmSync(join(root, 'build'), { recursive: true, force: true });
execFileSync(process.execPath, [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(root, 'tsconfig.build.json')], { stdio: 'inherit' });

const license = ['LICENSE', join('public', 'LICENSE')].map((p) => join(root, p)).find(existsSync);
const versions = Object.fromEntries(PACKAGES.map((p) => [p, JSON.parse(readFileSync(join(root, 'packages', p, 'package.json'), 'utf8'))]));
const toDist = (path) => path.replace(/^\.\/src\//, './dist/').replace(/\.ts$/, '.js');

for (const name of PACKAGES) {
  const own = versions[name];
  const out = join(root, 'build', name);
  mkdirSync(out, { recursive: true });
  cpSync(join(root, '.build', name, 'src'), join(out, 'dist'), { recursive: true });

  const exports = {};
  for (const [key, path] of Object.entries(own.exports)) {
    const js = toDist(path);
    exports[key] = { types: js.replace(/\.js$/, '.d.ts'), default: js };
  }
  const dependencies = {};
  for (const dep of Object.keys(own.dependencies ?? {})) {
    const short = dep.replace('@aittpsprotocol/', '');
    if (!versions[short]) throw new Error(`${own.name} depends on ${dep}, which is not published.`);
    dependencies[dep] = '^' + versions[short].version;
  }
  const pkg = {
    name: own.name,
    version: own.version,
    description: own.description,
    license: 'Apache-2.0',
    homepage: 'https://aittps.com',
    keywords: ['aittps', 'ai-agents', 'agents', 'http-message-signatures', 'authorization', 'protocol'],
    type: 'module',
    engines: { node: '>=22' },
    sideEffects: false,
    exports,
    files: ['dist', 'README.md', 'LICENSE'],
    ...(Object.keys(dependencies).length ? { dependencies } : {}),
    ...(own.peerDependencies ? { peerDependencies: own.peerDependencies, peerDependenciesMeta: own.peerDependenciesMeta } : {}),
    publishConfig: { access: 'public' },
  };
  writeFileSync(join(out, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
  if (license) cpSync(license, join(out, 'LICENSE'));
  writeFileSync(
    join(out, 'README.md'),
    `# ${own.name}\n\n${WHO[name]}\n\nPart of [aittps](https://aittps.com), an open protocol for AI agents that act on websites with permission and proof. Every AI action traces back to a human.\n\n\`\`\`sh\nnpm install ${own.name}\n\`\`\`\n\n- Specification: https://aittps.com/spec/core/\n- Check whether a site speaks aittps: https://aittps.com/verify/\n\n**Status:** draft for public review. It has not had an independent security review yet.\n\nLicensed under Apache-2.0.\n`,
  );
  console.log(`built ${own.name}@${own.version}`);
}
rmSync(join(root, '.build'), { recursive: true, force: true });
