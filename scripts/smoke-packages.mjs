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
  console.log('ok: the packed package installed and both examples ran on it');
} finally {
  rmSync(work, { recursive: true, force: true });
}
