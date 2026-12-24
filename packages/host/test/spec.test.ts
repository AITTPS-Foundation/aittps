import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { createAgentResolver, generateSigningKey } from '@aittpsprotocol/core';
import { createMemoryStore } from '@aittpsprotocol/communities';
import { createHost } from '../src/index.ts';

const read = (name: string): string => readFileSync(new URL(`../../../spec/${name}`, import.meta.url), 'utf8');

/** Rows of the first markdown table that follows a heading. */
function table(text: string, heading: string): string[][] {
  const start = text.indexOf(heading);
  expect(start, heading).toBeGreaterThan(-1);
  const rows: string[][] = [];
  let seen = false;
  for (const line of text.slice(start).split('\n').slice(1)) {
    if (line.startsWith('|')) {
      seen = true;
      rows.push(line.split('|').slice(1, -1).map((cell) => cell.trim().replace(/`/g, '')));
    } else if (seen) break;
  }
  return rows.slice(2);
}

it('the published route table is the host\'s route table', async () => {
  const hostKey = await generateSigningKey('host-1');
  const host = createHost({
    origin: 'https://host.example',
    store: createMemoryStore(),
    hostKey: hostKey.key,
    hostJwk: hostKey.jwk,
    contact: 'grievance@host.example',
    resolver: createAgentResolver({ fetch: async () => { throw new Error('offline'); } }),
    sessions: async () => null,
  });
  const served = host.document().endpoints.map((e) => `${e.method} ${e.path} ${e.action ?? 'None'}`).sort();
  const published = table(read('aittps-communities.md'), '## 11. HTTP API').map(([route, action]) => `${route} ${action}`);
  // The two grant-request endpoints for agents belong to the core document.
  published.push('POST /aittps/grant-requests None', 'GET /aittps/grant-requests/{id} None');
  // So do the endpoints for grants used on other sites.
  published.push('POST /aittps/grants None', 'GET /aittps/grants None', 'GET /aittps/grants/{jti} None', 'DELETE /aittps/grants/{jti} None');
  expect(published.sort()).toEqual(served);
});

it('the published action table is the host\'s action list', async () => {
  const hostKey = await generateSigningKey('host-1');
  const host = createHost({
    origin: 'https://host.example',
    store: createMemoryStore(),
    hostKey: hostKey.key,
    hostJwk: hostKey.jwk,
    contact: 'grievance@host.example',
    resolver: createAgentResolver({ fetch: async () => { throw new Error('offline'); } }),
    sessions: async () => null,
  });
  const rows = table(read('aittps-communities.md'), '## 3. Roles and actions');
  expect(rows.map((r) => r[0])).toEqual(host.document().actions?.map((a) => a.name));
  expect(rows.filter((r) => r[5] === 'Never').map((r) => r[0])).toEqual(
    host.document().actions?.filter((a) => a.never_for_agents).map((a) => a.name),
  );
});

it('the published error table is the error table in the code', async () => {
  const { AittpsError } = await import('@aittpsprotocol/core');
  for (const [status, errors] of table(read('aittps-core.md'), '## 11. Errors')) {
    for (const code of (errors as string).split(',').map((e) => e.trim()).filter((e) => /^[a-z]+_[a-z_]+$/.test(e))) {
      expect(new AittpsError(code as never, 'x').status, code).toBe(Number(status));
    }
  }
});
