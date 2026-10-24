// An existing bot-made Worker after /update: its KV was written by a bundle
// that knew nothing about accounts. It must load without a single write, serve
// the same links as before, and never touch an accounts key.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { FakeKV, envOf } from './_kv';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig } from '../src/config/schema';
import { loadConfig, migrateConfig } from '../src/config/store';
import { legacyPasswordHash } from '../src/common/password';
import { wsPath } from '../src/edge/nodes';

const PATH = 'abcdefghjkmnpqrs23456789';
const UUID = '0e1d2c3b-4a59-4687-9a6b-5c4d3e2f1a0b';

/** A config as an older bundle stored it: no usersRev, no accounts. */
function oldConfig(): Record<string, unknown> {
  const c: Record<string, unknown> = {
    ...defaultConfig(), vlessUUID: UUID, trojanPassword: 'old-trojan-pass', wsPathSalt: 'old-salt',
  };
  delete c.usersRev;
  delete c.accounts;
  return c;
}

function snapshot(config: Record<string, unknown>) {
  return new FakeKV({
    [KV_KEYS.config]: config,
    [KV_KEYS.secrets]: {
      securePath: PATH, sessionKey: 'k', feedPushToken: 'deploy-push-token-0123456789',
      adminSalt: 's', adminHash: legacyPasswordHash('s', 'owner-password-123'), createdAt: 'x', rotatedAt: 'x',
    },
    [KV_KEYS.cleanIPs]: { updatedAt: 'x', entries: ['192.0.2.20'], sources: [] },
  });
}

async function body(kv: FakeKV, path: string): Promise<string> {
  const res = await route(new Request(`https://w.example/${PATH}/${path}`), envOf(kv));
  expect(res.status).toBe(200);
  // The SNI's letter case is drawn afresh on every render, in every format, and
  // Clash omits an SNI that happens to come out equal to the server name.
  return (await res.text()).replace(/w\.example/gi, 'w.example')
    .replace(/^\s*(sni|servername): w\.example\n/gm, '').replace(/"server_name": ?"w\.example",?/g, '');
}

const realFetch = globalThis.fetch;
beforeEach(() => {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.includes('type=A') && !url.includes('type=AAAA')) return Response.json({ Answer: [{ type: 1, data: '192.0.2.1' }] });
    if (url.includes('type=AAAA')) return Response.json({ Answer: [] });
    return new Response('no network in this test', { status: 503 });
  }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('an old KV snapshot', () => {
  test('loads the account defaults without writing, and keeps its identity', async () => {
    const kv = snapshot(oldConfig());
    const cfg = await loadConfig(envOf(kv));
    expect(cfg.usersRev).toBe('');
    expect(cfg.accounts).toEqual({ sharedAccess: true, usageWriteBudget: 300 });
    expect([cfg.vlessUUID, cfg.trojanPassword, cfg.wsPathSalt]).toEqual([UUID, 'old-trojan-pass', 'old-salt']);
    expect(kv.ops.put).toBe(0);
  });

  test('serves the same links as the migrated config, with its old UUID, password and paths, writing nothing', async () => {
    const old = snapshot(oldConfig());
    const migrated = snapshot(migrateConfig(oldConfig()) as unknown as Record<string, unknown>);
    for (const path of ['sub/?format=links', 'sub/?format=links&patt=1', 'sub/?format=clash', 'sub/?format=sing-box', 'import/']) {
      expect(await body(old, path)).toBe(await body(migrated, path));
    }
    const links = await body(old, 'sub/?format=links&patt=1');
    expect(links).toContain(`vless://${UUID}@`);
    expect(links).toContain('trojan://old-trojan-pass@');
    expect(links).toContain(encodeURIComponent(wsPath('vl', 'old-salt', 'shared')));
    expect(old.ops.put + old.ops.list + old.ops.delete).toBe(0);
    for (const key of [KV_KEYS.users, KV_KEYS.feedidx, KV_KEYS.usage]) expect(old.gets.get(key) ?? 0).toBe(0);
  });
});

describe('module scope', () => {
  // workerd forbids random values at global scope: a module that drew one at
  // load would make every request fail (1101), which the bot then "heals" by
  // deleting the script. A fresh process with random disabled loads it all.
  test('loading the Worker and the accounts modules draws no random value', () => {
    const script = [
      "crypto.getRandomValues = () => { throw new Error('random at module scope'); };",
      "crypto.randomUUID = () => { throw new Error('random at module scope'); };",
      "await import('./src/worker.ts');",
      "for (const m of ['usage', 'directory', 'fold', 'users', 'policy']) await import('./src/accounts/' + m + '.ts');",
      "console.log('loaded');",
    ].join('\n');
    const run = Bun.spawnSync([process.execPath, '--preload', './test/_setup.ts', '-e', script], {
      cwd: new URL('..', import.meta.url).pathname,
    });
    expect(run.stderr.toString()).toBe('');
    expect(run.stdout.toString().trim()).toBe('loaded');
  });
});
