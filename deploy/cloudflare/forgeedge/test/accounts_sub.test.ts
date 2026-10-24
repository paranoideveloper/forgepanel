// Subscriptions with accounts: each local user gets their own credentials and
// paths, a user who may not connect gets the valid empty list with a real
// Subscription-Userinfo, and the shared-access switch decides what a link that
// is nobody's receives. A feed push indexes its users at no extra write unless
// an identity changed.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { FakeKV, SHARED_UUID, TEST_PATH, TEST_TOKEN, envOf, testConfig, workerKV } from './_kv';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { mintUser } from '../src/accounts/users';
import { resetRegistry } from '../src/accounts/usage';
import { emptyUsageDoc } from '../src/accounts/fold';
import { dayKey } from '../src/accounts/policy';
import { resolve, loadDirectory } from '../src/accounts/directory';
import type { LocalUser } from '../src/accounts/types';

const GB = 1024 ** 3;

function worker(users: LocalUser[], over: Partial<EdgeConfig> = {}, extra: Record<string, unknown> = {}): FakeKV {
  return workerKV(testConfig({ usersRev: 'l.a', ...over }), { [KV_KEYS.users]: { v: 1, rev: 'l.a', users }, ...extra });
}

async function sub(kv: FakeKV, token = '') {
  const res = await route(new Request(`https://w.example/${TEST_PATH}/sub/${token}?format=links`), envOf(kv));
  expect(res.status).toBe(200);
  return { links: await res.text(), info: res.headers.get('Subscription-Userinfo') };
}

const realFetch = globalThis.fetch;
beforeEach(() => {
  resetRegistry();
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.includes('type=A') && !url.includes('type=AAAA')) return Response.json({ Answer: [{ type: 1, data: '192.0.2.1' }] });
    if (url.includes('type=AAAA')) return Response.json({ Answer: [] });
    return new Response('no network in this test', { status: 503 });
  }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('a local user\'s subscription', () => {
  test('carries their own UUID, Trojan password and path token, never the shared ones', async () => {
    const ana = mintUser('aaaaaaaaaa', 'ana', {}, Date.now());
    const { links } = await sub(worker([ana]), ana.token);
    expect(links).toContain(`vless://${ana.uuid}@`);
    expect(links).toContain(`trojan://${ana.tpw}@`);
    expect(links).toContain(encodeURIComponent(`/vl/${ana.pt}`));
    expect(links).toContain(encodeURIComponent(`/xv/${ana.pt}`));
    expect(links).not.toContain(SHARED_UUID);
    expect(links).not.toContain('shared-pass');
  });

  test('in Backend Mode a backend-routed user carries the shared credential with their own path token', async () => {
    const ana = mintUser('aaaaaaaaaa', 'ana', {}, Date.now());
    const edge = mintUser('bbbbbbbbbb', 'bob', { route: 'edge' }, Date.now());
    const kv = worker([ana, edge], { backend: { ...defaultConfig().backend, enabled: true, url: 'https://node.example.com/fe' } });
    const a = (await sub(kv, ana.token)).links;
    expect(a).toContain(`vless://${SHARED_UUID}@`);
    expect(a).toContain(encodeURIComponent(`/vl/${ana.pt}`));
    expect((await sub(kv, edge.token)).links).toContain(`vless://${edge.uuid}@`);
  });

  test('a user who may not connect gets the empty list and a Subscription-Userinfo that says why', async () => {
    const now = Date.now();
    const full = mintUser('aaaaaaaaaa', 'ana', { limitGB: 1, days: 10 }, now);
    const off = { ...mintUser('bbbbbbbbbb', 'bob', {}, now), on: false };
    const usage = { ...emptyUsageDoc('e'), at: now, open: { aaaaaaaaaa: { [dayKey(now)]: [GB / 2, GB / 2, 1] } } };
    const kv = worker([full, off], {}, { [KV_KEYS.usage]: usage });
    const a = await sub(kv, full.token);
    expect(a.links).toBe('');
    expect(a.info).toBe(`upload=${GB / 2}; download=${GB / 2}; total=${GB}; expire=${Math.floor(full.exp / 1000)}`);
    expect((await sub(kv, off.token)).links).toBe('');
  });
});

describe('links that are nobody\'s', () => {
  test('get the shared subscription while shared access is on, and nothing once it is off', async () => {
    const ana = mintUser('aaaaaaaaaa', 'ana', {}, Date.now());
    const open = worker([ana]);
    for (const token of ['', 'unknown-token-0123']) expect((await sub(open, token)).links).toContain(`vless://${SHARED_UUID}@`);
    const closed = worker([ana], { accounts: { sharedAccess: false, usageWriteBudget: 300 } });
    for (const token of ['', 'unknown-token-0123']) expect((await sub(closed, token)).links).toBe('');
    expect((await sub(closed, ana.token)).links).toContain(ana.uuid);
  });
});

describe('the feed index', () => {
  const push = (kv: FakeKV, feed: unknown) => route(new Request(`https://w.example/${TEST_PATH}/feed`, {
    method: 'POST', headers: { Authorization: `Bearer ${TEST_TOKEN}`, 'Content-Type': 'application/json' }, body: JSON.stringify(feed),
  }), envOf(kv));
  const feed = (nodes: unknown[] = []) => ({
    version: 1, generated_at: 'x',
    users: [{ id: '7', sub_token: 'ft', enabled: true, vless_uuid: '0e1d2c3b-4a59-4687-9a6b-5c4d3e2f1a0b', nodes }],
  });

  test('is written with a new usersRev when identities change, and a nodes-only push stays one write', async () => {
    const kv = workerKV(testConfig());
    kv.resetOps();
    expect((await push(kv, feed())).status).toBe(200);
    expect(kv.puts.get(KV_KEYS.feed)).toBe(1);
    expect(kv.puts.get(KV_KEYS.feedidx)).toBe(1);
    const cfg = kv.json<EdgeConfig>(KV_KEYS.config)!;
    expect(cfg.usersRev).toMatch(/^f\./);
    kv.resetOps();
    await push(kv, feed([{ protocol: 'vless', address: '192.0.2.9', port: 443 }]));
    expect(kv.ops.put).toBe(1);
    // The feed user's own UUID now resolves at the edge.
    const dir = await loadDirectory(envOf(kv), cfg);
    expect(resolve(dir, { uuid: '0e1d2c3b-4a59-4687-9a6b-5c4d3e2f1a0b' })?.uid).toBe('f:7');
  });

  test('a feed with no users writes nothing extra', async () => {
    const kv = workerKV(testConfig());
    kv.resetOps();
    await push(kv, { version: 1, generated_at: 'x', users: [] });
    expect(kv.puts.get(KV_KEYS.feedidx) ?? 0).toBe(0);
    expect(kv.puts.get(KV_KEYS.config) ?? 0).toBe(0);
  });
});
