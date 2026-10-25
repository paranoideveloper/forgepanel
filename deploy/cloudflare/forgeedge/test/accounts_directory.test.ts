// The directory: a Worker without users must never pay a KV operation for it,
// a rev change must cost exactly one reload, and a credential must resolve to
// exactly the principal it belongs to.
import { beforeEach, describe, expect, test } from 'bun:test';
import { FakeKV, envOf } from './_kv';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { migrateConfig } from '../src/config/store';
import { sha224Hex } from '../src/common/sha';
import {
  buildFeedIndex, directoryFor, loadDirectory, primeDirectory, resetDirectoryCache, resolve, MAX_NEW_HASHES,
} from '../src/accounts/directory';
import { mintUser } from '../src/accounts/users';
import { registry, resetRegistry } from '../src/accounts/usage';
import type { LocalUsersDoc } from '../src/accounts/types';
import type { CanonicalFeed } from '../src/edge/feed';

const T0 = Date.UTC(2026, 9, 1, 12);
const SHARED_UUID = '11111111-2222-4333-8444-555555555555';

function config(over: Partial<EdgeConfig> = {}): EdgeConfig {
  return migrateConfig({ ...defaultConfig(), vlessUUID: SHARED_UUID, trojanPassword: 'shared-pass', wsPathSalt: 's', ...over });
}

function usersDoc(rev: string, ...names: string[]): LocalUsersDoc {
  return { v: 1, rev, users: names.map((n, i) => mintUser(`id${i}aaaaaaa`.slice(0, 10), n, {}, T0)) };
}

beforeEach(() => resetRegistry());

describe('a Worker that never had users', () => {
  test('directoryFor does zero KV operations, however often it is asked', async () => {
    const kv = new FakeKV();
    const cfg = config();
    for (let i = 0; i < 1000; i++) {
      const dir = await directoryFor(envOf(kv), cfg);
      expect(dir.source).toBe('none');
    }
    expect(kv.ops).toEqual({ get: 0, put: 0, list: 0, delete: 0 });
  });

  test('1,000 routed upgrades read nothing but the cached config', async () => {
    const kv = new FakeKV({ [KV_KEYS.config]: config() });
    // bun has no WebSocketPair; the handler gets far enough to prove the point.
    const g = globalThis as unknown as { WebSocketPair: unknown };
    const saved = g.WebSocketPair;
    g.WebSocketPair = function WebSocketPair() {
      const s = () => ({ readyState: 1, accept() {}, close() {}, send() {}, addEventListener() {} });
      return { 0: s(), 1: s() };
    };
    try {
      for (let i = 0; i < 1000; i++) {
        await route(new Request('https://w.example/vl/x', { headers: { Upgrade: 'websocket' } }), envOf(kv)).catch(() => null);
      }
    } finally {
      g.WebSocketPair = saved;
    }
    expect(kv.ops.get).toBe(1);
    expect(kv.ops.put + kv.ops.list + kv.ops.delete).toBe(0);
    for (const key of [KV_KEYS.users, KV_KEYS.feedidx, KV_KEYS.usage]) expect(kv.gets.get(key) ?? 0).toBe(0);
  });
});

describe('reloading', () => {
  test('a rev change costs exactly one reload, and a reverted rev reloads once without looping', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: usersDoc('l.a', 'ana') });
    const env = envOf(kv);
    resetDirectoryCache(env);
    await loadDirectory(env, config({ usersRev: 'l.a' }), T0);
    expect(kv.ops.get).toBe(2); // feedidx, then users
    await loadDirectory(env, config({ usersRev: 'l.a' }), T0 + 1000);
    expect(kv.ops.get).toBe(2);
    await loadDirectory(env, config({ usersRev: 'l.b' }), T0 + 2000);
    expect(kv.ops.get).toBe(4);
    await loadDirectory(env, config({ usersRev: 'l.a' }), T0 + 3000);
    await loadDirectory(env, config({ usersRev: 'l.a' }), T0 + 4000);
    expect(kv.ops.get).toBe(6);
  });

  test('a safety reload happens after ten minutes even without a rev change', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: usersDoc('l.a', 'ana') });
    const env = envOf(kv);
    resetDirectoryCache(env);
    const cfg = config({ usersRev: 'l.a' });
    await loadDirectory(env, cfg, T0);
    await loadDirectory(env, cfg, T0 + 9 * 60_000);
    expect(kv.ops.get).toBe(2);
    await loadDirectory(env, cfg, T0 + 10 * 60_000);
    expect(kv.ops.get).toBe(4);
  });

  test('a KV error serves the last good copy, then falls back to the shared credential after an hour', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: usersDoc('l.a', 'ana') });
    const env = envOf(kv);
    resetDirectoryCache(env);
    expect((await loadDirectory(env, config({ usersRev: 'l.a' }), T0)).count).toBe(1);
    kv.failGet = () => true;
    expect((await loadDirectory(env, config({ usersRev: 'l.b' }), T0 + 60_000)).count).toBe(1);
    const late = await loadDirectory(env, config({ usersRev: 'l.c' }), T0 + 61 * 60_000);
    expect(late.count).toBe(0);
    expect(late.sharedOn).toBe(true);
  });

  test('a panel write is used at once by the isolate that made it, with no read', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: usersDoc('l.a', 'ana') });
    const env = envOf(kv);
    resetDirectoryCache(env);
    await loadDirectory(env, config({ usersRev: 'l.a' }), T0);
    kv.resetOps();
    const cfg = config({ usersRev: 'l.b' });
    primeDirectory(env, cfg, { users: usersDoc('l.b', 'ana', 'bob') }, T0 + 1000);
    expect((await loadDirectory(env, cfg, T0 + 2000)).count).toBe(2);
    expect(kv.ops.get).toBe(0);
  });
});

describe('sources and resolution', () => {
  const feed: CanonicalFeed = {
    version: 1, generated_at: 'x',
    users: [
      { id: '7', sub_token: 'ft', enabled: true, vless_uuid: 'AAAAAAAA-0000-4000-8000-000000000001', trojan_password: 'fp', nodes: [] },
    ],
  };

  test('a feed with users wins; the local users stay stored but dormant and are not even read', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: usersDoc('l.a', 'ana'), [KV_KEYS.feedidx]: buildFeedIndex(feed, null) });
    const env = envOf(kv);
    resetDirectoryCache(env);
    const dir = await loadDirectory(env, config({ usersRev: 'f.x' }), T0);
    expect([dir.source, dir.count]).toEqual(['feed', 1]);
    expect(kv.gets.get(KV_KEYS.users) ?? 0).toBe(0);
    // A feed user's own UUID resolves at the edge (it used to be refused outside Backend Mode).
    expect(resolve(dir, { uuid: 'aaaaaaaa-0000-4000-8000-000000000001' })?.uid).toBe('f:7');
    expect(resolve(dir, { th: sha224Hex('fp') })?.uid).toBe('f:7');
  });

  test('per-user credentials, the shared one with a path token, and the shared-access switch', async () => {
    const doc = usersDoc('l.a', 'ana', 'bob');
    const [ana, bob] = doc.users;
    const kv = new FakeKV({ [KV_KEYS.users]: doc });
    const env = envOf(kv);
    resetDirectoryCache(env);
    const open = await loadDirectory(env, config({ usersRev: 'l.a' }), T0);
    expect(resolve(open, { uuid: ana.uuid.toUpperCase() })?.uid).toBe(ana.id);
    expect(resolve(open, { th: bob.th })?.uid).toBe(bob.id);
    expect(resolve(open, { uuid: SHARED_UUID }, bob.pt)?.uid).toBe(bob.id);
    expect(resolve(open, { uuid: SHARED_UUID })?.uid).toBe('_shared');
    expect(resolve(open, { th: sha224Hex('shared-pass') })?.uid).toBe('_shared');
    expect(resolve(open, { uuid: '99999999-0000-4000-8000-000000000000' })).toBeNull();

    const closed = await loadDirectory(env, config({ usersRev: 'l.a', accounts: { sharedAccess: false, usageWriteBudget: 300 } }), T0);
    expect(resolve(closed, { uuid: SHARED_UUID })).toBeNull();
    expect(resolve(closed, { uuid: SHARED_UUID }, ana.pt)?.uid).toBe(ana.id);
  });

  test('with zero users the shared credential stays on, whatever the switch says', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: { v: 1, rev: 'l.z', users: [] } });
    const env = envOf(kv);
    resetDirectoryCache(env);
    const dir = await loadDirectory(env, config({ usersRev: 'l.z', accounts: { sharedAccess: false, usageWriteBudget: 300 } }), T0);
    expect(dir.sharedOn).toBe(true);
    expect(resolve(dir, { uuid: SHARED_UUID })?.uid).toBe('_shared');
  });

  test('a reload that disables, deletes or rotates a user cuts off only that user\'s sessions', async () => {
    const doc = usersDoc('l.a', 'ana', 'bob', 'cy', 'dee');
    const kv = new FakeKV({ [KV_KEYS.users]: doc });
    const env = envOf(kv);
    resetDirectoryCache(env);
    const dir = await loadDirectory(env, config({ usersRev: 'l.a' }), T0);
    const closed: string[] = [];
    const handles = doc.users.map((u) => {
      const a = registry().admit(dir.byUid.get(u.id)!, '192.0.2.1', T0);
      if (!a.ok) throw new Error('not admitted');
      registry().onKill(a.handle, () => closed.push(u.name));
      return a.handle;
    });
    const next: LocalUsersDoc = structuredClone(doc);
    next.rev = 'l.b';
    next.users[0].on = false; // ana disabled
    next.users.splice(1, 1); // bob deleted
    next.users[1].uuid = '22222222-0000-4000-8000-000000000000'; // cy rotated
    kv.store.set(KV_KEYS.users, { value: JSON.stringify(next) });
    await loadDirectory(env, config({ usersRev: 'l.b' }), T0 + 1000);
    expect(doc.users.map((u) => registry().liveSessions(u.id))).toEqual([0, 0, 0, 1]);
    // Each closes itself at its next byte, from its own request.
    for (const h of handles) registry().meterUp(h, 1);
    await new Promise((r) => setTimeout(r, 1));
    expect(closed.sort()).toEqual(['ana', 'bob', 'cy']);
  });
});

describe('the feed index', () => {
  const user = (i: number, extra = {}) => ({ id: String(i), sub_token: `tok${i}`, enabled: true, trojan_password: `pw${i}`, nodes: [], ...extra });

  test('reuses a known hash, takes the VPS\'s hash, and hashes at most 150 new users per push', () => {
    const big: CanonicalFeed = { version: 1, generated_at: 'x', users: Array.from({ length: 200 }, (_, i) => user(i)) };
    const first = buildFeedIndex(big, null);
    expect(first.users.filter((e) => e.th).length).toBe(MAX_NEW_HASHES);
    const second = buildFeedIndex(big, first);
    expect(second.users.every((e) => e.th)).toBe(true);
    expect(second.digest).not.toBe(first.digest);

    const planted = { ...first, users: first.users.map((e) => (e.id === '0' ? { ...e, th: 'f'.repeat(56) } : e)) };
    expect(buildFeedIndex(big, planted).users[0].th).toBe('f'.repeat(56)); // reused, not recomputed
    const fromVps = buildFeedIndex({ ...big, users: [user(0, { trojan_sha224: 'a'.repeat(56) })] }, null);
    expect(fromVps.users[0].th).toBe('a'.repeat(56));
  });

  test('the digest ignores small traffic changes and nodes, and follows identity and policy', () => {
    const f = (extra = {}): CanonicalFeed => ({ version: 1, generated_at: 'x', users: [user(1, extra)] });
    const d = buildFeedIndex(f(), null).digest;
    expect(buildFeedIndex(f({ used_traffic: 10 * 1024 * 1024 }), null).digest).toBe(d);
    expect(buildFeedIndex(f({ nodes: [{ protocol: 'vless', address: '192.0.2.9', port: 443 }] }), null).digest).toBe(d);
    expect(buildFeedIndex(f({ used_traffic: 100 * 1024 * 1024 }), null).digest).not.toBe(d);
    expect(buildFeedIndex(f({ enabled: false }), null).digest).not.toBe(d);
  });
});
