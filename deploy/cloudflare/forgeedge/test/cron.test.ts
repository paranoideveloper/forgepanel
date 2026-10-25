// The cron trigger is hourly for the usage fold. The older tasks (clean IPs,
// external subs, feed pull, update check) must keep their 6-hourly cadence and
// KV cost, and a Worker that never had users must do nothing extra.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { FakeKV, envOf, testConfig, workerKV } from './_kv';
import worker from '../src/worker';
import { KV_KEYS } from '../src/config/schema';
import { resetDirectoryCache } from '../src/accounts/directory';
import { resetUsageBase } from '../src/accounts/fold';

const DAY = Date.UTC(2026, 9, 1);
const at = (hour: number) => DAY + hour * 3_600_000 + 17 * 60_000;

async function tick(kv: FakeKV, scheduledTime: number): Promise<void> {
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => pending.push(p), passThroughOnException() {} };
  await worker.scheduled({ scheduledTime, cron: '17 * * * *', noRetry() {} } as never, envOf(kv), ctx as never);
  await Promise.all(pending);
}

let fetches: string[] = [];
const realFetch = globalThis.fetch;
beforeEach(() => {
  fetches = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    fetches.push(String(input instanceof Request ? input.url : input));
    return Response.json({ tag_name: 'v0.1.0', html_url: 'https://github.com/example/example/releases/tag/v0.1.0' });
  }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('the hourly trigger', () => {
  test('folds on every tick and runs the older tasks only at 00, 06, 12 and 18 UTC', async () => {
    const kv = workerKV(testConfig({ usersRev: 'l.a' }), { [KV_KEYS.users]: { v: 1, rev: 'l.a', users: [] } });
    resetDirectoryCache(envOf(kv));
    resetUsageBase(envOf(kv));
    let folds = 0;
    for (let h = 0; h < 24; h++) {
      const lists = kv.ops.list;
      await tick(kv, at(h));
      if (kv.ops.list > lists) folds++;
    }
    expect(folds).toBe(24);
    expect(kv.puts.get(KV_KEYS.cleanIPs)).toBe(4);
    expect(kv.puts.get(KV_KEYS.updateCheck)).toBe(4);
  });

  test('a Worker that never had users does on the hourly ticks exactly what it did before', async () => {
    const kv = workerKV(testConfig());
    for (let h = 1; h < 6; h++) await tick(kv, at(h));
    expect(kv.ops.put + kv.ops.list + kv.ops.delete).toBe(0);
    expect(fetches).toEqual([]);
    await tick(kv, at(6));
    expect(kv.ops.list).toBe(0);
    // Exactly the 6-hourly tasks' writes: clean IPs, the update check and the
    // outbound health map, once each.
    expect([...kv.puts.keys()].sort()).toEqual([KV_KEYS.cleanIPs, KV_KEYS.updateCheck, KV_KEYS.health].sort());
    expect(kv.ops.put).toBe(3);
  });

  test('a Worker still on the old 6-hourly trigger folds on each of its ticks', async () => {
    const kv = workerKV(testConfig({ usersRev: 'l.a' }), { [KV_KEYS.users]: { v: 1, rev: 'l.a', users: [] } });
    resetDirectoryCache(envOf(kv));
    for (const h of [0, 6, 12, 18]) await tick(kv, at(h));
    expect(kv.ops.list).toBe(4);
  });
});
