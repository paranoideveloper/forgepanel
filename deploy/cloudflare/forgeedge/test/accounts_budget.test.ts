// The free plan allows 1,000 KV writes a day per account. Simulate N isolates
// under continuous traffic with the hourly fold for two days and count every
// write of the second (steady) day: usage parts paced to the budget U, one
// rollover part per isolate, and at most one usage doc per fold.
import { describe, expect, test } from 'bun:test';
import { FakeKV, envOf } from './_kv';
import { UsageRegistry, kvSink } from '../src/accounts/usage';
import { resetUsageBase, runFold } from '../src/accounts/fold';
import { resetDirectoryCache } from '../src/accounts/directory';
import { DAY_MS } from '../src/accounts/policy';
import { KV_KEYS, defaultConfig } from '../src/config/schema';
import { migrateConfig } from '../src/config/store';
import type { Principal } from '../src/accounts/types';

const U = 300;
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY1 = Date.UTC(2026, 9, 1);
const USER: Principal = {
  uid: 'u1', kind: 'local', name: 'a', token: 't', on: true, exp: 0, hold: 0, rd: 0, created: DAY1,
  limit: 0, rq: 0, dev: 0, conc: 0, route: 'auto', uuid: 'x', th: 'y', pt: 'z',
};

describe('the KV write budget', () => {
  for (const N of [1, 5, 20, 60]) {
    test(`${N} isolate(s) for 24 h of continuous traffic stay within U + N + 24 writes`, async () => {
      let now = DAY1;
      const kv = new FakeKV({ [KV_KEYS.users]: { v: 1, rev: 'l.a', users: [] } }, () => now);
      const env = envOf(kv);
      resetDirectoryCache(env);
      resetUsageBase(env);
      const cfg = migrateConfig({
        ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', usersRev: 'l.a',
        accounts: { sharedAccess: true, usageWriteBudget: U },
      });
      const regs = Array.from({ length: N }, (_, i) => new UsageRegistry(() => `iso${i}`));
      const handles = regs.map((r) => {
        const a = r.admit(USER, '192.0.2.1', now);
        if (!a.ok) throw new Error('refused');
        return a.handle;
      });
      const sink = kvSink(env);

      let firstFoldFlushMs = 0;
      let putsAtDay2 = 0;
      for (let t = 0; t < 2 * DAY_MS; t += 5 * MIN) {
        now = DAY1 + t;
        if (t === DAY_MS) putsAtDay2 = kv.ops.put;
        for (let i = 0; i < N; i++) {
          regs[i].meterUp(handles[i], 1000, now);
          await regs[i].maybeFlush(sink, now);
        }
        if (t % HOUR === 15 * MIN) {
          const { doc } = await runFold(env, cfg, now);
          if (!firstFoldFlushMs) firstFoldFlushMs = doc!.flushMs;
          for (const r of regs) r.setBase(doc, now);
        }
      }
      const day2 = kv.ops.put - putsAtDay2;
      expect(firstFoldFlushMs).toBe(Math.min(6 * HOUR, Math.max(10 * MIN, Math.round(DAY_MS * N / U))));
      expect(day2).toBeLessThanOrEqual(U + N + 24);
      // ...and the parts alone are paced to the budget, not to the traffic.
      expect(kv.dump().split('\n').filter((l) => l.startsWith(KV_KEYS.acctPrefix)).length).toBeLessThanOrEqual(3 * N);
    });
  }
});
