// The fold: each UTC day archived exactly once, the same inputs giving the same
// bytes, late parts inside the grace still counted, and nothing at all done
// for a Worker that never had users.
import { describe, expect, test } from 'bun:test';
import { FakeKV, envOf } from './_kv';
import {
  canonical, foldUsage, freshUsage, resetUsageBase, runFold, type FoldInfo,
} from '../src/accounts/fold';
import { DAY_MS, dayKey, factsFor } from '../src/accounts/policy';
import { resetDirectoryCache } from '../src/accounts/directory';
import { KV_KEYS, defaultConfig } from '../src/config/schema';
import { migrateConfig } from '../src/config/store';
import type { PartDoc, PartRow, Principal, UsageDoc } from '../src/accounts/types';

const D0 = Date.UTC(2026, 9, 10); // 00:00 UTC
const NOON = D0 + DAY_MS / 2;
const HOUR = 3_600_000;

const day = (offset: number) => dayKey(D0 + offset * DAY_MS);
const row = (up: number, at = NOON, peak = 1): PartRow => [up, 0, 1, at, at, peak];
function part(iso: string, d: string, u: Record<string, PartRow>, at = NOON): { iso: string; part: PartDoc } {
  return { iso, part: { v: 1, day: d, at, u } };
}
const users = (entries: [string, Partial<FoldInfo>][] = [['u1', {}]]) =>
  new Map(entries.map(([uid, i]) => [uid, { rd: 0, created: D0 - 10 * DAY_MS, hold: 0, exp: 0, ...i } as FoldInfo]));
const fold = (base: UsageDoc | null, parts: ReturnType<typeof part>[], now = NOON, info = users()) =>
  foldUsage(base, parts, info, now, 300, () => 'epoch1');

describe('foldUsage', () => {
  test('days at least two days old are archived; newer ones stay open', () => {
    const parts = [-3, -2, -1, 0].map((o) => part('a', day(o), { u1: row(10 ** (o + 4)) }));
    const { doc } = fold(null, parts);
    expect(doc.archivedThrough).toBe(day(-2));
    expect(doc.life.u1[0]).toBe(10 + 100);
    expect(Object.keys(doc.open.u1).sort()).toEqual([day(-1), day(0)]);
  });

  test('folding twice gives the same bytes and no change; parts expiring later change nothing', () => {
    const old = D0 - 2 * DAY_MS + HOUR; // written during that day, as real parts are
    const parts = [part('a', day(-2), { u1: row(5, old) }, old), part('b', day(-2), { u1: row(7, old) }, old), part('a', day(0), { u1: row(1) })];
    const first = fold(null, parts);
    const again = fold(first.doc, parts);
    expect(again.changed).toBe(false);
    expect(canonical(again.doc)).toBe(canonical(first.doc));
    expect(again.doc.life.u1[0]).toBe(12);
    const expired = fold(first.doc, parts.slice(2));
    expect(expired.changed).toBe(false);
  });

  test('a part written late, inside the two-day grace, is counted once', () => {
    const early = fold(null, [part('a', day(-1), { u1: row(10) })]);
    const late = [part('a', day(-1), { u1: row(10) }), part('b', day(-1), { u1: row(4) })];
    const next = fold(early.doc, late);
    expect(next.doc.open.u1[day(-1)][0]).toBe(14);
    const archived = fold(next.doc, late, NOON + DAY_MS);
    expect(archived.doc.life.u1[0]).toBe(14);
    expect(fold(archived.doc, late, NOON + 2 * DAY_MS).doc.life.u1[0]).toBe(14);
  });

  test('lifetime plus open never goes down as days archive', () => {
    const parts = [-4, -3, -2, -1, 0].map((o) => part('a', day(o), { u1: row(1 + o + 4) }));
    let doc: UsageDoc | null = null;
    let last = 0;
    for (let h = 0; h < 96; h += 6) {
      doc = fold(doc, parts, NOON + h * HOUR).doc;
      const total = (doc.life.u1?.[0] ?? 0) + Object.values(doc.open.u1 ?? {}).reduce((s, t) => s + t[0], 0);
      expect(total).toBeGreaterThanOrEqual(last);
      last = total;
    }
    expect(last).toBe(1 + 2 + 3 + 4 + 5);
  });

  test('first is the earliest, last the latest, devices the most seen in the last two hours', () => {
    const parts = [
      part('a', day(0), { u1: [1, 0, 1, NOON - 5 * HOUR, NOON - 4 * HOUR, 7] }, NOON - 4 * HOUR),
      part('b', day(0), { u1: [1, 0, 1, NOON - 3 * HOUR, NOON - HOUR, 2] }, NOON - HOUR),
    ];
    const { doc } = fold(null, parts);
    expect(doc.first.u1).toBe(NOON - 5 * HOUR);
    expect(doc.last.u1).toBe(NOON - HOUR);
    expect(doc.dev.u1).toBe(2);
  });

  test('the flush interval spreads the budget over the active isolates, within 10 minutes and 6 hours', () => {
    const isolates = (n: number) => Array.from({ length: n }, (_, i) => part(`i${i}`, day(0), { u1: row(1) }));
    expect(fold(null, isolates(1)).doc.flushMs).toBe(10 * 60_000);
    expect(fold(null, isolates(30)).doc.flushMs).toBe(Math.round(DAY_MS * 30 / 300));
    expect(fold(null, isolates(100)).doc.flushMs).toBe(6 * HOUR);
    expect(fold(null, isolates(30)).doc.active).toBe(30);
  });

  test('a user gone from the directory and silent for a month is dropped; the shared row never is', () => {
    const base = { ...fold(null, []).doc, life: { gone: [1, 1, 1], _shared: [2, 2, 2] }, last: { gone: NOON - 31 * DAY_MS, _shared: 0 } } as UsageDoc;
    const { doc } = fold(base, [], NOON, users([]));
    expect(doc.life.gone).toBeUndefined();
    expect(doc.life._shared).toEqual([2, 2, 2]);
  });

  test('a daily period rolls exactly at 00:00 UTC for traffic on either side of it', () => {
    const p: Principal = {
      uid: 'u1', kind: 'local', name: 'a', token: 't', on: true, exp: 0, hold: 0, rd: 1, created: D0 - 10 * DAY_MS,
      limit: 0, rq: 0, dev: 0, conc: 0, route: 'auto', uuid: 'x', th: 'y', pt: 'z',
    };
    const before = D0 - 60_000;
    const after = D0 + 60_000;
    const parts = [part('a', dayKey(before), { u1: row(100, before) }, before), part('a', dayKey(after), { u1: row(7, after) }, after)];
    const info = users([['u1', { rd: 1 }]]);
    const later = D0 + 3 * DAY_MS;
    const { doc } = foldUsage(null, parts, info, D0 + 2 * DAY_MS + HOUR, 300, () => 'e');
    expect(doc.period.u1.slice(2, 3)).toEqual([7]); // only the day after midnight is in the newest period
    expect(factsFor(p, doc, D0 + HOUR).periodUp).toBe(7);
    expect(factsFor(p, doc, later).periodUp).toBe(0);
  });
});

describe('runFold', () => {
  const cfg = (usersRev: string) => migrateConfig({ ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', usersRev });

  test('a Worker that never had users does no KV operation at all', async () => {
    const kv = new FakeKV();
    for (let i = 0; i < 24; i++) await runFold(envOf(kv), cfg(''), NOON + i * HOUR);
    expect(await freshUsage(envOf(kv), cfg(''), NOON)).toBeNull();
    expect(kv.ops).toEqual({ get: 0, put: 0, list: 0, delete: 0 });
  });

  test('writes the usage doc only when it changed', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: { v: 1, rev: 'l.a', users: [] } }, () => NOON);
    const env = envOf(kv);
    resetDirectoryCache(env);
    await kv.put(`${KV_KEYS.acctPrefix}${day(0)}:iso1`, JSON.stringify({ v: 1, day: day(0), at: NOON, u: { u1: row(5) } }));
    kv.resetOps();
    expect((await runFold(env, cfg('l.a'), NOON)).changed).toBe(true);
    expect(kv.puts.get(KV_KEYS.usage)).toBe(1);
    expect((await runFold(env, cfg('l.a'), NOON + 60_000)).changed).toBe(false);
    expect(kv.puts.get(KV_KEYS.usage)).toBe(1);
  });

  test('the panel folds lazily only when the usage is older than two hours', async () => {
    const kv = new FakeKV({ [KV_KEYS.users]: { v: 1, rev: 'l.a', users: [] } });
    const env = envOf(kv);
    resetDirectoryCache(env);
    resetUsageBase(env);
    await freshUsage(env, cfg('l.a'), NOON); // no doc yet: folds
    expect(kv.ops.list).toBe(1);
    resetUsageBase(env);
    await freshUsage(env, cfg('l.a'), NOON + HOUR);
    expect(kv.ops.list).toBe(1);
    resetUsageBase(env);
    await freshUsage(env, cfg('l.a'), NOON + 2 * HOUR + 1);
    expect(kv.ops.list).toBe(2);
  });
});
