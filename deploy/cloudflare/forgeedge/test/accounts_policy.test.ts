// The one verdict every surface uses. Pure, so every boundary is pinned here:
// caps at limit-1/limit/limit+1, expiry to the millisecond, periods at exactly
// 00:00 UTC, a manual reset, and the feed and shared special cases.
import { describe, expect, test } from 'bun:test';
import {
  DAY_MS, dayKey, dayNumOfKey, effectiveExp, factsFor, nextReset, periodIndex, statusView, userState, userinfo,
} from '../src/accounts/policy';
import type { Principal, UsageDoc } from '../src/accounts/types';
import { emptyUsageDoc } from '../src/accounts/fold';

const T0 = Date.UTC(2026, 9, 1); // 2026-10-01 00:00 UTC
const GB = 1024 ** 3;

function local(over: Partial<Principal> = {}): Principal {
  return {
    uid: 'u1', kind: 'local', name: 'a', token: 't', on: true, exp: 0, hold: 0, rd: 0, created: T0,
    limit: 0, rq: 0, dev: 0, conc: 0, route: 'auto', uuid: 'x', th: 'y', pt: 'z', ...over,
  };
}

function base(over: Partial<UsageDoc> = {}): UsageDoc {
  return { ...emptyUsageDoc('ep1'), ...over };
}

const state = (p: Principal, b: UsageDoc | null, now: number) => userState(p, factsFor(p, b, now), now);

describe('days', () => {
  test('a day key round-trips and starts at 00:00 UTC', () => {
    expect(dayKey(T0)).toBe('20261001');
    expect(dayKey(T0 - 1)).toBe('20260930');
    expect(dayNumOfKey('20261001') * DAY_MS).toBe(T0);
  });

  test('periods of 1, 7 and 30 days turn over at exactly 00:00 UTC', () => {
    const anchor = T0 / DAY_MS;
    for (const rd of [1, 7, 30]) {
      expect(periodIndex(anchor + rd - 1, anchor, rd)).toBe(0);
      expect(periodIndex(anchor + rd, anchor, rd)).toBe(1);
    }
    expect(periodIndex(anchor + 75, anchor, 30)).toBe(2); // an idle gap of several periods
    expect(periodIndex(anchor + 999, anchor, 0)).toBe(0);
  });
});

describe('userState', () => {
  test('disabled wins over everything', () => {
    expect(state(local({ on: false, exp: T0 - 1 }), null, T0)).toBe('disabled');
  });

  test('expiry is exact to the millisecond', () => {
    const p = local({ exp: T0 + 5000 });
    expect(state(p, null, T0 + 4999)).toBe('active');
    expect(state(p, null, T0 + 5000)).toBe('expired');
  });

  test('start on first connect: not started, then started, then expired', () => {
    const p = local({ hold: 3 });
    expect(state(p, null, T0)).toBe('not_started');
    const seen = base({ first: { u1: T0 + 1000 } });
    expect(state(p, seen, T0 + DAY_MS)).toBe('active');
    expect(effectiveExp(p, T0 + 1000)).toBe(T0 + 1000 + 3 * DAY_MS);
    expect(state(p, seen, T0 + 1000 + 3 * DAY_MS)).toBe('expired');
  });

  test('the data cap at limit-1, limit and limit+1', () => {
    const p = local({ limit: 1000 });
    for (const [used, want] of [[999, 'active'], [1000, 'limited'], [1001, 'limited']] as const) {
      const b = base({ open: { u1: { [dayKey(T0)]: [used, 0, 1] } } });
      expect(state(p, b, T0 + 1000)).toBe(want);
    }
  });

  test('the request cap at rq-1, rq and rq+1', () => {
    const p = local({ rq: 3 });
    for (const [conns, want] of [[2, 'active'], [3, 'requests'], [4, 'requests']] as const) {
      expect(state(p, base({ open: { u1: { [dayKey(T0)]: [0, 0, conns] } } }), T0 + 1000)).toBe(want);
    }
  });

  test('this isolate\'s unflushed bytes count too', () => {
    const p = local({ limit: 1000 });
    const f = factsFor(p, base({ open: { u1: { [dayKey(T0)]: [600, 0, 1] } } }), T0 + 1, { up: 0, down: 400, conns: 0, first: 0, last: 0 });
    expect(userState(p, f, T0 + 1)).toBe('limited');
  });

  test('a new period starts at 0 with no fold having run, and a manual reset subtracts until it ends', () => {
    const p = local({ limit: 10 * GB, rd: 30 });
    const day29 = dayKey(T0 + 29 * DAY_MS);
    const b = base({ period: { u1: [0, 30, 6 * GB, 4 * GB, 5] }, open: { u1: { [day29]: [1, 0, 1] } } });
    expect(state(p, b, T0 + 29 * DAY_MS + 1)).toBe('limited');
    expect(state(p, b, T0 + 30 * DAY_MS)).toBe('active'); // 00:00 of day 30 = period 1
    const reset = local({ limit: 10 * GB, rd: 30, rz: { p: 0, up: 6 * GB, down: 4 * GB, conns: 5 } });
    expect(state(reset, b, T0 + 29 * DAY_MS + 1)).toBe('active');
  });

  test('changing the reset period relabels the accumulator without zeroing it', () => {
    const b = base({ period: { u1: [3, 7, 500, 500, 2] } });
    const f = factsFor(local({ rd: 30 }), b, T0 + 40 * DAY_MS);
    expect(f.periodUp + f.periodDown).toBe(1000);
  });

  test('a feed user\'s cap counts edge bytes only when the feed acked them under this epoch', () => {
    const feed: Principal = { ...local({ kind: 'feed', uid: 'f:9', limit: 1000 }), used: 900 };
    const b = base({ life: { 'f:9': [200, 0, 1] } });
    expect(state(feed, b, T0)).toBe('active'); // no ack: the VPS enforces
    expect(state({ ...feed, acked: 0, ackedEpoch: 'ep1' }, b, T0)).toBe('limited');
    expect(state({ ...feed, acked: 150, ackedEpoch: 'ep1' }, b, T0)).toBe('active');
    expect(state({ ...feed, acked: 0, ackedEpoch: 'old' }, b, T0)).toBe('active');
  });

  test('the shared credential is always active', () => {
    const shared = local({ kind: 'shared', uid: '_shared' });
    expect(state(shared, base({ life: { _shared: [1e15, 1e15, 1e9] } }), T0)).toBe('active');
  });
});

describe('what the user sees', () => {
  test('userinfo carries this period, the cap and the expiry', () => {
    const p = local({ limit: 5 * GB, exp: T0 + 10 * DAY_MS });
    const f = factsFor(p, base({ open: { u1: { [dayKey(T0)]: [100, 200, 3] } } }), T0 + 1);
    expect(userinfo(p, f)).toBe(`upload=100; download=200; total=${5 * GB}; expire=${(T0 + 10 * DAY_MS) / 1000}`);
  });

  test('the status view counts days left and the next reset', () => {
    const p = local({ exp: T0 + 10 * DAY_MS, rd: 7 });
    const v = statusView(p, factsFor(p, null, T0 + DAY_MS / 2), T0 + DAY_MS / 2);
    expect(v.daysLeft).toBe(10);
    expect(v.nextReset).toBe(T0 + 7 * DAY_MS);
    expect(nextReset(local(), 0, T0)).toBe(0);
    const held = statusView(local({ hold: 5 }), factsFor(local({ hold: 5 }), null, T0), T0);
    expect([held.state, held.holdDays, held.daysLeft]).toEqual(['not_started', 5, null]);
  });
});
