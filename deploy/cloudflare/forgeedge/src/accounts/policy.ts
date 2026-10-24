/**
 * Account policy: one pure verdict used by the data path, the subscription,
 * the panel and the status page, so they can never disagree about a user.
 *
 * Time is in UTC days. 00:00 UTC is 03:30 in Tehran and the moment Cloudflare's
 * daily quotas reset, so a period boundary, a quota reset and a usage day all
 * line up. Periods are counted from an anchor day: the creation day, or the
 * first-connect day for a user whose validity starts on first connect.
 *
 * A period's usage is computed on read: archived period sums, plus the days not
 * archived yet that fall in the current period, plus this isolate's unflushed
 * delta, minus a manual reset snapshot. Nothing has to run at midnight for a
 * new period to start at 0.
 */

import type { Principal, StatusView, UsageDoc, UsageFacts, UserState } from './types';

export const DAY_MS = 86_400_000;

export function dayNum(ms: number): number {
  return Math.floor(ms / DAY_MS);
}

/** YYYYMMDD of a UTC instant. */
export function dayKey(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10).replace(/-/g, '');
}

export function dayNumOfKey(key: string): number {
  return dayNum(Date.UTC(Number(key.slice(0, 4)), Number(key.slice(4, 6)) - 1, Number(key.slice(6, 8))));
}

/** The expiry in force: a fixed date, or `hold` days from the first connect. 0 = never. */
export function effectiveExp(p: Principal, first: number): number {
  if (p.exp) return p.exp;
  if (p.hold && first) return first + p.hold * DAY_MS;
  return 0;
}

/** The day periods count from. */
export function anchorDay(p: Pick<Principal, 'hold' | 'exp' | 'created'>, first: number): number {
  return dayNum(p.hold && !p.exp && first ? first : p.created);
}

/** Which period a day falls in; every day is period 0 when nothing resets. */
export function periodIndex(day: number, anchor: number, rd: number): number {
  return rd > 0 ? Math.floor((day - anchor) / rd) : 0;
}

/** Epoch ms of the next reset, 0 when the user never resets. */
export function nextReset(p: Principal, first: number, now: number): number {
  if (p.rd <= 0) return 0;
  const anchor = anchorDay(p, first);
  return (anchor + (periodIndex(dayNum(now), anchor, p.rd) + 1) * p.rd) * DAY_MS;
}

/** This isolate's part of the picture: what it has not flushed yet, and when it first saw the user. */
export interface LocalDelta {
  up: number;
  down: number;
  conns: number;
  first: number;
  last: number;
}

/** Everything the policy needs, from the folded base plus this isolate's unflushed delta. */
export function factsFor(p: Principal, base: UsageDoc | null, now: number, local?: LocalDelta): UsageFacts {
  const uid = p.uid;
  const firsts = [base?.first[uid] ?? 0, local?.first ?? 0].filter((t) => t > 0);
  const first = firsts.length ? Math.min(...firsts) : 0;
  const anchor = anchorDay(p, first);
  const cur = periodIndex(dayNum(now), anchor, p.rd);

  let up = 0;
  let down = 0;
  let conns = 0;
  // An accumulator written under another reset period is relabelled to the
  // current one, not zeroed: changing rd takes effect at the next boundary.
  const acc = base?.period[uid];
  if (acc && (acc[0] === cur || acc[1] !== p.rd)) {
    up += acc[2];
    down += acc[3];
    conns += acc[4];
  }
  let lifeBytes = 0;
  const life = base?.life[uid];
  if (life) lifeBytes += life[0] + life[1];
  for (const [day, t] of Object.entries(base?.open[uid] ?? {})) {
    lifeBytes += t[0] + t[1];
    if (periodIndex(dayNumOfKey(day), anchor, p.rd) !== cur) continue;
    up += t[0];
    down += t[1];
    conns += t[2];
  }
  if (local) {
    up += local.up;
    down += local.down;
    conns += local.conns;
    lifeBytes += local.up + local.down;
  }
  if (p.rz && p.rz.p === cur) {
    up = Math.max(0, up - p.rz.up);
    down = Math.max(0, down - p.rz.down);
    conns = Math.max(0, conns - p.rz.conns);
  }
  return {
    epoch: base?.epoch ?? '', first, periodUp: up, periodDown: down, periodConns: conns, lifeBytes,
    last: Math.max(base?.last[uid] ?? 0, local?.last ?? 0),
  };
}

/**
 * A feed user's cap belongs to the VPS. The edge enforces it only when the feed
 * says which of the edge's bytes it already merged, under the edge's current
 * usage epoch; otherwise the same bytes could be counted twice.
 */
function feedAcked(p: Principal, f: UsageFacts): boolean {
  return p.acked !== undefined && !!f.epoch && p.ackedEpoch === f.epoch;
}

/** Bytes a principal has used against its cap. */
export function usedBytes(p: Principal, f: UsageFacts): number {
  if (p.kind === 'feed') return (p.used ?? 0) + (feedAcked(p, f) ? Math.max(0, f.lifeBytes - (p.acked ?? 0)) : 0);
  return f.periodUp + f.periodDown;
}

/** Bytes left under the cap the edge enforces for this principal; null when it enforces none. */
export function remaining(p: Principal, f: UsageFacts): number | null {
  const capped = p.kind === 'feed' ? p.limit > 0 && feedAcked(p, f) : p.limit > 0;
  return capped ? p.limit - usedBytes(p, f) : null;
}

export function userState(p: Principal, f: UsageFacts, now: number): UserState {
  if (!p.on) return 'disabled';
  const exp = effectiveExp(p, f.first);
  if (exp && now >= exp) return 'expired';
  const left = remaining(p, f);
  if (left !== null && left <= 0) return 'limited';
  if (p.rq > 0 && f.periodConns >= p.rq) return 'requests';
  if (p.kind === 'local' && p.hold && !p.exp && !f.first) return 'not_started';
  return 'active';
}

/** States that admit a connection. */
export function admits(state: UserState): boolean {
  return state === 'active' || state === 'not_started';
}

/** The Subscription-Userinfo header for a principal: this period's traffic, the cap and the expiry. */
export function userinfo(p: Principal, f: UsageFacts): string {
  const exp = effectiveExp(p, f.first);
  return `upload=${f.periodUp}; download=${f.periodDown}; total=${p.limit}; expire=${exp ? Math.floor(exp / 1000) : 0}`;
}

export function statusView(p: Principal, f: UsageFacts, now: number): StatusView {
  const state = userState(p, f, now);
  const exp = effectiveExp(p, f.first);
  return {
    state,
    used: usedBytes(p, f),
    limit: p.limit,
    daysLeft: exp ? Math.max(0, Math.ceil((exp - now) / DAY_MS)) : null,
    holdDays: state === 'not_started' ? p.hold : 0,
    nextReset: nextReset(p, f.first, now),
    lastSeen: f.last,
  };
}
