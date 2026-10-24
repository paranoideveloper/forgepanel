/**
 * The fold: turns the isolates' usage parts into one usage doc.
 *
 * Every UTC day is archived exactly once, two days after it ends: its parts are
 * summed into each user's lifetime totals and into the period that contains the
 * day. Parts of a day archived already are ignored, so folding twice changes
 * nothing, and a part written late (an isolate's midnight rollover) is still in
 * time. The days not archived yet are kept as `open`, recomputed from the parts
 * on every fold. Parts expire on their own after four days.
 *
 * The fold also sets the flush interval: the write budget spread over the
 * isolates that wrote in the last day, between 10 minutes and 6 hours.
 *
 * It runs first on every cron tick, and lazily when the panel reads usage older
 * than two hours (a Worker without a cron). A Worker that never had users skips
 * it with zero KV operations, and an unchanged result is not written.
 */

import type { Env } from '../env';
import { type EdgeConfig, KV_KEYS } from '../config/schema';
import { getJSONStrict, putJSON, randomToken } from '../config/store';
import {
  DAY_MS, anchorDay, dayKey, dayNumOfKey, periodIndex,
} from './policy';
import { DEFAULT_FLUSH_MS, registry } from './usage';
import { loadDirectory } from './directory';
import type { PartDoc, Principal, Triple, UsageDoc } from './types';

const MIN_FLUSH_MS = 10 * 60_000;
const MAX_FLUSH_MS = 6 * 60 * 60_000;
const DEV_WINDOW_MS = 2 * 60 * 60_000;
const GC_AFTER_MS = 30 * DAY_MS;
const BASE_TTL_MS = 10 * 60_000;
export const LAZY_FOLD_AFTER_MS = 2 * 60 * 60_000;
/** A list page holds up to 1,000 keys; two pages are more parts than four days can produce. */
const MAX_LIST_PAGES = 2;

/** What the fold needs to know about a user to book a day into the right period. */
export type FoldInfo = Pick<Principal, 'rd' | 'created' | 'hold' | 'exp'>;

export function emptyUsageDoc(epoch: string): UsageDoc {
  return {
    v: 1, epoch, at: 0, flushMs: DEFAULT_FLUSH_MS, active: 0, archivedThrough: '',
    life: {}, period: {}, open: {}, first: {}, last: {}, dev: {},
  };
}

/** JSON with sorted keys: equal docs serialise to equal bytes. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

function add(t: Triple | undefined, up: number, down: number, conns: number): Triple {
  return t ? [t[0] + up, t[1] + down, t[2] + conns] : [up, down, conns];
}

/**
 * Fold parts into a usage doc. Pure: the same base, parts, users and clock give
 * the same doc. `parts` carry the isolate that wrote them.
 */
export function foldUsage(
  base: UsageDoc | null,
  parts: { iso: string; part: PartDoc }[],
  users: Map<string, FoldInfo>,
  now: number,
  budget: number,
  mintEpoch: () => string,
): { doc: UsageDoc; changed: boolean } {
  const doc: UsageDoc = base ? structuredClone(base) : emptyUsageDoc(mintEpoch());

  for (const { part } of parts) {
    for (const [uid, row] of Object.entries(part.u)) {
      if (row[3] > 0 && (!doc.first[uid] || row[3] < doc.first[uid])) doc.first[uid] = row[3];
      if (row[4] > (doc.last[uid] ?? 0)) doc.last[uid] = row[4];
    }
  }

  // Days to archive, oldest first; anything at or before archivedThrough was
  // archived by an earlier fold and must not be counted again.
  const cutoff = dayKey(now - 2 * DAY_MS);
  const days = new Map<string, PartDoc[]>();
  for (const { part } of parts) {
    if (doc.archivedThrough && part.day <= doc.archivedThrough) continue;
    days.set(part.day, [...(days.get(part.day) ?? []), part]);
  }
  for (const day of [...days.keys()].sort()) {
    if (day > cutoff) continue;
    for (const part of days.get(day)!) {
      for (const [uid, [up, down, conns]] of Object.entries(part.u)) {
        doc.life[uid] = add(doc.life[uid], up, down, conns);
        const info = users.get(uid);
        const rd = info?.rd ?? 0;
        const idx = info ? periodIndex(dayNumOfKey(day), anchorDay(info, doc.first[uid] ?? 0), rd) : 0;
        let acc = doc.period[uid];
        if (!acc || (acc[1] === rd && idx > acc[0])) acc = [idx, rd, 0, 0, 0];
        else if (acc[1] !== rd) acc = [idx, rd, acc[2], acc[3], acc[4]]; // relabel, keep the sums
        else if (idx < acc[0]) continue; // a day of a period already over
        doc.period[uid] = [acc[0], acc[1], acc[2] + up, acc[3] + down, acc[4] + conns];
      }
    }
    doc.archivedThrough = day;
    days.delete(day);
  }

  doc.open = {};
  for (const day of [...days.keys()].sort()) {
    for (const part of days.get(day)!) {
      for (const [uid, [up, down, conns]] of Object.entries(part.u)) {
        const byDay = (doc.open[uid] ??= {});
        byDay[day] = add(byDay[day], up, down, conns);
      }
    }
  }

  doc.dev = {};
  const isolates = new Set<string>();
  for (const { iso, part } of parts) {
    if (part.at >= now - DAY_MS) isolates.add(iso);
    if (part.at < now - DEV_WINDOW_MS) continue;
    for (const [uid, row] of Object.entries(part.u)) {
      if (row[5] > (doc.dev[uid] ?? 0)) doc.dev[uid] = row[5];
    }
  }
  doc.active = isolates.size;
  doc.flushMs = Math.min(MAX_FLUSH_MS, Math.max(MIN_FLUSH_MS, Math.round(DAY_MS * Math.max(1, doc.active) / budget)));

  // Counters of users who no longer exist and have been silent a month.
  for (const uid of new Set([...Object.keys(doc.life), ...Object.keys(doc.period), ...Object.keys(doc.first)])) {
    if (uid === '_shared' || users.has(uid) || uid in doc.open || (doc.last[uid] ?? 0) >= now - GC_AFTER_MS) continue;
    for (const m of [doc.life, doc.period, doc.first, doc.last, doc.dev]) delete (m as Record<string, unknown>)[uid];
  }

  const strip = (d: UsageDoc | null) => (d ? canonical({ ...d, at: 0 }) : '');
  const changed = strip(doc) !== strip(base);
  if (changed) doc.at = now;
  return { doc, changed };
}

/** Every usage part still in KV, with the isolate that wrote it. */
async function readParts(env: Env): Promise<{ iso: string; part: PartDoc }[]> {
  const names: string[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const res = await env.KV.list({ prefix: KV_KEYS.acctPrefix, cursor });
    names.push(...res.keys.map((k) => k.name));
    if (res.list_complete) break;
    cursor = res.cursor;
  }
  const parts = await Promise.all(names.map((n) => getJSONStrict<PartDoc>(env, n)));
  const out: { iso: string; part: PartDoc }[] = [];
  names.forEach((name, i) => {
    const part = parts[i];
    if (part && typeof part.day === 'string' && part.u && typeof part.u === 'object') {
      out.push({ iso: name.slice(name.lastIndexOf(':') + 1), part });
    }
  });
  return out;
}

const baseCache = new WeakMap<object, { doc: UsageDoc | null; at: number }>();

function rememberBase(env: Env, doc: UsageDoc | null, now: number): void {
  baseCache.set(env.KV as unknown as object, { doc, at: now });
  registry().setBase(doc, now);
}

/** Fold now. Without users ever, a no-op with zero KV operations. */
export async function runFold(env: Env, cfg: EdgeConfig, now = Date.now()): Promise<{ ran: boolean; changed: boolean; doc: UsageDoc | null }> {
  if (!cfg.usersRev) return { ran: false, changed: false, doc: null };
  const [base, parts, dir] = await Promise.all([
    getJSONStrict<UsageDoc>(env, KV_KEYS.usage), readParts(env), loadDirectory(env, cfg, now),
  ]);
  const users = new Map<string, FoldInfo>();
  for (const [uid, p] of dir.byUid) users.set(uid, p);
  const { doc, changed } = foldUsage(base, parts, users, now, cfg.accounts?.usageWriteBudget || 300, () => randomToken(6));
  if (changed) await putJSON(env, KV_KEYS.usage, doc);
  rememberBase(env, doc, now);
  return { ran: true, changed, doc };
}

/**
 * The usage doc, cached ten minutes per isolate; the base every policy verdict
 * reads. Without users ever, null and no KV operation.
 */
export async function loadUsageBase(env: Env, cfg: EdgeConfig, now = Date.now()): Promise<UsageDoc | null> {
  if (!cfg.usersRev) return null;
  const c = baseCache.get(env.KV as unknown as object);
  if (c && now - c.at < BASE_TTL_MS) return c.doc;
  let doc: UsageDoc | null;
  try {
    doc = await getJSONStrict<UsageDoc>(env, KV_KEYS.usage);
  } catch {
    doc = c?.doc ?? null; // keep the last copy through a failed read
  }
  rememberBase(env, doc, now);
  return doc;
}

/** The usage doc, folded first when it is older than two hours (no cron, or a missed one). */
export async function freshUsage(env: Env, cfg: EdgeConfig, now = Date.now()): Promise<UsageDoc | null> {
  const base = await loadUsageBase(env, cfg, now);
  if (!cfg.usersRev || (base && now - base.at < LAZY_FOLD_AFTER_MS)) return base;
  try {
    return (await runFold(env, cfg, now)).doc;
  } catch (e) {
    console.log('[forgeedge] lazy fold skipped:', e instanceof Error ? e.message : String(e));
    return base;
  }
}

/** Tests only. */
export function resetUsageBase(env: Env): void {
  baseCache.delete(env.KV as unknown as object);
}
