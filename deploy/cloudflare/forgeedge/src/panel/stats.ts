/**
 * The live figures in `/api/status`: Cloudflare usage, sockets, traffic, and
 * how many entries the subscription actually holds.
 *
 * All read-only and none of it touches KV for writing. Each part degrades to
 * null on its own, so a slow DoH upstream or an analytics token without the
 * scope never costs the panel its overview.
 */

import type { CanonicalFeed, FeedUser } from '../edge/feed';
import { assembleNodes } from '../sub';
import { renderLinks } from '../export/subscription';
import { limiterSnapshot } from '../protocols/limits';
import { accountUsage, type UsageReport } from '../deploy/analytics';
import type { CfCredentials } from '../deploy/cloudflare';
import type { PanelContext } from './handler';
import { loadUsageBase } from '../accounts/fold';
import type { UsageDoc } from '../accounts/types';

/** Past this many entries a subscription starts to hang mobile clients. */
export const ENTRY_WARN_ABOVE = 100;
const ENTRY_TIMEOUT_MS = 4_000;

export interface LiveSockets {
  /** Edge-terminated sockets open in THIS isolate. */
  sockets: number;
  /** Distinct client IPs this isolate is tracking. */
  ips: number;
}

export interface TrafficStats {
  /** Users in the feed. */
  users: number;
  /** Sum of the feed's used_traffic: the panel's own accounting, in bytes. */
  usedBytes: number;
  /** Bytes the edge itself carried (accounts/fold.ts); null on a Worker without users. */
  edgeBytes: number | null;
}

export interface EntryCount {
  /** Nodes assembled for the subscription. */
  nodes: number;
  /** Lines in the default links/v2ray rendering (a patterned copy counts). */
  links: number;
  /**
   * `shared`: the token-less link, served while the feed has no users.
   * `largest-user`: the subscriber with the most VPS nodes of their own.
   */
  scope: 'shared' | 'largest-user';
  warnAbove: number;
}

export interface PanelStats {
  usage: UsageReport | null;
  live: LiveSockets | null;
  traffic: TrafficStats;
  entries: EntryCount | null;
}

/**
 * The bytes the edge itself carried, from the folded per-user accounting
 * (accounts/fold.ts): lifetime plus the days not archived yet. Null on a Worker
 * that never had users, which meters nothing.
 */
export function edgeUsageBytes(base: UsageDoc | null): number | null {
  if (!base) return null;
  let n = 0;
  for (const t of Object.values(base.life)) n += t[0] + t[1];
  for (const days of Object.values(base.open)) for (const t of Object.values(days)) n += t[0] + t[1];
  return n;
}

/**
 * Sockets open in this isolate. Approximate by construction: the status call
 * lands in one isolate, the connections may live in others, and Backend Mode
 * sockets are never counted (protocols/limits.ts says why). Null when the
 * limiter is off, because it then tracks nothing.
 */
export function liveSockets(limitsEnabled: boolean): LiveSockets | null {
  if (!limitsEnabled) return null;
  const snap = limiterSnapshot();
  return { sockets: snap.totalLive, ips: snap.ips };
}

export function trafficStats(feed: CanonicalFeed, base: UsageDoc | null = null): TrafficStats {
  let usedBytes = 0;
  for (const u of feed.users) {
    if (typeof u.used_traffic === 'number' && Number.isFinite(u.used_traffic) && u.used_traffic > 0) {
      usedBytes += u.used_traffic;
    }
  }
  return { users: feed.users.length, usedBytes, edgeBytes: edgeUsageBytes(base) };
}

/**
 * The entries the subscription will hold, counted by building it.
 *
 * With users in the feed the token-less link is empty (sub.ts), so the figure
 * that matters is the biggest subscriber's: the same edge entries plus their own
 * VPS nodes.
 */
export async function entryCount(ctx: PanelContext, feed: CanonicalFeed): Promise<EntryCount> {
  let user: FeedUser | null = null;
  for (const u of feed.users) {
    if (u.enabled && (!user || u.nodes.length > user.nodes.length)) user = u;
  }
  const scope = feed.users.length ? 'largest-user' : 'shared';
  if (scope === 'largest-user' && !user) return { nodes: 0, links: 0, scope, warnAbove: ENTRY_WARN_ABOVE };

  const nodes = await assembleNodes(ctx, user, feed);
  const links = renderLinks({ cfg: ctx.cfg, nodes, title: ctx.cfg.subTitle, pattern: ctx.cfg.subPattern ?? 'off' })
    .split('\n').filter(Boolean).length;
  return { nodes: nodes.length, links, scope, warnAbove: ENTRY_WARN_ABOVE };
}

/** Resolve to null instead of waiting past `ms` (a hung DoH upstream, say). */
function within<T>(p: Promise<T>, ms: number): Promise<T | null> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), ms);
    p.then(
      (v) => { clearTimeout(timer); resolve(v); },
      () => { clearTimeout(timer); resolve(null); },
    );
  });
}

export async function panelStats(
  ctx: PanelContext, feed: CanonicalFeed, creds: CfCredentials | null,
): Promise<PanelStats> {
  const [usage, entries, base] = await Promise.all([
    creds ? accountUsage(creds) : Promise.resolve(null),
    within(entryCount(ctx, feed), ENTRY_TIMEOUT_MS),
    loadUsageBase(ctx.env, ctx.cfg),
  ]);
  return {
    usage,
    live: liveSockets(ctx.cfg.limits?.enabled === true),
    traffic: trafficStats(feed, base),
    entries,
  };
}
