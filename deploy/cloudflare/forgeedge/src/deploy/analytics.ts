/**
 * Cloudflare free-plan usage, read from the GraphQL Analytics API.
 *
 * The Workers free plan stops answering at 100,000 requests a day, counted
 * across the WHOLE account, and resets at 00:00 UTC — 03:30 in Iran, which
 * keeps no daylight saving. That cut-off is the usual reason a working config
 * "dies at night", so the panel shows how close today is.
 *
 * Opt-in like the rest of this directory: it runs only when the Worker has
 * `CF_API_TOKEN` + `CF_ACCOUNT_ID` bound, and the token needs Account
 * Analytics:Read. Bot-deployed Workers have neither (the bot reads the same
 * figure itself), so the panel simply shows nothing there.
 *
 * Each figure is its own query so one failing — a token without the scope, a
 * 30-day window the account's retention does not cover — leaves the others.
 * The result is cached in isolate memory, never KV: a panel refresh must not
 * spend the 1,000 writes a day, and the analytics API is rate-limited.
 */

import { safeError } from '../common/http';
import type { CfCredentials } from './cloudflare';

export const FREE_DAILY_REQUESTS = 100_000;
/** Free-plan KV operations per day, account-wide, also reset at 00:00 UTC. */
export const FREE_KV_DAILY: KVOps = { reads: 100_000, writes: 1_000, deletes: 1_000, lists: 1_000 };
/** Share of the daily request cap past which the panel raises its banner. */
export const NEAR_LIMIT = 0.9;

const GRAPHQL = 'https://api.cloudflare.com/client/v4/graphql';
const CACHE_MS = 60_000;
const TIMEOUT_MS = 5_000;

export interface KVOps { reads: number; writes: number; deletes: number; lists: number }

export interface UsageReport {
  /** Worker requests since 00:00 UTC, account-wide; null when unreadable. */
  today: number | null;
  /** Worker requests over the last 30 days. */
  month: number | null;
  /** KV operations since 00:00 UTC. */
  kv: KVOps | null;
  dailyLimit: number;
  kvLimits: KVOps;
  /** At or above NEAR_LIMIT of the daily cap. */
  nearLimit: boolean;
  /** The next 00:00 UTC. */
  resetsAt: string;
  fetchedAt: string;
  /** The first failure, when any figure is missing. */
  error?: string;
}

const REQUESTS_QUERY =
  'query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){' +
  'workersInvocationsAdaptive(limit:10000,filter:{datetime_geq:$s,datetime_leq:$e}){sum{requests}}}}}';

const KV_QUERY =
  'query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){' +
  'kvOperationsAdaptiveGroups(limit:100,filter:{datetime_geq:$s,datetime_leq:$e}){sum{requests}dimensions{actionType}}}}}';

interface RequestsData {
  viewer?: { accounts?: { workersInvocationsAdaptive?: { sum?: { requests?: number } }[] }[] };
}
interface KVData {
  viewer?: { accounts?: { kvOperationsAdaptiveGroups?: { sum?: { requests?: number }; dimensions?: { actionType?: string } }[] }[] };
}

/** Sum every row of every account, as the Go client does. */
export function sumRequests(data: RequestsData | null | undefined): number {
  let total = 0;
  for (const a of data?.viewer?.accounts ?? []) {
    for (const r of a.workersInvocationsAdaptive ?? []) total += Number(r.sum?.requests) || 0;
  }
  return total;
}

export function sumKVOps(data: KVData | null | undefined): KVOps {
  const ops: KVOps = { reads: 0, writes: 0, deletes: 0, lists: 0 };
  for (const a of data?.viewer?.accounts ?? []) {
    for (const g of a.kvOperationsAdaptiveGroups ?? []) {
      const n = Number(g.sum?.requests) || 0;
      const kind = (g.dimensions?.actionType ?? '').toLowerCase();
      if (kind.startsWith('read')) ops.reads += n;
      else if (kind.startsWith('write')) ops.writes += n;
      else if (kind.startsWith('delete')) ops.deletes += n;
      else if (kind.startsWith('list')) ops.lists += n;
    }
  }
  return ops;
}

export function nextUTCMidnight(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
}

async function graphql<T>(
  creds: CfCredentials, query: string, start: Date, end: Date, fetchImpl: typeof fetch,
): Promise<T> {
  const res = await fetchImpl(GRAPHQL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${creds.apiToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      query,
      variables: { a: creds.accountID, s: start.toISOString(), e: end.toISOString() },
    }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  type Envelope = { data?: T; errors?: { message?: string }[] };
  const out = (await res.json().catch(() => null)) as Envelope | null;
  if (!res.ok || !out) throw new Error(`analytics API answered ${res.status}`);
  if (out.errors?.length) throw new Error(`analytics: ${out.errors[0].message ?? 'error'}`);
  return out.data as T;
}

// Only finished reports are kept, never a pending promise: a promise settled by
// one request's I/O must not be awaited by another.
let cache: { key: string; at: number; report: UsageReport } | null = null;

export async function accountUsage(
  creds: CfCredentials, now: Date = new Date(), fetchImpl: typeof fetch = fetch,
): Promise<UsageReport> {
  const key = creds.accountID;
  if (cache && cache.key === key && now.getTime() - cache.at < CACHE_MS) return cache.report;

  const midnight = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const monthStart = new Date(midnight.getTime() - 29 * 86_400_000);
  const errors: string[] = [];
  const settle = <T>(p: Promise<T>): Promise<T | null> =>
    p.catch((e) => { errors.push(safeError(e)); return null; });

  const [today, month, kv] = await Promise.all([
    settle(graphql<RequestsData>(creds, REQUESTS_QUERY, midnight, now, fetchImpl).then(sumRequests)),
    settle(graphql<RequestsData>(creds, REQUESTS_QUERY, monthStart, now, fetchImpl).then(sumRequests)),
    settle(graphql<KVData>(creds, KV_QUERY, midnight, now, fetchImpl).then(sumKVOps)),
  ]);

  const report: UsageReport = {
    today,
    month,
    kv,
    dailyLimit: FREE_DAILY_REQUESTS,
    kvLimits: FREE_KV_DAILY,
    nearLimit: today !== null && today >= FREE_DAILY_REQUESTS * NEAR_LIMIT,
    resetsAt: nextUTCMidnight(now).toISOString(),
    fetchedAt: now.toISOString(),
    ...(errors.length ? { error: errors[0] } : {}),
  };
  // A failure is cached too, so a token without the scope is not retried on
  // every panel refresh.
  cache = { key, at: now.getTime(), report };
  return report;
}

/** Test seam. */
export function resetUsageCache(): void {
  cache = null;
}
