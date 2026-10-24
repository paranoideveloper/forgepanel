// Cloudflare free-plan usage from the GraphQL Analytics API (opt-in: only with
// a bound CF_API_TOKEN + CF_ACCOUNT_ID), and the panel's 90% banner.
import { beforeEach, describe, expect, test } from 'bun:test';
import {
  accountUsage, nextUTCMidnight, resetUsageCache, sumKVOps, sumRequests, FREE_DAILY_REQUESTS,
} from '../src/deploy/analytics';
import { statsScript } from '../src/panel/statsui';

const CREDS = { accountID: 'acct-0123456789abcdef', apiToken: 'analytics-read-token' };
const NOW = new Date('2026-03-20T21:15:00Z');
const MIDNIGHT = '2026-03-20T00:00:00.000Z';

interface Seen { auth: string | null; query: string; vars: { a: string; s: string; e: string } }

/** A fake analytics API: today's and the month's requests, and today's KV ops. */
function fakeAPI(opts: { today?: number; month?: number; monthError?: string; status?: number } = {}) {
  const seen: Seen[] = [];
  const impl = (async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body)) as { query: string; variables: Seen['vars'] };
    const headers = init.headers as Record<string, string>;
    seen.push({ auth: headers.Authorization ?? null, query: body.query, vars: body.variables });
    if (opts.status && opts.status !== 200) return new Response('denied', { status: opts.status });
    if (body.query.includes('kvOperationsAdaptiveGroups')) {
      return Response.json({ data: { viewer: { accounts: [{ kvOperationsAdaptiveGroups: [
        { sum: { requests: 4100 }, dimensions: { actionType: 'read' } },
        { sum: { requests: 37 }, dimensions: { actionType: 'write' } },
        { sum: { requests: 2 }, dimensions: { actionType: 'delete' } },
      ] }] } } });
    }
    const isMonth = body.variables.s !== MIDNIGHT;
    if (isMonth && opts.monthError) return Response.json({ data: null, errors: [{ message: opts.monthError }] });
    const total = isMonth ? (opts.month ?? 900_000) : (opts.today ?? 12_345);
    // Split across two rows to prove they are summed.
    return Response.json({ data: { viewer: { accounts: [{ workersInvocationsAdaptive: [
      { sum: { requests: total - 1000 } }, { sum: { requests: 1000 } },
    ] }] } } });
  }) as unknown as typeof fetch;
  return { impl, seen };
}

beforeEach(() => resetUsageCache());

describe('parsing', () => {
  test('requests are summed across every account and row', () => {
    expect(sumRequests({ viewer: { accounts: [
      { workersInvocationsAdaptive: [{ sum: { requests: 10 } }, { sum: { requests: 5 } }] },
      { workersInvocationsAdaptive: [{ sum: { requests: 7 } }] },
    ] } })).toBe(22);
    expect(sumRequests(null)).toBe(0);
    expect(sumRequests({ viewer: { accounts: [{ workersInvocationsAdaptive: [{ sum: {} }] }] } })).toBe(0);
  });

  test('KV operations are split by action', () => {
    expect(sumKVOps({ viewer: { accounts: [{ kvOperationsAdaptiveGroups: [
      { sum: { requests: 3 }, dimensions: { actionType: 'read' } },
      { sum: { requests: 4 }, dimensions: { actionType: 'read' } },
      { sum: { requests: 2 }, dimensions: { actionType: 'write' } },
      { sum: { requests: 1 }, dimensions: { actionType: 'list' } },
    ] }] } })).toEqual({ reads: 7, writes: 2, deletes: 0, lists: 1 });
  });

  test('the daily reset is the next 00:00 UTC (03:30 in Iran)', () => {
    expect(nextUTCMidnight(NOW).toISOString()).toBe('2026-03-21T00:00:00.000Z');
    expect(nextUTCMidnight(new Date('2026-12-31T23:59:59Z')).toISOString()).toBe('2027-01-01T00:00:00.000Z');
  });
});

describe('accountUsage', () => {
  test('asks for today since 00:00 UTC, the last 30 days and KV ops, for the bound account', async () => {
    const api = fakeAPI();
    const r = await accountUsage(CREDS, NOW, api.impl);
    expect(r.today).toBe(12_345);
    expect(r.month).toBe(900_000);
    expect(r.kv).toEqual({ reads: 4100, writes: 37, deletes: 2, lists: 0 });
    expect(r.dailyLimit).toBe(FREE_DAILY_REQUESTS);
    expect(r.kvLimits.writes).toBe(1000);
    expect(r.nearLimit).toBe(false);
    expect(r.resetsAt).toBe('2026-03-21T00:00:00.000Z');
    expect(r.error).toBeUndefined();

    expect(api.seen).toHaveLength(3);
    for (const s of api.seen) {
      expect(s.auth).toBe(`Bearer ${CREDS.apiToken}`);
      expect(s.vars.a).toBe(CREDS.accountID);
      expect(s.vars.e).toBe(NOW.toISOString());
    }
    const starts = api.seen.map((s) => s.vars.s).sort();
    expect(starts).toEqual(['2026-02-19T00:00:00.000Z', MIDNIGHT, MIDNIGHT]);
  });

  test('the banner threshold is 90% of the daily cap', async () => {
    expect((await accountUsage(CREDS, NOW, fakeAPI({ today: 89_999 }).impl)).nearLimit).toBe(false);
    resetUsageCache();
    expect((await accountUsage(CREDS, NOW, fakeAPI({ today: 90_000 }).impl)).nearLimit).toBe(true);
  });

  test('one failing figure leaves the others', async () => {
    const r = await accountUsage(CREDS, NOW, fakeAPI({ monthError: 'time range exceeds retention' }).impl);
    expect(r.today).toBe(12_345);
    expect(r.month).toBeNull();
    expect(r.error).toContain('time range exceeds retention');
  });

  test('a token without the scope degrades to nulls with a reason', async () => {
    const r = await accountUsage(CREDS, NOW, fakeAPI({ status: 403 }).impl);
    expect([r.today, r.month, r.kv]).toEqual([null, null, null]);
    expect(r.nearLimit).toBe(false);
    expect(r.error).toContain('403');
  });

  test('results are cached in memory for a minute, per account', async () => {
    const api = fakeAPI();
    await accountUsage(CREDS, NOW, api.impl);
    await accountUsage(CREDS, new Date(NOW.getTime() + 59_000), api.impl);
    expect(api.seen).toHaveLength(3);
    await accountUsage(CREDS, new Date(NOW.getTime() + 61_000), api.impl);
    expect(api.seen).toHaveLength(6);
    await accountUsage({ ...CREDS, accountID: 'another-account' }, new Date(NOW.getTime() + 62_000), api.impl);
    expect(api.seen).toHaveLength(9);
  });
});

describe('panel banner', () => {
  const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
  const client = new Function('esc', statsScript() + '; return { usageBannerText, statusTiles };')(esc) as {
    usageBannerText: (s: unknown) => string;
    statusTiles: (s: unknown) => string[];
  };
  const usage = (today: number, nearLimit: boolean) => ({
    usage: { today, month: null, kv: null, dailyLimit: 100_000, kvLimits: { writes: 1000 }, nearLimit, resetsAt: 'x' },
  });

  test('appears only past 90%, and says when service comes back', () => {
    expect(client.usageBannerText(usage(50_000, false))).toBe('');
    expect(client.usageBannerText({})).toBe('');
    const text = client.usageBannerText(usage(93_500, true));
    expect(text).toContain('93٪');
    expect(text).toContain('۳:۳۰');
    expect(text).toContain('UTC');
  });

  test('the request tile is a meter against the daily cap', () => {
    const tiles = client.statusTiles(usage(93_500, true)).join('');
    expect(tiles).toContain('93,500 / 100k');
    expect(tiles).toContain('class="stat bad"');
    expect(tiles).toContain('width:93%');
  });

  test('without a bound token there are no usage tiles at all', () => {
    expect(client.statusTiles({ usage: null }).join('')).not.toContain('درخواست');
  });
});
