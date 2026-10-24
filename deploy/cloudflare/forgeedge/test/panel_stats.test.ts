// The live figures in /api/status: sockets from the limiter (this isolate only),
// the feed's traffic, Cloudflare usage when a token is bound, and the entry
// count — which must equal what the subscription actually serves.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { legacyPasswordHash } from '../src/common/password';
import { admitIP, resetLimiter } from '../src/protocols/limits';
import { resetUsageCache } from '../src/deploy/analytics';
import { assembleNodes } from '../src/sub';
import { statsScript } from '../src/panel/statsui';
import type { CanonicalFeed } from '../src/edge/feed';

const PATH = 'abcdefghjkmnpqrs23456789';
const TOKEN = 'deploy-push-token-0123456789';
const HOST = 'w.example';

function makeKV(seed: Record<string, unknown>) {
  const store = new Map<string, string>();
  for (const [k, v] of Object.entries(seed)) store.set(k, JSON.stringify(v));
  return {
    async get(key: string, opts?: { type?: string }) {
      const raw = store.get(key);
      if (raw === undefined) return null;
      return opts?.type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) { store.set(key, value); },
    async delete(key: string) { store.delete(key); },
  };
}

const baseCfg = (): EdgeConfig => ({
  ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't', wsPathSalt: 's',
  cleanIPs: ['192.0.2.10', '192.0.2.11'],
});

function envWith(opts: { cfg?: Partial<EdgeConfig>; feed?: CanonicalFeed; vars?: Record<string, string> } = {}) {
  const cfg = { ...baseCfg(), ...opts.cfg };
  const secrets = {
    securePath: PATH, sessionKey: 'session-key-1', feedPushToken: TOKEN,
    adminSalt: 'salt', adminHash: legacyPasswordHash('salt', 'owner-password-123'), createdAt: 'x', rotatedAt: 'x',
  };
  const seed: Record<string, unknown> = {
    [KV_KEYS.config]: cfg, [KV_KEYS.secrets]: secrets,
    [KV_KEYS.cleanIPs]: { entries: ['192.0.2.20', '192.0.2.21', '192.0.2.22'], updatedAt: 'x', sources: [] },
  };
  if (opts.feed) seed[KV_KEYS.feed] = opts.feed;
  return { env: { KV: makeKV(seed), ...opts.vars } as never, cfg };
}

const feedOf = (users: CanonicalFeed['users']): CanonicalFeed => ({ version: 1, generated_at: 'x', users });
const vpsNode = (n: number) => ({ protocol: 'vless', address: `192.0.2.${100 + n}`, port: 443, uuid: '11111111-2222-4333-8444-555555555555', remark: `vps-${n}` });

async function status(env: never): Promise<Record<string, any>> {
  const res = await route(new Request(`https://${HOST}/${PATH}/api/status`, {
    headers: { Authorization: `Bearer ${TOKEN}` },
  }), env);
  expect(res.status).toBe(200);
  return ((await res.json()) as { body: Record<string, any> }).body;
}

async function renderedLinks(env: never, token = ''): Promise<number> {
  const res = await route(new Request(`https://${HOST}/${PATH}/sub/${token}?format=links`), env);
  expect(res.status).toBe(200);
  return (await res.text()).split('\n').filter(Boolean).length;
}

// DoH for the Worker's own host answers one documentation address; the
// analytics API answers fixed figures; everything else (deploy status) fails.
const realFetch = globalThis.fetch;
beforeEach(() => {
  resetLimiter();
  resetUsageCache();
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.includes('type=A') && !url.includes('type=AAAA')) {
      return Response.json({ Answer: [{ type: 1, data: '192.0.2.1' }] });
    }
    if (url.includes('type=AAAA')) return Response.json({ Answer: [] });
    if (url.endsWith('/graphql')) {
      const q = String(JSON.parse(String(init?.body)).query);
      if (q.includes('kvOperations')) return Response.json({ data: { viewer: { accounts: [{ kvOperationsAdaptiveGroups: [] }] } } });
      return Response.json({ data: { viewer: { accounts: [{ workersInvocationsAdaptive: [{ sum: { requests: 95_000 } }] }] } } });
    }
    return Response.json({ success: false, errors: [{ message: 'not in this test' }] }, { status: 403 });
  }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('live sockets', () => {
  test('come from the limiter of this isolate', async () => {
    const { env, cfg } = envWith();
    for (let i = 0; i < 3; i++) expect(admitIP('192.0.2.50', cfg.limits).ok).toBe(true);
    expect(admitIP('192.0.2.51', cfg.limits).ok).toBe(true);
    expect((await status(env)).live).toEqual({ sockets: 4, ips: 2 });
  });

  test('are absent when the limiter is off, because it then counts nothing', async () => {
    const { env } = envWith({ cfg: { limits: { ...defaultConfig().limits, enabled: false } } });
    expect((await status(env)).live).toBeNull();
  });
});

describe('traffic', () => {
  test('sums used_traffic over the feed and leaves the edge-bytes hook empty', async () => {
    const { env } = envWith({ feed: feedOf([
      { id: 'a', sub_token: 'tok-a', enabled: true, used_traffic: 1000, nodes: [] },
      { id: 'b', sub_token: 'tok-b', enabled: false, used_traffic: 2500, nodes: [] },
      { id: 'c', sub_token: 'tok-c', enabled: true, nodes: [] },
    ]) });
    expect((await status(env)).traffic).toEqual({ users: 3, usedBytes: 3500, edgeBytes: null });
  });
});

describe('entry count', () => {
  test('equals the assembled nodes and the lines the shared subscription serves', async () => {
    const { env, cfg } = envWith();
    const e = (await status(env)).entries;
    const nodes = await assembleNodes({ env, cfg, secrets: {} as never, host: HOST }, null);
    expect(e.scope).toBe('shared');
    expect(e.nodes).toBe(nodes.length);
    expect(e.links).toBe(await renderedLinks(env));
    expect(e.nodes).toBeGreaterThan(10);
    expect(e.warnAbove).toBe(100);
  });

  test('counts the patterned copies when the default serves both', async () => {
    const { env } = envWith({ cfg: { subPattern: 'both' } });
    const e = (await status(env)).entries;
    expect(e.links).toBeGreaterThan(e.nodes);
    expect(e.links).toBe(await renderedLinks(env));
  });

  test('with users in the feed it is the biggest subscriber\'s subscription', async () => {
    const { env } = envWith({ feed: feedOf([
      { id: 'a', sub_token: 'tok-a', enabled: true, nodes: [vpsNode(1)] as never },
      { id: 'b', sub_token: 'tok-b', enabled: true, nodes: [vpsNode(2), vpsNode(3), vpsNode(4)] as never },
    ]) });
    const e = (await status(env)).entries;
    expect(e.scope).toBe('largest-user');
    expect(e.links).toBe(await renderedLinks(env, 'tok-b'));
    expect(e.links).toBe(await renderedLinks(env, 'tok-a') + 2);
  });
});

describe('Cloudflare usage', () => {
  test('is absent without a bound token', async () => {
    const { env } = envWith();
    expect((await status(env)).usage).toBeNull();
  });

  test('is read when CF_API_TOKEN and CF_ACCOUNT_ID are bound', async () => {
    const { env } = envWith({ vars: { CF_API_TOKEN: 'analytics-read-token', CF_ACCOUNT_ID: 'acct-0123' } });
    const u = (await status(env)).usage;
    expect(u.today).toBe(95_000);
    expect(u.nearLimit).toBe(true);
    expect(u.kv).toEqual({ reads: 0, writes: 0, deletes: 0, lists: 0 });
  });
});

describe('overview tiles', () => {
  const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
  const client = new Function('esc', statsScript() + '; return { statusTiles, cleanIPTile };')(esc) as {
    statusTiles: (s: unknown) => string[];
    cleanIPTile: (d: unknown, s: unknown) => string;
  };

  test('the clean-IP tile counts the auto store, not only the manual list', () => {
    const html = client.cleanIPTile({ cleanIPs: ['192.0.2.10', '192.0.2.11'] }, { cleanIPs: { count: 120 } });
    expect(html).toContain('>122<');
    expect(html).toContain('دستی 2 · خودکار 120');
  });

  test('the entry tile warns above 100 entries', () => {
    const ok = client.statusTiles({ entries: { nodes: 40, links: 40, scope: 'shared', warnAbove: 100 } }).join('');
    expect(ok).toContain('class="stat ok"');
    const many = client.statusTiles({ entries: { nodes: 150, links: 150, scope: 'shared', warnAbove: 100 } }).join('');
    expect(many).toContain('class="stat warn"');
    expect(many).toContain('هنگ');
  });

  test('live sockets are labelled as this instance only, and approximate', () => {
    const html = client.statusTiles({ live: { sockets: 7, ips: 3 } }).join('');
    expect(html).toContain('>7<');
    expect(html).toContain('تقریبی');
  });
});
