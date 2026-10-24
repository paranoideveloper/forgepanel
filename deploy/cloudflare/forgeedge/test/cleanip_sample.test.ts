// Per-fetch clean-IP sampling. Off by default, and then a subscription must be
// byte for byte what it was before sampling existed; on, every fetch carries
// the manual IPs first and at most N of the stored ones, drawn without bias.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { legacyPasswordHash } from '../src/common/password';
import { validateConfig } from '../src/config/validate';
import {
  cryptoSource, sampleN, seededSource, storeEntriesFor, uniformBelow, type Uint32Source,
} from '../src/cleanip/sample';
import { statsScript } from '../src/panel/statsui';

const PATH = 'abcdefghjkmnpqrs23456789';
const HOST = 'w.example';
// The default subscription as it was rendered before sampling existed (commit
// a84a52c), SNI case folded. Regenerate only for a deliberate output change:
// UPDATE_DEFAULT_SUB=1 bun test test/cleanip_sample.test.ts
const FIXTURE = new URL('../testdata/default-sub-links.txt', import.meta.url);

const STORE = ['speed.cloudflare.com', '192.0.2.20', '192.0.2.21', '192.0.2.22', '192.0.2.23', '192.0.2.24'];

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

/** The default config, plus the identity a first boot would mint. */
function envWith(cfg: Partial<EdgeConfig> = {}) {
  const config = {
    ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 'trojan-pass',
    wsPathSalt: 'salt', ...cfg,
  };
  const secrets = {
    securePath: PATH, sessionKey: 'k', feedPushToken: 'deploy-push-token-0123456789',
    adminSalt: 'salt', adminHash: legacyPasswordHash('salt', 'owner-password-123'), createdAt: 'x', rotatedAt: 'x',
  };
  return {
    KV: makeKV({
      [KV_KEYS.config]: config, [KV_KEYS.secrets]: secrets,
      [KV_KEYS.cleanIPs]: { updatedAt: 'x', entries: STORE, sources: [] },
    }),
  } as never;
}

// The SNI's letter case is drawn afresh on every render (edge/nodes.ts).
async function links(env: never, token = ''): Promise<string> {
  const res = await route(new Request(`https://${HOST}/${PATH}/sub/${token}?format=links`), env);
  expect(res.status).toBe(200);
  return (await res.text()).replace(/sni=[^&#\s]+/g, (m) => m.toLowerCase());
}

const realFetch = globalThis.fetch;
beforeEach(() => {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.includes('type=A') && !url.includes('type=AAAA')) return Response.json({ Answer: [{ type: 1, data: '192.0.2.1' }] });
    if (url.includes('type=AAAA')) return Response.json({ Answer: [] });
    return new Response('not in this test', { status: 503 });
  }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('the default subscription', () => {
  test('is unchanged from before sampling existed', async () => {
    const now = await links(envWith());
    if (process.env.UPDATE_DEFAULT_SUB) await Bun.write(FIXTURE, now);
    expect(now).toBe(await Bun.file(FIXTURE).text());
  });
});

// Edge addresses in the order the subscription first lists them.
const addressesOf = (text: string) =>
  [...new Set(text.split('\n').filter(Boolean).map((l) => l.slice(l.indexOf('@') + 1).replace(/:\d+\?.*$/, '')))];

const POOL = Array.from({ length: 50 }, (_, i) => `198.51.100.${i + 1}`);
const capped = (cleanIPPerSub: number, cleanIPRotate: EdgeConfig['cleanIPRotate'], cleanIPs: string[] = []) =>
  ({ cleanIPs, cleanIPPerSub, cleanIPRotate });
const DAY = new Date('2026-10-24T10:00:00Z');
const LATER_SAME_DAY = new Date('2026-10-24T23:59:00Z');
const NEXT_DAY = new Date('2026-10-25T00:01:00Z');

describe('the draw', () => {
  test('an index past the last whole multiple of k is drawn again, never folded in with %', () => {
    const values = [0xffffffff, 5];
    const next: Uint32Source = () => values.shift()!;
    // 2^32 = 3 * 1431655765 + 1: 0xffffffff is the one value that would favour 0.
    expect(uniformBelow(3, next)).toBe(2);
    expect(values).toEqual([]);
  });

  test('takes n distinct items, or all of them when there are fewer', () => {
    const next = cryptoSource();
    const s = sampleN(POOL, 10, next);
    expect(s).toHaveLength(10);
    expect(new Set(s).size).toBe(10);
    expect(s.every((x) => POOL.includes(x))).toBe(true);
    expect(sampleN(['a', 'b'], 5, next).sort()).toEqual(['a', 'b']);
    expect(sampleN(POOL, 0, next)).toEqual([]);
  });

  test('is unbiased: every item and every order comes up equally often', () => {
    const next = cryptoSource();
    const N = 60_000;
    const firsts = new Map<string, number>();
    const orders = new Map<string, number>();
    for (let i = 0; i < N; i++) {
      const one = sampleN(['a', 'b', 'c', 'd'], 1, next)[0];
      firsts.set(one, (firsts.get(one) ?? 0) + 1);
      const perm = sampleN(['x', 'y', 'z'], 3, next).join('');
      orders.set(perm, (orders.get(perm) ?? 0) + 1);
    }
    // Six standard deviations either way: a false failure about once in 10^8 runs.
    const within = (count: number, p: number) => Math.abs(count - N * p) < 6 * Math.sqrt(N * p * (1 - p));
    expect(firsts.size).toBe(4);
    for (const c of firsts.values()) expect(within(c, 1 / 4)).toBe(true);
    expect(orders.size).toBe(6);
    for (const c of orders.values()) expect(within(c, 1 / 6)).toBe(true);
  });

  test('per fetch, it draws from crypto.getRandomValues and differs between fetches', () => {
    const real = crypto.getRandomValues.bind(crypto);
    let calls = 0;
    crypto.getRandomValues = ((a: never) => { calls++; return real(a); }) as typeof crypto.getRandomValues;
    try {
      const a = storeEntriesFor(capped(10, 'fetch'), POOL, 'tok');
      const b = storeEntriesFor(capped(10, 'fetch'), POOL, 'tok');
      expect(calls).toBeGreaterThan(0);
      expect(a).toHaveLength(10);
      expect(a).not.toEqual(b);
    } finally {
      crypto.getRandomValues = real;
    }
  });

  test('daily, it is the same all day, changes the next day, and differs per subscriber', () => {
    const today = storeEntriesFor(capped(10, 'daily'), POOL, 'tok-a', DAY);
    expect(storeEntriesFor(capped(10, 'daily'), POOL, 'tok-a', LATER_SAME_DAY)).toEqual(today);
    expect(storeEntriesFor(capped(10, 'daily'), POOL, 'tok-a', NEXT_DAY)).not.toEqual(today);
    expect(storeEntriesFor(capped(10, 'daily'), POOL, 'tok-b', DAY)).not.toEqual(today);
    expect(seededSource('s')()).toBe(seededSource('s')());
  });

  test('off, it is the first ones in store order', () => {
    expect(storeEntriesFor(capped(3, 'off'), POOL, 'tok')).toEqual(POOL.slice(0, 3));
  });

  test('manual IPs count toward the cap and are never drawn twice', () => {
    const manual = [POOL[0], POOL[1]];
    const out = storeEntriesFor(capped(5, 'fetch', manual), POOL, 'tok');
    expect(out).toHaveLength(3);
    expect(out.some((x) => manual.includes(x))).toBe(false);
    expect(storeEntriesFor(capped(2, 'fetch', manual), POOL, 'tok')).toEqual([]);
  });

  test('a cap of 0 passes the whole store through, in order', () => {
    expect(storeEntriesFor(capped(0, 'fetch'), POOL, 'tok')).toEqual(POOL);
    expect(storeEntriesFor(defaultConfig(), STORE, '')).toEqual(STORE);
  });
});

describe('a capped subscription', () => {
  test('lists the manual IPs first, then the drawn ones, up to the cap', async () => {
    const env = envWith({ cleanIPs: ['192.0.2.10'], cleanIPPerSub: 3 });
    const addrs = addressesOf(await links(env));
    // The Worker host and its own resolved address are not clean IPs and are always there.
    expect(addrs.slice(0, 3)).toEqual([HOST, '192.0.2.1', '192.0.2.10']);
    expect(addrs).toHaveLength(5);
    expect(addrs.slice(3).every((a) => STORE.includes(a))).toBe(true);
  });

  test('daily (the default) serves the same set on every fetch of the day', async () => {
    const env = envWith({ cleanIPPerSub: 2 });
    const first = await links(env);
    expect(await links(env)).toBe(first);
    expect(addressesOf(first)).toHaveLength(4);
  });

  test('per fetch keeps the size and draws only from the store', async () => {
    const env = envWith({ cleanIPPerSub: 2, cleanIPRotate: 'fetch' });
    for (let i = 0; i < 5; i++) {
      const addrs = addressesOf(await links(env));
      expect(addrs).toHaveLength(4);
      expect(addrs.slice(2).every((a) => STORE.includes(a))).toBe(true);
    }
  });

  test('the settings are validated', () => {
    const base = { ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't' };
    expect(validateConfig({ ...base, cleanIPPerSub: -1 })).toContain('cleanIPPerSub must be a whole number, 0 for every address');
    expect(validateConfig({ ...base, cleanIPPerSub: 2.5 })).toContain('cleanIPPerSub must be a whole number, 0 for every address');
    expect(validateConfig({ ...base, cleanIPRotate: 'weekly' as never })).toContain('cleanIPRotate must be off, fetch or daily');
    expect(validateConfig(base)).toEqual([]);
  });
});

describe('the entry-count tile', () => {
  const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
  const client = new Function('esc', statsScript() + '; return { statusTiles };')(esc) as {
    statusTiles: (s: unknown) => string[];
  };

  test('over the limit, it links to the per-fetch cap', () => {
    const many = client.statusTiles({ entries: { nodes: 150, links: 150, scope: 'shared', warnAbove: 100 } }).join('');
    expect(many).toContain(`onclick="jumpToField('cleanIPPerSub')"`);
    const few = client.statusTiles({ entries: { nodes: 40, links: 40, scope: 'shared', warnAbove: 100 } }).join('');
    expect(few).not.toContain('jumpToField');
  });
});
