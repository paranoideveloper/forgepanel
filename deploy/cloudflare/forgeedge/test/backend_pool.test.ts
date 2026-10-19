// Backend pool: every user's traffic must exit through one of the operator's own
// servers — sticky per client so exits don't flap, spread evenly across clients,
// failing over to the next server (never to Cloudflare) when strict.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import {
  rankBackends, markBackend, resetBackendHealth, forwardToBackend, safeCloseCode, safeCloseReason,
} from '../src/protocols/backend';
import type { BackendConfig } from '../src/config/schema';

const POOL = ['wss://be3.example/fe', 'wss://be4.example/fe', 'wss://be5.example/fe',
  'wss://be6.example/fe', 'wss://be8.example/fe', 'wss://be9.example/fe'];

function cfg(over: Partial<BackendConfig> = {}): BackendConfig {
  return {
    enabled: true, url: '', urls: POOL, strategy: 'sticky', timeoutMs: 4000,
    nativeRelay: true, token: '', fallbackToEdge: false, ...over,
  } as BackendConfig;
}

function upgrade(ip = '198.51.100.7'): Request {
  return new Request('https://w.example/vl/abc', {
    headers: { Upgrade: 'websocket', 'CF-Connecting-IP': ip, 'Sec-WebSocket-Protocol': 'early-data-b64' },
  });
}

type Behaviour = 'ok' | 'refuse' | 'throw' | 'hang';
const realFetch = globalThis.fetch;
let calls: string[] = [];
let behaviour: Record<string, Behaviour> = {};
let accepted = 0;

beforeEach(() => {
  calls = []; behaviour = {}; accepted = 0;
  resetBackendHealth();
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    calls.push(url);
    const host = new URL(url).host;
    const b = behaviour[host] ?? 'ok';
    if (b === 'throw') throw new Error('connection refused');
    if (b === 'hang') {
      return new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(new Error('aborted'))));
    }
    if (b === 'refuse') return new Response('nope', { status: 502 });
    const ws = { accept() { accepted++; }, addEventListener() {}, send() {}, close() {} };
    return { status: 101, webSocket: ws, headers: new Headers() } as unknown as Response;
  }) as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('rankBackends — sticky, even, stable', () => {
  test('the same client always gets the same order', () => {
    expect(rankBackends(POOL, '203.0.113.9', 0)).toEqual(rankBackends(POOL, '203.0.113.9', 0));
  });

  test('clients spread evenly across all servers', () => {
    const counts = new Map<string, number>();
    for (let i = 0; i < 6000; i++) {
      const first = rankBackends(POOL, `10.${(i >> 8) & 255}.${i & 255}.${(i * 7) & 255}`, 0)[0];
      counts.set(first, (counts.get(first) ?? 0) + 1);
    }
    expect(counts.size).toBe(6);
    for (const n of counts.values()) {
      expect(n).toBeGreaterThan(700);  // ideal 1000 each
      expect(n).toBeLessThan(1300);
    }
  });

  test('removing a server only moves the clients that were on it', () => {
    const smaller = POOL.filter((u) => !u.includes('be6'));
    let moved = 0;
    for (let i = 0; i < 2000; i++) {
      const key = `172.16.${i >> 8}.${i & 255}`;
      const before = rankBackends(POOL, key, 0)[0];
      const after = rankBackends(smaller, key, 0)[0];
      if (before !== after) {
        moved++;
        expect(before).toContain('be6');
      }
    }
    expect(moved).toBeGreaterThan(0);
  });

  test('a server that just failed is tried last until its penalty expires', () => {
    const key = '192.0.2.44';
    const first = rankBackends(POOL, key, 1_000)[0];
    markBackend(first, false, 1_000);
    expect(rankBackends(POOL, key, 2_000).at(-1)).toBe(first);
    expect(rankBackends(POOL, key, 1_000 + 31_000)[0]).toBe(first);
  });
});

describe('forwardToBackend — failover, strict, native relay', () => {
  test('native relay hands the upstream socket straight back (no JS pump)', async () => {
    const res = await forwardToBackend(upgrade(), cfg());
    expect(res.ok).toBe(true);
    expect(res.response.status).toBe(101);
    expect(accepted).toBe(0);
    expect(calls.length).toBe(1);
  });

  test('forwards the early-data header to the backend', async () => {
    let seen = '';
    globalThis.fetch = (async (_i: RequestInfo | URL, init?: RequestInit) => {
      seen = new Headers(init?.headers as never).get('Sec-WebSocket-Protocol') ?? '';
      return { status: 101, webSocket: { accept() {} }, headers: new Headers() } as unknown as Response;
    }) as typeof fetch;
    await forwardToBackend(upgrade(), cfg());
    expect(seen).toBe('early-data-b64');
  });

  test('a dead server fails over to the next one in the client\'s order', async () => {
    const order = rankBackends(POOL, '198.51.100.7', Date.now());
    behaviour[new URL(order[0]).host] = 'throw';
    const res = await forwardToBackend(upgrade(), cfg());
    expect(res.ok).toBe(true);
    expect(calls.map((u) => new URL(u).host)).toEqual([new URL(order[0]).host, new URL(order[1]).host]);
  });

  test('a refused upgrade also fails over', async () => {
    const order = rankBackends(POOL, '198.51.100.7', Date.now());
    behaviour[new URL(order[0]).host] = 'refuse';
    const res = await forwardToBackend(upgrade(), cfg());
    expect(res.ok).toBe(true);
    expect(calls.length).toBe(2);
  });

  test('a hanging server is abandoned after the timeout', async () => {
    const order = rankBackends(POOL, '198.51.100.7', Date.now());
    behaviour[new URL(order[0]).host] = 'hang';
    const t0 = Date.now();
    const res = await forwardToBackend(upgrade(), cfg({ timeoutMs: 150 }));
    expect(res.ok).toBe(true);
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  test('when every server fails it reports failure — the caller never exits via Cloudflare in strict mode', async () => {
    for (const u of POOL) behaviour[new URL(u).host] = 'throw';
    const res = await forwardToBackend(upgrade(), cfg());
    expect(res.ok).toBe(false);
    expect(res.response.status).toBe(502);
    expect(calls.length).toBe(POOL.length);
  });

  test('the legacy single url still works when no pool is configured', async () => {
    const res = await forwardToBackend(upgrade(), cfg({ urls: [], url: 'wss://legacy.example/fe' }));
    expect(res.ok).toBe(true);
    expect(new URL(calls[0]).host).toBe('legacy.example');
  });
});

describe('close codes — workerd rejects reserved ones', () => {
  test('reserved and out-of-range codes become 1000', () => {
    for (const c of [0, 999, 1004, 1005, 1006, 1015, 5000]) expect(safeCloseCode(c)).toBe(1000);
  });
  test('valid codes pass through', () => {
    for (const c of [1000, 1001, 1011, 3000, 4000, 4999]) expect(safeCloseCode(c)).toBe(c);
  });
  test('the reason is capped at 123 UTF-8 bytes', () => {
    expect(new TextEncoder().encode(safeCloseReason('ش'.repeat(200))).length).toBeLessThanOrEqual(123);
    expect(safeCloseReason('bye')).toBe('bye');
  });
});
