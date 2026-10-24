/**
 * The per-connection ingress cap (G12). A client that outruns its remote is
 * closed 1009 once the queue between them passes the cap, counted in bytes or
 * in frames, and the overflow frees everything at once: the limiter slot comes
 * back, the remote socket is closed, and nothing more is written to it.
 *
 * The remote is scripted (_fakes.ts) to take the first payload and then stall
 * every write, which is what a slow origin looks like from the Worker.
 */

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { vlessOverSocket } from '../src/protocols/vless';
import { trojanOverSocket } from '../src/protocols/trojan';
import { xhttpSession } from '../src/protocols/xhttp';
import { CLOSE_INGRESS_FULL } from '../src/protocols/ws';
import { admitIP, ingressCap, limiterSnapshot, resetLimiter, type IngressCap } from '../src/protocols/limits';
import type { OutboundOptions } from '../src/protocols/outbound';
import { route } from '../src/router';
import { DEFAULT_LIMITS, defaultConfig, KV_KEYS, type LimitsConfig } from '../src/config/schema';
import { migrateConfig } from '../src/config/store';
import { validateConfig } from '../src/config/validate';
import { FakeWS, net, script, unscript, until, vlessRequest, trojanRequest, TEST_UUID, type Behaviour } from './_fakes';

// The smallest cap the config accepts: 1 MiB or 64 frames, so every frame
// weighs at least 16 KiB against the byte budget.
const CAP: IngressCap = { maxBytes: 1024 * 1024, maxFrames: 64 };
const TARGET = 'example.com:443';
const outbound: OutboundOptions = { proxyIPMode: 'off', proxyIPs: [], nat64Prefixes: [], dohUpstream: '' };
const never = new Promise<never>(() => {});
const stalled = (extra: Behaviour = {}): Behaviour => ({ writesBeforeStall: 1, reply: [never], ...extra });

const BIG = () => new ArrayBuffer(64 * 1024);
const TINY = () => new ArrayBuffer(1);
const tick = () => new Promise((r) => setTimeout(r, 5));

beforeEach(resetLimiter);
afterEach(unscript);

/** Take a real limiter slot, so the test can see it come back. */
function slot() {
  const a = admitIP('192.0.2.10', { ...DEFAULT_LIMITS, enabled: true });
  if (!a.ok) throw new Error('not admitted');
  expect(limiterSnapshot().totalLive).toBe(1);
  return a.handle;
}

/** Send `frame()` until the socket closes, or `max` frames; returns how many went. */
function flood(ws: FakeWS, frame: () => ArrayBuffer, max: number): number {
  let sent = 0;
  while (ws.closes.length === 0 && sent < max) { ws.message(frame()); sent++; }
  return sent;
}

/** Everything an overflow must free, checked once the dust has settled. */
async function expectFreed() {
  expect(limiterSnapshot().totalLive).toBe(0);
  await until(() => net.closed.includes(TARGET));
  await tick();
  expect(net.written.get(TARGET)).toEqual(['HELLO']); // nothing after the stall
}

describe('WebSocket: the queue to a slow remote is capped', () => {
  for (const [name, frame, lo, hi] of [
    // 16 frames of 64 KiB fill 1 MiB; the pipe holds one or two out of the queue.
    ['bytes', BIG, 17, 20],
    // 1-byte frames weigh 16 KiB each, so 64 of them fill it.
    ['frames', TINY, 65, 68],
  ] as const) {
    test(`VLESS: a flood of ${name} closes ${CLOSE_INGRESS_FULL}, frees the slot and closes the remote`, async () => {
      script({ [TARGET]: stalled() });
      const ws = new FakeWS();
      vlessOverSocket(ws as unknown as WebSocket, '', {
        uuid: TEST_UUID, outbound, dohUpstream: '', handle: slot(), ingress: CAP,
      });
      ws.message(vlessRequest('example.com', 443, 'HELLO'));
      await until(() => (net.written.get(TARGET) ?? []).length === 1);

      const sent = flood(ws, frame, 200);
      expect(ws.closes).toEqual([[CLOSE_INGRESS_FULL, 'ingress queue full']]);
      expect(sent).toBeGreaterThanOrEqual(lo);
      expect(sent).toBeLessThanOrEqual(hi);
      await expectFreed();
    });
  }

  test('Trojan: a byte flood closes 1009, frees the slot and closes the remote', async () => {
    script({ '192.0.2.1:443': stalled() });
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound, handle: slot(), ingress: CAP });
    ws.message(trojanRequest('pw', [192, 0, 2, 1], 443, 'HELLO'));
    await until(() => (net.written.get('192.0.2.1:443') ?? []).length === 1);

    flood(ws, BIG, 200);
    expect(ws.closes).toEqual([[CLOSE_INGRESS_FULL, 'ingress queue full']]);
    expect(limiterSnapshot().totalLive).toBe(0);
    await until(() => net.closed.includes('192.0.2.1:443'));
    expect(net.written.get('192.0.2.1:443')).toEqual(['HELLO']);
  });

  test('a flood while the remote is still being dialled closes it once the dial lands', async () => {
    let land!: () => void;
    script({ [TARGET]: stalled({ open: new Promise<void>((r) => { land = r; }) }) });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', {
      uuid: TEST_UUID, outbound, dohUpstream: '', handle: slot(), ingress: CAP,
    });
    ws.message(vlessRequest('example.com', 443, 'HELLO'));
    flood(ws, BIG, 200);
    expect(ws.closes).toEqual([[CLOSE_INGRESS_FULL, 'ingress queue full']]);
    expect(limiterSnapshot().totalLive).toBe(0);
    expect(net.closed).toEqual([]); // nothing to close yet

    land();
    await expectFreed();
  });

  test('a queue under the cap is left alone', async () => {
    script({ [TARGET]: stalled() });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', {
      uuid: TEST_UUID, outbound, dohUpstream: '', handle: slot(), ingress: CAP,
    });
    ws.message(vlessRequest('example.com', 443, 'HELLO'));
    await until(() => (net.written.get(TARGET) ?? []).length === 1);
    for (let i = 0; i < 15; i++) ws.message(BIG());   // 15 x 64 KiB
    await tick();
    expect(ws.closes).toEqual([]);
    expect(limiterSnapshot().totalLive).toBe(1);
    expect(net.closed).toEqual([]);
  });
});

/** An upload body the test feeds, which records being cancelled. */
function upload() {
  let ctl!: ReadableStreamDefaultController<Uint8Array>;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({ start(c) { ctl = c; }, cancel() { cancelled = true; } });
  return { stream, push: (b: ArrayBuffer) => ctl.enqueue(new Uint8Array(b)), cancelled: () => cancelled };
}

describe('XHTTP: the same cap on the upload', () => {
  for (const [name, frame] of [['bytes', BIG], ['frames', TINY]] as const) {
    test(`a flood of ${name} closes the session ${CLOSE_INGRESS_FULL}, ends the download and stops reading the upload`, async () => {
      script({ [TARGET]: stalled() });
      const up = upload();
      const codes: number[] = [];
      const res = xhttpSession(new Request('https://w.example/xv/x', { method: 'POST', body: up.stream }), (sock) => {
        sock.addEventListener('close', (ev: CloseEvent) => { codes.push(ev.code); });
        vlessOverSocket(sock, '', { uuid: TEST_UUID, outbound, dohUpstream: '', handle: slot(), ingress: CAP });
      });
      up.push(vlessRequest('example.com', 443, 'HELLO'));
      await until(() => (net.written.get(TARGET) ?? []).length === 1);

      for (let i = 0; i < 200; i++) up.push(frame());
      await until(() => codes.length > 0);
      expect(codes).toEqual([CLOSE_INGRESS_FULL]);
      expect(await res.text()).toBe('');
      expect(up.cancelled()).toBe(true);
      await expectFreed();
    });
  }

  test('the router hands the configured cap to an XHTTP session', async () => {
    script({ [TARGET]: stalled() });
    const kv = new Map<string, string>([[KV_KEYS.config, JSON.stringify({
      ...defaultConfig(), vlessUUID: TEST_UUID, trojanPassword: 'x', wsPathSalt: 's',
      limits: { ...DEFAULT_LIMITS, ingressMaxBytes: CAP.maxBytes, ingressMaxFrames: CAP.maxFrames },
    })]]);
    const env = { KV: { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => { kv.set(k, v); } } };
    const up = upload();
    const res = await route(new Request('https://w.example/xv/abc/', {
      method: 'POST', body: up.stream, headers: { 'CF-Connecting-IP': '192.0.2.10' },
    }), env as never);
    expect(res.status).toBe(200);
    up.push(vlessRequest('example.com', 443, 'HELLO'));
    await until(() => (net.written.get(TARGET) ?? []).length === 1);

    for (let i = 0; i < 40; i++) up.push(BIG()); // 2.5 MiB: past 1 MiB, far under the 32 MiB default
    expect(await res.text()).toBe('');
    await until(() => net.closed.includes(TARGET));
  });
});

describe('ingressCap', () => {
  test('defaults to 32 MiB and 4096 frames, limiter on or off', () => {
    expect(ingressCap(undefined)).toEqual({ maxBytes: 32 * 1024 * 1024, maxFrames: 4096 });
    expect(ingressCap({ ...DEFAULT_LIMITS, enabled: false })).toEqual({ maxBytes: 32 * 1024 * 1024, maxFrames: 4096 });
  });

  test('a value outside its range falls back to the default, never to no cap', () => {
    for (const [bytes, frames] of [[0, 0], [1024, 10], [Infinity, NaN], [2 ** 40, 1e9], [1048576.5, 100.5]]) {
      const cap = ingressCap({ ...DEFAULT_LIMITS, ingressMaxBytes: bytes, ingressMaxFrames: frames });
      expect(cap).toEqual({ maxBytes: DEFAULT_LIMITS.ingressMaxBytes, maxFrames: DEFAULT_LIMITS.ingressMaxFrames });
    }
    expect(ingressCap({ ...DEFAULT_LIMITS, ingressMaxBytes: 2 ** 20, ingressMaxFrames: 64 }))
      .toEqual({ maxBytes: 2 ** 20, maxFrames: 64 });
  });

  test('a stored config from before the cap migrates to the defaults and validates', () => {
    const { ingressMaxBytes: _b, ingressMaxFrames: _f, ...older } = DEFAULT_LIMITS;
    const cfg = migrateConfig({ ...defaultConfig(), limits: older as LimitsConfig });
    expect(cfg.limits.ingressMaxBytes).toBe(32 * 1024 * 1024);
    expect(cfg.limits.ingressMaxFrames).toBe(4096);
    expect(validateConfig(cfg).filter((e) => e.includes('ingress'))).toEqual([]);
  });

  test('validateConfig rejects the same out-of-range values', () => {
    const bad = { ...defaultConfig(), limits: { ...DEFAULT_LIMITS, ingressMaxBytes: 1024, ingressMaxFrames: 1e6 } };
    const errors = validateConfig(bad).join('\n');
    expect(errors).toContain('limits.ingressMaxBytes');
    expect(errors).toContain('limits.ingressMaxFrames');
    expect(validateConfig(defaultConfig()).filter((e) => e.includes('ingress'))).toEqual([]);
  });
});
