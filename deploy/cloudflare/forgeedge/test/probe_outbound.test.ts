/**
 * The outbound tester and health map (G43): the ClientHello every candidate is
 * sent, how an answer is judged, which candidates a config yields, the KV map
 * and its isolate cache, how the relay race uses it (dead left out for the
 * penalty, then tried again; never an empty race), the exit skipped when dead
 * only if a relay can carry the stream, and the authenticated endpoint and cron.
 */

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import {
  clientHello, probeTLS, outboundCandidates, probeOutbounds, saveHealth, loadHealth, resetHealthCache,
  healthSummary, PROBE_HOST,
} from '../src/protocols/probe_outbound';
import { retryTargets, HEALTH_PENALTY_MS, healthKey, type OutboundHealth, type OutboundOptions } from '../src/protocols/retry';
import { handleTCPOutbound } from '../src/protocols/outbound';
import { route } from '../src/router';
import worker from '../src/worker';
import { defaultConfig, KV_KEYS, type EdgeConfig } from '../src/config/schema';
import { resetDnsCache } from '../src/dns/resolve';
import { FakeWS, net, script, unscript, until, enc, dec, type Behaviour } from './_fakes';

const SERVER_HELLO = new Uint8Array([0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03]);
const ALERT = new Uint8Array([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
const realFetch = globalThis.fetch;

// Both caches are per isolate, so per test file run: start each test empty.
beforeEach(() => { resetHealthCache(); resetDnsCache(); });
afterEach(() => { unscript(); globalThis.fetch = realFetch; });

/** A TLS endpoint behind a socket: what it answers to the ClientHello (nothing: it hangs). */
function tlsServer(answer: Uint8Array[] | 'close' | 'hang' = [SERVER_HELLO]): Behaviour & { seen: Uint8Array[] } {
  const seen: Uint8Array[] = [];
  return {
    seen,
    serve: () => {
      let ctl!: ReadableStreamDefaultController<Uint8Array>;
      return {
        opened: Promise.resolve({}),
        closed: new Promise<void>(() => {}),
        readable: new ReadableStream<Uint8Array>({ start(c) { ctl = c; } }),
        writable: new WritableStream<Uint8Array>({
          write(chunk) {
            seen.push(new Uint8Array(chunk));
            if (answer === 'close') ctl.close();
            else if (answer !== 'hang') for (const a of answer) ctl.enqueue(a);
          },
        }),
        close() { try { ctl.close(); } catch { /* done */ } return Promise.resolve(); },
      };
    },
  };
}

/** Walk a ClientHello record and return its extensions by type, checking every length on the way. */
function readHello(b: Uint8Array): Map<number, Uint8Array> {
  const u16 = (i: number) => (b[i] << 8) | b[i + 1];
  expect([b[0], b[1], b[2]]).toEqual([0x16, 0x03, 0x01]);
  expect(u16(3)).toBe(b.length - 5);
  expect(b[5]).toBe(1); // client_hello
  expect((b[6] << 16) | u16(7)).toBe(b.length - 9);
  let i = 9 + 2 + 32;            // version, random
  i += 1 + b[i];                 // session id
  i += 2 + u16(i);               // cipher suites
  i += 1 + b[i];                 // compression methods
  const end = i + 2 + u16(i);
  expect(end).toBe(b.length);
  const exts = new Map<number, Uint8Array>();
  for (i += 2; i < end;) {
    const type = u16(i), len = u16(i + 2);
    exts.set(type, b.subarray(i + 4, i + 4 + len));
    i += 4 + len;
  }
  expect(i).toBe(end);
  return exts;
}

const cfgWith = (extra: Partial<EdgeConfig>): EdgeConfig => ({ ...defaultConfig(), proxyIPs: [], nat64Prefixes: [], ...extra });

describe('the ClientHello', () => {
  test('is a well-formed record naming the host, offering TLS 1.3 and 1.2, with an x25519 share', () => {
    const random = Uint8Array.from({ length: 96 }, (_, i) => i);
    const exts = readHello(clientHello('speed.cloudflare.com', random));
    const sni = exts.get(0x0000)!;
    expect(dec(sni.subarray(5))).toBe('speed.cloudflare.com');
    expect(Array.from(exts.get(0x002b)!)).toEqual([4, 0x03, 0x04, 0x03, 0x03]);
    const share = exts.get(0x0033)!;
    expect(Array.from(share.subarray(2, 6))).toEqual([0x00, 0x1d, 0x00, 0x20]);
    expect(Array.from(share.subarray(6))).toEqual(Array.from(random.subarray(64, 96)));
    for (const t of [0x000a, 0x000b, 0x000d]) expect(exts.has(t)).toBe(true);
  });
});

describe('probing one candidate', () => {
  const open = (b: Behaviour) => { script({ 'relay.example.com:443': b }); return async () => (globalThis as never as { __testConnect: (a: unknown, o: unknown) => Socket }).__testConnect({ hostname: 'relay.example.com', port: 443 }, undefined); };

  test('a ServerHello is alive, with the time to it', async () => {
    const srv = tlsServer();
    const r = await probeTLS(open(srv));
    expect(r).toMatchObject({ ok: true, detail: 'tls server hello' });
    expect(typeof r.latencyMs).toBe('number');
    expect(dec(readHello(srv.seen[0]).get(0)!.subarray(5))).toBe(PROBE_HOST);
  });

  test('a ServerHello split across reads is still alive', async () => {
    const r = await probeTLS(open(tlsServer(Array.from(SERVER_HELLO, (x) => new Uint8Array([x])))));
    expect(r.ok).toBe(true);
  });

  for (const [what, b, detail] of [
    ['a TLS alert', tlsServer([ALERT]), 'tls alert'],
    ['plaintext', tlsServer([enc('HTTP/1.1 400 Bad Request\r\n')]), 'not a tls reply'],
    ['a close with nothing said', tlsServer('close'), 'closed without answering'],
    ['a refused connect', { connect: 'throw' } as Behaviour, 'connect refused'],
  ] as const) {
    test(`${what} is dead`, async () => {
      const r = await probeTLS(open(b));
      expect(r.ok).toBe(false);
      expect(r.latencyMs).toBeNull();
      expect(r.detail).toContain(detail);
    });
  }

  test('silence is dead at the deadline', async () => {
    const r = await probeTLS(open(tlsServer('hang')), 30);
    expect(r).toMatchObject({ ok: false, detail: 'no answer in time' });
  });
});

describe('what a config gives to test', () => {
  test('every relay and NAT64 prefix (whatever the mode) and the exit; guarded ones are not dialled', async () => {
    globalThis.fetch = (async () => Response.json({ Answer: [{ type: 1, data: '104.16.0.10' }] })) as unknown as typeof fetch;
    const cfg = cfgWith({
      proxyIPMode: 'off',
      proxyIPs: ['relay.example.com:8443', 'relay2.example.com', '10.0.0.1:443'],
      nat64Prefixes: ['[2001:db8:64::]'],
      exitMode: 'socks5', exit: 'socks5://u:p@exit.example.net:1080',
    });
    const c = await outboundCandidates(cfg);
    expect(c.map((x) => [x.key, x.refused ?? ''])).toEqual([
      ['relay:relay.example.com:8443', ''],
      ['relay:relay2.example.com', ''],
      ['relay:10.0.0.1:443', 'private address'],
      ['nat64:[2001:db8:64::]', ''],
      ['exit:exit.example.net:1080', ''],
    ]);

    script({
      'relay.example.com:8443': tlsServer(), 'relay2.example.com:443': tlsServer([ALERT]),
      '[2001:db8:64::6810:000a]:443': tlsServer(),
      'exit.example.net:1080': { serve: () => { throw new Error('exit down'); } },
    });
    const reports = await probeOutbounds(c, () => 1000);
    expect(reports.map((r) => [r.key, r.ok])).toEqual([
      ['relay:relay.example.com:8443', true], ['relay:relay2.example.com', false],
      ['relay:10.0.0.1:443', false], ['nat64:[2001:db8:64::]', true], ['exit:exit.example.net:1080', false],
    ]);
    expect(net.dials).not.toContain('10.0.0.1:443');
  });

  test('a NAT64 prefix cannot be tested when the probe host does not resolve', async () => {
    globalThis.fetch = (async () => Response.json({})) as unknown as typeof fetch;
    const c = await outboundCandidates(cfgWith({ nat64Prefixes: ['[2001:db8:64::]'] }));
    expect(c[0].refused).toContain('could not resolve');
  });
});

/** An in-memory KV, counting reads and writes. */
function memKV(seed: Record<string, unknown> = {}) {
  const store = new Map(Object.entries(seed).map(([k, v]) => [k, JSON.stringify(v)]));
  const kv = {
    reads: 0, writes: 0, store,
    async get(k: string, o?: { type?: string }) { kv.reads++; const v = store.get(k); return v === undefined ? null : o?.type === 'json' ? JSON.parse(v) : v; },
    async put(k: string, v: string) { kv.writes++; store.set(k, v); },
    async delete(k: string) { store.delete(k); },
  };
  return kv;
}

describe('the health map', () => {
  const report = (key: string, ok: boolean, at = 1000) => ({ key, kind: 'relay' as const, label: key, ok, latencyMs: ok ? 40 : null, at, detail: '' });

  test('one write per run, read back through the isolate cache', async () => {
    const kv = memKV();
    const env = { KV: kv } as never;
    await saveHealth(env, [report('relay:a:443', true), report('relay:b:443', false)], 5000);
    expect(kv.writes).toBe(1);
    resetHealthCache();
    const h = await loadHealth(env, 10_000);
    expect(h?.entries['relay:b:443'].ok).toBe(false);
    await loadHealth(env, 10_000 + 60_000);
    expect(kv.reads).toBe(1); // still cached
    await loadHealth(env, 10_000 + 6 * 60_000);
    expect(kv.reads).toBe(2);
  });

  test('an unreadable KV is no map, not an error', async () => {
    const env = { KV: { get: async () => { throw new Error('kv down'); } } } as never;
    expect(await loadHealth(env)).toBeNull();
  });

  test('the status summary counts without details', () => {
    expect(healthSummary(null)).toEqual({ updatedAt: null, alive: 0, dead: 0, entries: {} });
    const s = healthSummary({ updatedAt: 'x', entries: { a: { ok: true, latencyMs: 9, at: 1, detail: 'd' }, b: { ok: false, latencyMs: null, at: 1, detail: 'd' } } });
    expect(s).toEqual({ updatedAt: 'x', alive: 1, dead: 1, entries: { a: { ok: true, latencyMs: 9 }, b: { ok: false, latencyMs: null } } });
  });
});

describe('the relay race uses the map', () => {
  const now = Date.now();
  const entry = (ok: boolean, latencyMs: number | null, age = 0) => ({ ok, latencyMs, at: now - age, detail: '' });
  const relays = (entries: OutboundHealth['entries']): OutboundOptions => ({
    proxyIPMode: 'proxyip', proxyIPs: ['a.example.com:443', 'b.example.com:443', 'c.example.com:443'],
    nat64Prefixes: [], dohUpstream: '', health: async () => ({ updatedAt: '', entries }),
  });
  const order = async (o: OutboundOptions) => (await retryTargets('example.com', 443, o)).map((t) => t.address);

  test('alive fastest first, unknown after, dead left out', async () => {
    expect(await order(relays({
      [healthKey.relay('a.example.com:443')]: entry(true, 120),
      [healthKey.relay('b.example.com:443')]: entry(false, null),
      [healthKey.relay('c.example.com:443')]: entry(true, 50),
    }))).toEqual(['c.example.com', 'a.example.com']);
  });

  test('a dead mark older than the penalty is tried again', async () => {
    expect(await order(relays({
      [healthKey.relay('b.example.com:443')]: entry(false, null, HEALTH_PENALTY_MS + 1),
    }))).toEqual(['a.example.com', 'b.example.com', 'c.example.com']);
  });

  test('when every one is marked dead, all are raced anyway', async () => {
    const dead = entry(false, null);
    expect(await order(relays({
      [healthKey.relay('a.example.com:443')]: dead, [healthKey.relay('b.example.com:443')]: dead,
      [healthKey.relay('c.example.com:443')]: dead,
    }))).toEqual(['a.example.com', 'b.example.com', 'c.example.com']);
  });

  test('NAT64: prefixes ranked the same way', async () => {
    const o: OutboundOptions = {
      proxyIPMode: 'nat64', proxyIPs: [], nat64Prefixes: ['[2001:db8:1::]', '[2001:db8:2::]', '[2001:db8:3::]'], dohUpstream: '',
      health: async () => ({ updatedAt: '', entries: {
        [healthKey.nat64('[2001:db8:1::]')]: entry(false, null),
        [healthKey.nat64('[2001:db8:3::]')]: entry(true, 30),
      } }),
    };
    expect((await retryTargets('104.16.0.10', 443, o)).map((t) => t.address))
      .toEqual(['[2001:db8:3::6810:000a]', '[2001:db8:2::6810:000a]']);
  });

  test('no map, or a failing one, leaves the configured order', async () => {
    const base = relays({});
    expect(await order({ ...base, health: undefined })).toEqual(['a.example.com', 'b.example.com', 'c.example.com']);
    expect(await order({ ...base, health: async () => { throw new Error('kv'); } }))
      .toEqual(['a.example.com', 'b.example.com', 'c.example.com']);
  });
});

describe('a dead exit', () => {
  const EXIT = 'exit.example.net:1080';
  const deadExit = async () => ({ updatedAt: '', entries: { [`exit:${EXIT}`]: { ok: false, latencyMs: null, at: Date.now(), detail: '' } } });
  const base = (extra: Partial<OutboundOptions>): OutboundOptions => ({
    proxyIPMode: 'proxyip', proxyIPs: ['relay.example.com:8443'], nat64Prefixes: [], dohUpstream: '',
    exit: { kind: 'socks5', host: 'exit.example.net', port: 1080, tls: false }, health: deadExit, ...extra,
  });
  async function dial(o: OutboundOptions) {
    const ws = new FakeWS();
    await handleTCPOutbound({ value: null }, 'example.com', 443, enc('HELLO'), ws as unknown as WebSocket, null, o, () => {});
    return ws;
  }

  test('is skipped when the relay race can carry the stream', async () => {
    script({ [EXIT]: { connect: 'throw' }, 'relay.example.com:8443': { reply: [enc('via relay'), 'close'] } });
    const ws = await dial(base({}));
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual(['relay.example.com:8443']);
  });

  test('is still dialled when there is no relay to fall back to', async () => {
    script({ [EXIT]: { connect: 'throw' } });
    await dial(base({ proxyIPMode: 'off', proxyIPs: [] }));
    expect(net.dials).toEqual([EXIT]);
  });
});

describe('the endpoint, the status and the cron', () => {
  const PATH = 'abcdefghjkmnpqrs23456789';
  const TOKEN = 'deploy-push-token-0123456789';
  const relayCfg = { proxyIPMode: 'proxyip', proxyIPs: ['relay.example.com:8443', 'dead.example.com:443'] };
  function env(extra: Record<string, unknown> = relayCfg) {
    const kv = memKV({
      [KV_KEYS.config]: { ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't', wsPathSalt: 's', nat64Prefixes: [], ...extra },
      [KV_KEYS.secrets]: { securePath: PATH, sessionKey: 'k', feedPushToken: TOKEN, adminSalt: 's', adminHash: 'h', createdAt: 'x', rotatedAt: 'x' },
    });
    return { kv, env: { KV: kv } as never };
  }
  const call = (e: never, path: string, auth: boolean, method = 'POST') => route(new Request(`https://w.example/${PATH}/api/${path}`, {
    method, headers: auth ? { Authorization: `Bearer ${TOKEN}` } : {},
  }), e);

  test('POST /api/outbound/probe needs a session or the token', async () => {
    script({});
    const { env: e } = env();
    expect((await call(e, 'outbound/probe', false)).status).toBe(401);
    expect(net.dials).toEqual([]);
  });

  test('with the token it probes, reports, stores the map, and /api/status summarises it', async () => {
    script({ 'relay.example.com:8443': tlsServer(), 'dead.example.com:443': { connect: 'throw' } });
    const { env: e, kv } = env();
    const res = await call(e, 'outbound/probe', true);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { body: { results: { key: string; ok: boolean }[] } };
    expect(body.body.results.map((r) => [r.key, r.ok])).toEqual([
      ['relay:relay.example.com:8443', true], ['relay:dead.example.com:443', false],
    ]);
    expect(JSON.parse(kv.store.get(KV_KEYS.health)!).entries['relay:dead.example.com:443'].ok).toBe(false);

    const status = (await (await call(e, 'status', true, 'GET')).json()) as { body: { outboundHealth: { alive: number; dead: number } } };
    expect(status.body.outboundHealth).toMatchObject({ alive: 1, dead: 1 });
  });

  async function cron(e: never) {
    const work: Promise<unknown>[] = [];
    // A tick on the hour the 6-hourly tasks run (00, 06, 12, 18 UTC).
    const tick = { scheduledTime: Date.UTC(2026, 9, 24, 6, 17), cron: '17 * * * *' } as ScheduledController;
    await worker.scheduled(tick, e, { waitUntil: (p: Promise<unknown>) => work.push(p) } as never);
    await Promise.all(work);
  }

  test('the cron writes the map once a run, and not at all when turned off or with nothing to test', async () => {
    script({ 'relay.example.com:8443': tlsServer(), 'dead.example.com:443': { connect: 'throw' } });
    const quiet = { cleanIPRefresh: false, autoUpdateCheck: false, externalSubs: [], feedPullURL: '' };
    const on = env({ ...relayCfg, ...quiet });
    await cron(on.env);
    expect(JSON.parse(on.kv.store.get(KV_KEYS.health)!).entries['relay:relay.example.com:8443'].ok).toBe(true);

    for (const extra of [{ ...relayCfg, outboundHealthCron: false }, { proxyIPs: [] }]) {
      const off = env({ ...extra, ...quiet });
      await cron(off.env);
      expect(off.kv.store.has(KV_KEYS.health)).toBe(false);
    }
  });
});
