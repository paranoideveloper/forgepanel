// Per-user accounts on the live data path, through route() and the real
// handlers: each user's credential connects, every refusal looks exactly like a
// wrong credential, bytes are counted both ways (WebSocket, XHTTP, the DNS
// relay, the backend JS relay), and a user cut off mid-session is closed.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from 'bun:test';
import { FakeKV, SHARED_UUID, envOf, testConfig, workerKV } from './_kv';
import { FakeWS, enc, net, script, trojanRequest, unscript, until, vlessRequest } from './_fakes';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { mintUser } from '../src/accounts/users';
import { registry, resetRegistry } from '../src/accounts/usage';
import { buildFeedIndex, primeDirectory, loadDirectory } from '../src/accounts/directory';
import { emptyUsageDoc } from '../src/accounts/fold';
import { dayKey } from '../src/accounts/policy';
import { resetLimiter } from '../src/protocols/limits';
import { bridge } from '../src/protocols/xhttp';
import { sha224Hex } from '../src/common/sha';
import { KILL_POLL_MS, setKillPollMs } from '../src/accounts/session';
import type { LocalUser } from '../src/accounts/types';

const GB = 1024 ** 3;
const PAYLOAD = 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n';
const never = new Promise<never>(() => {});

/** While set, closing a client socket throws, as workerd does for a socket another request opened. */
let foreignRequest = false;

/** A FakeWS that can also be accepted and made to fire any event. */
class Sock extends FakeWS {
  binaryType = '';
  accepted = 0;
  accept(): void { this.accepted++; }
  close(code?: number, reason?: string): void {
    if (foreignRequest) throw new Error('Cannot perform I/O on behalf of a different request');
    super.close(code, reason);
  }
  fire(type: string, ev: unknown = {}): void {
    const handlers = (this as unknown as { handlers: Map<string, ((e: unknown) => void)[]> }).handlers;
    for (const fn of handlers.get(type) ?? []) fn(ev);
  }
}

let servers: Sock[] = [];
const g = globalThis as unknown as { WebSocketPair: unknown };
const savedPair = g.WebSocketPair;
beforeAll(() => {
  g.WebSocketPair = function WebSocketPair() {
    const server = new Sock();
    servers.push(server);
    return { 0: new Sock(), 1: server };
  };
});
afterAll(() => { g.WebSocketPair = savedPair; });

const realFetch = globalThis.fetch;
beforeEach(() => {
  servers = [];
  resetRegistry();
  resetLimiter();
  script({ 'example.com:443': { reply: [enc('HELLO'), never] }, '192.0.2.1:443': { reply: [enc('HELLO'), never] } });
});
afterEach(() => {
  unscript();
  globalThis.fetch = realFetch;
  setSystemTime();
});

const now = Date.now();
const ana = mintUser('aaaaaaaaaa', 'ana', {}, now);
const bob = { ...mintUser('bbbbbbbbbb', 'bob', {}, now), on: false };
const cy = { ...mintUser('cccccccccc', 'cy', {}, now), exp: now - 1000 };
const dee = mintUser('dddddddddd', 'dee', { limitGB: 1 }, now);
const fay = mintUser('ffffffffff', 'fay', { conc: 1 }, now);

function users(list: LocalUser[] = [ana, bob, cy, dee, fay], over: Partial<EdgeConfig> = {}): FakeKV {
  return workerKV(testConfig({ usersRev: 'l.a', ...over }), {
    [KV_KEYS.users]: { v: 1, rev: 'l.a', users: list },
    [KV_KEYS.usage]: { ...emptyUsageDoc('e'), at: Date.now(), open: { dddddddddd: { [dayKey(Date.now())]: [GB, 0, 1] } } },
  });
}

async function upgrade(kv: FakeKV, path: string, first?: ArrayBuffer, ip = '192.0.2.7') {
  const before = servers.length;
  const res = await route(new Request(`https://w.example${path}`, { headers: { Upgrade: 'websocket', 'CF-Connecting-IP': ip } }), envOf(kv));
  const s = servers[before] ?? null;
  if (s && first) s.message(first);
  return { res, s };
}

/** Wait until the session either dialled or was closed, and say which. */
async function outcome(s: Sock | null, key = 'example.com:443'): Promise<'dialled' | 'closed'> {
  await until(() => !!s && (s.closes.length > 0 || net.dials.includes(key)));
  return net.dials.includes(key) ? 'dialled' : 'closed';
}

describe('who may connect at the edge', () => {
  test('a local user\'s own UUID and own Trojan password connect', async () => {
    const kv = users();
    const v = await upgrade(kv, `/vl/${ana.pt}`, vlessRequest('example.com', 443, PAYLOAD, ana.uuid));
    expect(await outcome(v.s)).toBe('dialled');
    await until(() => v.s!.sent.length > 0);
    expect(new TextDecoder().decode(v.s!.sent[0].slice(2))).toBe('HELLO');
    const t = await upgrade(kv, `/tr/${ana.pt}`, trojanRequest(ana.tpw, [192, 0, 2, 1], 443, PAYLOAD), '192.0.2.8');
    expect(await outcome(t.s, '192.0.2.1:443')).toBe('dialled');
  });

  test('unknown, disabled, expired, over-cap: each refused exactly like a wrong UUID on a Worker without users', async () => {
    const baseline = await upgrade(workerKV(testConfig()), '/vl/x', vlessRequest('example.com', 443, PAYLOAD, '99999999-0000-4000-8000-000000000000'));
    expect(await outcome(baseline.s)).toBe('closed');
    const kv = users();
    for (const uuid of ['99999999-0000-4000-8000-000000000000', bob.uuid, cy.uuid, dee.uuid]) {
      const r = await upgrade(kv, '/vl/x', vlessRequest('example.com', 443, PAYLOAD, uuid));
      expect(await outcome(r.s)).toBe('closed');
      expect([r.res.status, r.s!.events, r.s!.closes]).toEqual([baseline.res.status, baseline.s!.events, baseline.s!.closes]);
    }
    expect(net.dials).toEqual([]);
  });

  test('a feed user\'s own vless_uuid now connects at the edge', async () => {
    const uuid = '0e1d2c3b-4a59-4687-9a6b-5c4d3e2f1a0b';
    const feed = { version: 1, generated_at: 'x', users: [{ id: '7', sub_token: 'ft', enabled: true, vless_uuid: uuid, nodes: [] }] };
    const kv = workerKV(testConfig({ usersRev: 'f.x' }), { [KV_KEYS.feedidx]: buildFeedIndex(feed, null) });
    const r = await upgrade(kv, '/vl/x', vlessRequest('example.com', 443, PAYLOAD, uuid));
    expect(await outcome(r.s)).toBe('dialled');
  });

  test('the shared credential is never limited per session; a user\'s own cap is', async () => {
    const kv = users(undefined, { limits: { ...defaultConfig().limits, perUUIDConcurrent: 1 } });
    for (let i = 0; i < 3; i++) {
      const r = await upgrade(kv, '/vl/x', vlessRequest('example.com', 443, PAYLOAD, SHARED_UUID));
      await until(() => net.dials.length === i + 1);
      expect(r.s!.closes).toEqual([]);
    }
    expect(registry().liveSessions('_shared')).toBe(3);
    const first = await upgrade(kv, `/vl/${fay.pt}`, vlessRequest('example.com', 443, PAYLOAD, fay.uuid));
    await until(() => net.dials.length === 4);
    const second = await upgrade(kv, `/vl/${fay.pt}`, vlessRequest('example.com', 443, PAYLOAD, fay.uuid));
    expect(await outcome(second.s)).toBe('dialled'); // the earlier dial is in the list
    await until(() => second.s!.closes.length > 0);
    expect(net.dials.length).toBe(4);
    expect(first.s!.closes).toEqual([]);
  });
});

describe('metering', () => {
  test('WebSocket: upload counts every byte from the header on, download every byte sent', async () => {
    const kv = users();
    const req = vlessRequest('example.com', 443, PAYLOAD, ana.uuid);
    const r = await upgrade(kv, `/vl/${ana.pt}`, req);
    await until(() => r.s!.sent.length > 0);
    r.s!.message(enc('more').buffer);
    await until(() => (net.written.get('example.com:443') ?? []).join('').endsWith('more'));
    expect(registry().totals(ana.id)).toEqual({ up: req.byteLength + 4, down: 2 + 5, conns: 1 });
  });

  test('XHTTP through the router, header split across reads', async () => {
    const kv = users();
    let ctl!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({ start(c) { ctl = c; } });
    const res = await route(new Request(`https://w.example/xv/${ana.pt}`, {
      method: 'POST', body, headers: { 'CF-Connecting-IP': '192.0.2.9' },
    }), envOf(kv));
    const req = new Uint8Array(vlessRequest('example.com', 443, PAYLOAD, ana.uuid));
    ctl.enqueue(req.slice(0, 10));
    ctl.enqueue(req.slice(10));
    const { value } = await res.body!.getReader().read();
    expect(new TextDecoder().decode(value!.slice(2))).toBe('HELLO');
    expect(registry().totals(ana.id)).toEqual({ up: req.byteLength, down: 7, conns: 1 });
  });

  test('the DNS relay counts the query up and the framed answer down', async () => {
    const kv = users();
    globalThis.fetch = (async () => new Response(new Uint8Array([9, 9, 9, 9, 9]))) as unknown as typeof fetch;
    const id = ana.uuid.replace(/-/g, '').match(/../g)!.map((h) => parseInt(h, 16));
    const udp = new Uint8Array([0, ...id, 0, 2, 0, 53, 1, 8, 8, 8, 8, 0, 3, 1, 2, 3]);
    const r = await upgrade(kv, `/vl/${ana.pt}`, udp.buffer);
    await until(() => r.s!.sent.length > 0);
    expect(registry().totals(ana.id)).toEqual({ up: udp.byteLength, down: 2 + 2 + 5, conns: 1 });
  });

  test('Trojan UDP DNS counts the query up and the framed answer down', async () => {
    const kv = users();
    globalThis.fetch = (async () => new Response(new Uint8Array([9, 9, 9, 9, 9]))) as unknown as typeof fetch;
    const addr = [1, 8, 8, 8, 8];
    const query = [1, 2, 3];
    const msg = new Uint8Array([
      ...enc(sha224Hex(ana.tpw)), 0x0d, 0x0a, 3, ...addr, 0, 53, 0x0d, 0x0a,
      ...addr, 0, 53, 0, query.length, 0x0d, 0x0a, ...query,
    ]);
    const r = await upgrade(kv, `/tr/${ana.pt}`, msg.buffer);
    await until(() => r.s!.sent.length > 0);
    // The answer frame: address, port, length, CRLF, then the 5 answer bytes.
    expect(registry().totals(ana.id)).toEqual({ up: msg.byteLength, down: addr.length + 2 + 2 + 2 + 5, conns: 1 });
  });

  test('a Worker that never had users meters and writes nothing', async () => {
    const kv = workerKV(testConfig());
    const r = await upgrade(kv, '/vl/x', vlessRequest('example.com', 443, PAYLOAD, SHARED_UUID));
    expect(await outcome(r.s)).toBe('dialled');
    await new Promise((res) => setTimeout(res, 5));
    expect(registry().totals('_shared')).toEqual({ up: 0, down: 0, conns: 0 });
    expect(kv.ops.put + kv.ops.list).toBe(0);
  });
});

describe('cutting a user off mid-session', () => {
  test('a panel write that disables the user closes the session and its remote socket', async () => {
    setKillPollMs(20);
    const kv = users();
    const r = await upgrade(kv, `/vl/${ana.pt}`, vlessRequest('example.com', 443, PAYLOAD, ana.uuid));
    expect(await outcome(r.s)).toBe('dialled');
    await loadDirectory(envOf(kv), testConfig({ usersRev: 'l.a' }));
    primeDirectory(envOf(kv), testConfig({ usersRev: 'l.b' }), { users: { v: 1, rev: 'l.b', users: [{ ...ana, on: false }] } });
    await until(() => r.s!.closes.length > 0);
    expect(net.closed).toContain('example.com:443');
    setKillPollMs(KILL_POLL_MS);
  });

  test('a kill from another request closes the session at its next byte, from its own request', async () => {
    let more!: () => void;
    const gate = new Promise<void>((res) => { more = res; });
    script({ 'example.com:443': { reply: [enc('HELLO'), gate, enc('MORE'), never] } });
    const kv = users();
    const r = await upgrade(kv, `/vl/${ana.pt}`, vlessRequest('example.com', 443, PAYLOAD, ana.uuid));
    await until(() => r.s!.sent.length === 1);
    await loadDirectory(envOf(kv), testConfig({ usersRev: 'l.a' }));
    foreignRequest = true; // the panel write runs in a request of its own
    try {
      primeDirectory(envOf(kv), testConfig({ usersRev: 'l.b' }), { users: { v: 1, rev: 'l.b', users: [{ ...ana, on: false }] } });
    } finally {
      foreignRequest = false;
    }
    expect(r.s!.closes).toEqual([]);
    expect(registry().liveSessions(ana.id)).toBe(0); // the slot is free already
    more(); // the remote's next bytes arrive in the session's own request
    await until(() => r.s!.closes.length > 0);
    expect(r.s!.sent.length).toBe(1); // MORE never reached the client
  });

  test('with no byte left to move, the session\'s own poll closes it', async () => {
    setKillPollMs(20);
    try {
      const kv = users();
      const r = await upgrade(kv, `/vl/${ana.pt}`, vlessRequest('example.com', 443, PAYLOAD, ana.uuid));
      await until(() => r.s!.sent.length === 1);
      await loadDirectory(envOf(kv), testConfig({ usersRev: 'l.a' }));
      foreignRequest = true;
      try {
        primeDirectory(envOf(kv), testConfig({ usersRev: 'l.b' }), { users: { v: 1, rev: 'l.b', users: [{ ...ana, on: false }] } });
      } finally {
        foreignRequest = false;
      }
      await until(() => r.s!.closes.length > 0, 500);
      expect(net.closed).toContain('example.com:443');
    } finally {
      setKillPollMs(KILL_POLL_MS);
    }
  });

  test('another isolate\'s change is caught by the recheck after 30 s of activity', async () => {
    const kv = users();
    const r = await upgrade(kv, `/vl/${ana.pt}`, vlessRequest('example.com', 443, PAYLOAD, ana.uuid));
    expect(await outcome(r.s)).toBe('dialled');
    // Written by another isolate: this one only sees it through the config.
    kv.store.set(KV_KEYS.users, { value: JSON.stringify({ v: 1, rev: 'l.b', users: [{ ...ana, on: false }] }) });
    kv.store.set(KV_KEYS.config, { value: JSON.stringify(testConfig({ usersRev: 'l.b' })) });
    setSystemTime(new Date(Date.now() + 31_000));
    r.s!.message(enc('keepalive').buffer);
    await until(() => r.s!.closes.length > 0);
  });
});

describe('Backend Mode', () => {
  const backend = (over = {}) => ({ backend: { ...defaultConfig().backend, enabled: true, url: 'https://be.example/fe', nativeRelay: true, ...over } });
  let upstream: Sock;
  let fetched = 0;
  beforeEach(() => {
    fetched = 0;
    upstream = new Sock();
    globalThis.fetch = (async () => {
      fetched++;
      return { status: 101, webSocket: upstream, headers: new Headers() } as unknown as Response;
    }) as unknown as typeof fetch;
  });

  test('with shared access off, an unknown or disabled path token gets the decoy', async () => {
    const kv = users(undefined, { ...backend(), accounts: { sharedAccess: false, usageWriteBudget: 300 } });
    for (const pt of ['not-a-token', bob.pt]) expect((await upgrade(kv, `/vl/${pt}`)).res.status).toBe(404);
    expect(fetched).toBe(0);
  });

  test('a capped user goes through the JS relay and is counted; an uncapped one keeps the native splice', async () => {
    const capped = mintUser('gggggggggg', 'gus', { limitGB: 5 }, now);
    const kv = users([ana, capped], backend());
    const c = await upgrade(kv, `/vl/${capped.pt}`);
    expect(upstream.accepted).toBe(1); // the native path hands the socket back unaccepted
    c.s!.message(new ArrayBuffer(4));
    upstream.fire('message', { data: new ArrayBuffer(10) });
    expect(registry().totals(capped.id)).toEqual({ up: 4, down: 10, conns: 1 });
    upstream.fire('close', { code: 1000, reason: '' });
    expect(registry().liveSessions(capped.id)).toBe(0);

    upstream = new Sock();
    const native = await upgrade(kv, `/vl/${ana.pt}`);
    expect((native.res as unknown as { webSocket: unknown }).webSocket).toBe(upstream);
    expect(upstream.accepted).toBe(0);
    expect(registry().totals(ana.id).conns).toBe(1);
  });

  test('the XHTTP bridge to a backend counts both directions and reports its end once', async () => {
    const seen = { up: 0, down: 0, done: 0, kill: null as null | (() => void) };
    const meter = {
      up: (n: number) => { seen.up += n; }, down: (n: number) => { seen.down += n; },
      done: () => { seen.done++; }, onKill: (fn: () => void) => { seen.kill = fn; },
    };
    let ctl!: ReadableStreamDefaultController<Uint8Array>;
    const upload = new ReadableStream<Uint8Array>({ start(c) { ctl = c; } });
    const ws = new Sock();
    const res = bridge(upload, ws as unknown as WebSocket, meter);
    ctl.enqueue(new Uint8Array(6));
    await until(() => ws.sent.length === 1);
    ws.fire('message', { data: new ArrayBuffer(11) });
    const { value } = await res.body!.getReader().read();
    expect([value!.byteLength, seen.up, seen.down]).toEqual([11, 6, 11]);
    seen.kill!();
    ws.fire('close', {});
    expect(seen.done).toBe(1);
  });

  test('a user routed to the edge skips the backend when fallback is allowed', async () => {
    const direct = mintUser('hhhhhhhhhh', 'hal', { route: 'edge' }, now);
    const kv = users([direct], backend({ fallbackToEdge: true }));
    const r = await upgrade(kv, `/vl/${direct.pt}`, vlessRequest('example.com', 443, PAYLOAD, direct.uuid));
    expect(fetched).toBe(0);
    expect(await outcome(r.s)).toBe('dialled');
  });
});
