// The per-isolate meter. Several registries stand in for several isolates. The
// properties that matter: bytes add up exactly, limits are per isolate and
// forgiving of a phone changing networks, writes are paced and never counted
// twice, and no client IP ever reaches KV.
import { describe, expect, test } from 'bun:test';
import { FakeKV, envOf } from './_kv';
import { UsageRegistry, kvSink, normIP, type AcctHandle } from '../src/accounts/usage';
import { emptyUsageDoc } from '../src/accounts/fold';
import { DAY_MS, dayKey } from '../src/accounts/policy';
import { KV_KEYS } from '../src/config/schema';
import type { PartDoc, Principal } from '../src/accounts/types';

const T0 = Date.UTC(2026, 9, 1, 8);
const MIN = 60_000;

function user(over: Partial<Principal> = {}): Principal {
  return {
    uid: 'u1', kind: 'local', name: 'a', token: 't', on: true, exp: 0, hold: 0, rd: 0, created: T0,
    limit: 0, rq: 0, dev: 0, conc: 0, route: 'auto', uuid: 'x', th: 'y', pt: 'z', ...over,
  };
}
const SHARED: Principal = { ...user({ uid: '_shared', kind: 'shared' }) };
const LIMITS = { enabled: true, perUUIDConcurrent: 2 };

function admitted(reg: UsageRegistry, p: Principal, ip: string, now = T0): AcctHandle {
  const a = reg.admit(p, ip, now, LIMITS);
  if (!a.ok) throw new Error(`refused: ${a.reason}`);
  return a.handle;
}

function part(kv: FakeKV, day = dayKey(T0)): PartDoc | undefined {
  const key = [...kv.store.keys()].find((k) => k.startsWith(`${KV_KEYS.acctPrefix}${day}:`));
  return key ? kv.json<PartDoc>(key) : undefined;
}

describe('counting', () => {
  test('up and down bytes are the sum of the chunks, through the socket facade', async () => {
    const reg = new UsageRegistry(() => 'iso1');
    const now = Date.now(); // the facade meters on the real clock
    const h = admitted(reg, user(), '192.0.2.1', now);
    const sent: unknown[] = [];
    const ws = { readyState: 1, send: (d: unknown) => sent.push(d), close: () => { (ws as { readyState: number }).readyState = 3; } };
    const down = reg.wrapDown(h, ws);
    down.send(new Uint8Array(100));
    down.send(new ArrayBuffer(50));
    down.send('abc');
    reg.meterUp(h, 40, now);
    reg.meterUp(h, 2, now);
    expect(sent.length).toBe(3);
    expect(down.readyState).toBe(1);
    down.close();
    expect(down.readyState).toBe(3);
    const kv = new FakeKV();
    await reg.maybeFlush(kvSink(envOf(kv)), now);
    expect(part(kv, dayKey(now))!.u.u1.slice(0, 3)).toEqual([42, 153, 1]);
  });

  test('release is idempotent, so hooking it to close and error both is safe', () => {
    const reg = new UsageRegistry();
    const h = admitted(reg, user(), '192.0.2.1');
    admitted(reg, user(), '192.0.2.2');
    reg.release(h);
    reg.release(h);
    expect(reg.liveSessions('u1')).toBe(1);
    expect(reg.liveIPs('u1')).toBe(1);
  });
});

describe('per-isolate limits', () => {
  test('live sessions are capped by the user, else by the Worker default, and only when limits are on', () => {
    const reg = new UsageRegistry();
    admitted(reg, user(), '192.0.2.1');
    admitted(reg, user(), '192.0.2.1');
    expect(reg.admit(user(), '192.0.2.1', T0, LIMITS)).toEqual({ ok: false, reason: 'concurrent' });
    expect(reg.admit(user(), '192.0.2.1', T0, { enabled: false, perUUIDConcurrent: 2 }).ok).toBe(true);
    const one = user({ uid: 'u2', conc: 1 });
    admitted(reg, one, '192.0.2.1');
    expect(reg.admit(one, '192.0.2.1', T0, LIMITS).ok).toBe(false);
  });

  test('IPv6 counts per /64, and a phone moving from Wi-Fi to 4G gets in once its old sockets close', () => {
    const reg = new UsageRegistry();
    const p = user({ dev: 1, conc: 10 });
    const wifi = admitted(reg, p, '2001:db8:1:2::a');
    const wifi2 = admitted(reg, p, '2001:db8:1:2:ffff::b');
    expect(reg.admit(p, '2001:db8:1:3::1', T0, LIMITS)).toEqual({ ok: false, reason: 'devices' });
    reg.release(wifi);
    reg.release(wifi2);
    expect(reg.admit(p, '2001:db8:1:3::1', T0, LIMITS).ok).toBe(true);
  });

  test('the shared credential is never limited per device or per session', () => {
    const reg = new UsageRegistry();
    for (let i = 0; i < 10; i++) admitted(reg, { ...SHARED, dev: 1, conc: 1 }, `192.0.2.${i}`);
    expect(reg.liveSessions('_shared')).toBe(10);
  });

  test('IP normalisation', () => {
    expect(normIP('192.0.2.7')).toBe('192.0.2.7');
    expect(normIP('[2001:db8::1]')).toBe('2001:db8:0:0::/64');
    expect(normIP('2001:0db8:0001:0002:aaaa:bbbb:cccc:dddd')).toBe('2001:db8:1:2::/64');
    expect(normIP('::ffff:192.0.2.9')).toBe('192.0.2.9');
    expect(normIP('')).toBe('');
  });
});

describe('cutting sessions off', () => {
  const tick = () => new Promise((r) => setTimeout(r, 1));

  test('crossing a cap in this isolate closes that user\'s sessions, and only theirs', async () => {
    const reg = new UsageRegistry();
    const closed: string[] = [];
    const a = admitted(reg, user({ limit: 1000 }), '192.0.2.1');
    const b = admitted(reg, user({ uid: 'u2' }), '192.0.2.2');
    reg.onKill(a, () => closed.push('a'));
    reg.onKill(b, () => closed.push('b'));
    reg.meterUp(a, 600);
    reg.meterDown(a, 400);
    expect(reg.liveSessions('u1')).toBe(0); // the slot is free at once
    await tick(); // the close runs outside the stream callback that crossed the cap
    expect(closed).toEqual(['a']);
    expect(reg.liveSessions('u2')).toBe(1);
  });

  test('a kill only marks: each session closes itself at its next byte, not from the caller', async () => {
    const reg = new UsageRegistry();
    const closed: string[] = [];
    const a = admitted(reg, user(), '192.0.2.1');
    reg.onKill(a, () => closed.push('a'));
    reg.killUser('u1');
    await tick();
    expect(closed).toEqual([]); // a panel write or another session must not touch its sockets
    const sent: unknown[] = [];
    const down = reg.wrapDown(a, { readyState: 1, send: (d: unknown) => sent.push(d), close() {} });
    down.send(new Uint8Array(5));
    await tick();
    expect([closed, sent.length]).toEqual([['a'], 0]);
  });

  test('a recheck after a disable closes the session; a fresh usage base marks every user over a cap', async () => {
    const reg = new UsageRegistry();
    const closed: string[] = [];
    const a = admitted(reg, user(), '192.0.2.1');
    reg.onKill(a, () => closed.push('a'));
    expect(reg.recheck(a, user(), T0)).toBe(true);
    expect(reg.recheck(a, user({ on: false }), T0)).toBe(false);
    await tick();
    expect(closed).toEqual(['a']);

    const b = admitted(reg, user({ uid: 'u3', limit: 100 }), '192.0.2.3');
    reg.onKill(b, () => closed.push('b'));
    reg.setBase({ ...emptyUsageDoc('e'), open: { u3: { [dayKey(T0)]: [100, 0, 1] } } }, T0);
    expect(reg.liveSessions('u3')).toBe(0);
    reg.meterUp(b, 1);
    await tick();
    expect(closed).toEqual(['a', 'b']);
  });
});

describe('paced writes', () => {
  test('the bucket holds one token per flush interval', async () => {
    const reg = new UsageRegistry(() => 'iso1');
    reg.setBase({ ...emptyUsageDoc('e'), flushMs: 30 * MIN }, T0);
    const kv = new FakeKV({}, () => T0);
    const sink = kvSink(envOf(kv));
    const h = admitted(reg, user(), '192.0.2.1');
    reg.meterUp(h, 10, T0);
    expect(await reg.maybeFlush(sink, T0)).toBe(1);
    reg.meterUp(h, 10, T0 + MIN);
    expect(await reg.maybeFlush(sink, T0 + 10 * MIN)).toBe(0);
    expect(await reg.maybeFlush(sink, T0 + 29 * MIN)).toBe(0);
    expect(await reg.maybeFlush(sink, T0 + 30 * MIN)).toBe(1);
    expect(await reg.maybeFlush(sink, T0 + 61 * MIN)).toBe(0); // nothing new to write
  });

  test('a shorter interval from the fold applies to the wait already running', async () => {
    const reg = new UsageRegistry(() => 'iso1');
    const sink = kvSink(envOf(new FakeKV()));
    const h = admitted(reg, user(), '192.0.2.1');
    reg.meterUp(h, 1, T0);
    expect(await reg.maybeFlush(sink, T0)).toBe(1); // the default 30 minutes now run
    reg.setBase({ ...emptyUsageDoc('e'), flushMs: 10 * MIN }, T0 + MIN);
    reg.meterUp(h, 1, T0 + 2 * MIN);
    expect(await reg.maybeFlush(sink, T0 + 9 * MIN)).toBe(0);
    expect(await reg.maybeFlush(sink, T0 + 10 * MIN)).toBe(1);
  });

  test('an idle isolate with a megabyte unwritten flushes early, borrowing the next token', async () => {
    const reg = new UsageRegistry(() => 'iso1');
    reg.setBase({ ...emptyUsageDoc('e'), flushMs: 60 * MIN }, T0);
    const sink = kvSink(envOf(new FakeKV()));
    const h = admitted(reg, user(), '192.0.2.1');
    reg.meterUp(h, 1, T0);
    expect(await reg.maybeFlush(sink, T0)).toBe(1);
    reg.meterDown(h, 2 << 20, T0 + MIN);
    expect(await reg.maybeFlush(sink, T0 + 15 * MIN)).toBe(0); // still live
    reg.release(h);
    expect(await reg.maybeFlush(sink, T0 + 15 * MIN)).toBe(1);
    reg.meterUp(h, 5, T0 + 20 * MIN);
    expect(await reg.maybeFlush(sink, T0 + 70 * MIN)).toBe(0); // paying back the borrowed token
    expect(await reg.maybeFlush(sink, T0 + 2 * 60 * MIN)).toBe(1);
  });

  test('at midnight the previous day\'s final part is written exactly once', async () => {
    const reg = new UsageRegistry(() => 'iso1');
    reg.setBase({ ...emptyUsageDoc('e'), flushMs: 6 * 60 * MIN }, T0);
    const kv = new FakeKV();
    const sink = kvSink(envOf(kv));
    const day1End = Date.UTC(2026, 9, 1, 23, 50);
    const h = admitted(reg, user(), '192.0.2.1', day1End);
    reg.meterUp(h, 7, day1End);
    expect(await reg.maybeFlush(sink, day1End)).toBe(1);
    reg.meterUp(h, 3, day1End + 5 * MIN);
    const day2 = Date.UTC(2026, 9, 2, 0, 5);
    reg.meterUp(h, 1, day2);
    expect(await reg.maybeFlush(sink, day2)).toBe(1); // day 1's final, on the rollover token
    expect(part(kv, '20261001')!.u.u1[0]).toBe(10);
    expect(await reg.maybeFlush(sink, day2 + MIN)).toBe(0);
    expect(kv.puts.get(`${KV_KEYS.acctPrefix}20261001:iso1`)).toBe(2);
  });

  test('a failed write is superseded by the next cumulative one: nothing counted twice', async () => {
    const reg = new UsageRegistry(() => 'iso1');
    reg.setBase({ ...emptyUsageDoc('e'), flushMs: 10 * MIN }, T0);
    const kv = new FakeKV();
    const sink = kvSink(envOf(kv));
    const h = admitted(reg, user(), '192.0.2.1');
    reg.meterUp(h, 100, T0);
    kv.failPut = () => true;
    expect(await reg.maybeFlush(sink, T0)).toBe(1);
    expect(part(kv)).toBeUndefined();
    kv.failPut = () => false;
    reg.meterUp(h, 50, T0 + MIN);
    await reg.maybeFlush(sink, T0 + 10 * MIN);
    expect(part(kv)!.u.u1[0]).toBe(150);
    expect(reg.localDelta('u1', T0 + 10 * MIN).up).toBe(0);
  });
});

describe('privacy', () => {
  test('no client IP, v4 or v6, ever reaches KV', async () => {
    const kv = new FakeKV();
    const sink = kvSink(envOf(kv));
    for (let i = 0; i < 3; i++) {
      const reg = new UsageRegistry(() => `iso${i}`);
      const ips = ['192.0.2.77', '198.51.100.23', '2001:db8:abcd:12::99'];
      const hs = ips.map((ip) => admitted(reg, user({ uid: `u${i}`, conc: 10 }), ip, T0 + i * DAY_MS));
      for (const h of hs) reg.meterUp(h, 1000, T0 + i * DAY_MS);
      hs.forEach((h) => reg.release(h));
      await reg.maybeFlush(sink, T0 + i * DAY_MS);
    }
    const dump = kv.dump();
    expect(dump.length).toBeGreaterThan(0);
    for (const needle of ['192.0.2', '198.51.100', '2001:db8', 'abcd', '/64']) expect(dump).not.toContain(needle);
  });
});
