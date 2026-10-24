/**
 * The outbound dial path against scripted sockets: which failures reach the
 * relay race, that the client WebSocket is still open when the winner answers,
 * that refused destinations are never dialled, and that Cloudflare-hosted ones
 * skip the direct dial.
 *
 * `cloudflare:sockets` is stubbed in _setup.ts; each test installs a dialer that
 * hands out fake sockets by `host:port` and records every dial.
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { handleTCPOutbound, CLOSE_REFUSED, type OutboundOptions } from '../src/protocols/outbound';
import { vlessOverSocket } from '../src/protocols/vless';
import { trojanOverSocket } from '../src/protocols/trojan';
import { sha224Hex } from '../src/common/sha';

/** What the remote does once read: chunks, a clean close, an error, or a pause until a promise settles. */
type Step = Uint8Array | 'close' | Error | Promise<unknown>;

interface Behaviour {
  connect?: 'throw';
  open?: 'reject';
  write?: 'throw';
  reply?: Step[];
}

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: ArrayBuffer | Uint8Array) => new TextDecoder().decode(b);
const VLESS_OK = [0, 0];
const noLog = () => {};

let dials: string[] = [];
let written = new Map<string, string[]>();

function fakeSocket(key: string, b: Behaviour) {
  const steps = [...(b.reply ?? ['close'])];
  const opened = b.open === 'reject' ? Promise.reject(new Error('connection refused')) : Promise.resolve({});
  opened.catch(() => {});
  return {
    opened,
    closed: new Promise<void>(() => {}),
    readable: new ReadableStream<Uint8Array>({
      async pull(c) {
        for (;;) {
          const s = steps.shift() ?? 'close';
          if (s instanceof Promise) { await s; continue; }
          if (s === 'close') c.close();
          else if (s instanceof Error) c.error(s);
          else c.enqueue(s);
          return;
        }
      },
    }, { highWaterMark: 0 }),
    writable: new WritableStream<ArrayBuffer | Uint8Array>({
      write(chunk) {
        if (b.write === 'throw') throw new Error('broken pipe');
        if (!written.has(key)) written.set(key, []);
        written.get(key)!.push(dec(chunk));
      },
    }),
    close() { return Promise.resolve(); },
  };
}

/** Install a dialer. An unscripted destination refuses the connect. */
function script(map: Record<string, Behaviour>): void {
  dials = [];
  written = new Map();
  (globalThis as { __testConnect?: unknown }).__testConnect = (addr: { hostname: string; port: number }) => {
    const key = `${addr.hostname}:${addr.port}`;
    dials.push(key);
    const b = map[key] ?? { connect: 'throw' };
    if (b.connect === 'throw') throw new Error(`connect refused: ${key}`);
    return fakeSocket(key, b);
  };
}

afterEach(() => { delete (globalThis as { __testConnect?: unknown }).__testConnect; });

/** The server side of a client WebSocket, recording what happened to it and in which order. */
class FakeWS {
  readyState = 1;
  events: string[] = [];
  sent: Uint8Array[] = [];
  closes: [number | undefined, string | undefined][] = [];
  private handlers = new Map<string, ((e: unknown) => void)[]>();

  send(d: ArrayBuffer | Uint8Array): void {
    if (this.readyState !== 1) throw new Error('send on a socket that is not open');
    this.sent.push(d instanceof Uint8Array ? d : new Uint8Array(d));
    this.events.push('send');
  }
  close(code?: number, reason?: string): void {
    this.closes.push([code, reason]);
    this.events.push('close');
    this.readyState = 3;
  }
  addEventListener(type: string, fn: (e: unknown) => void): void {
    this.handlers.set(type, [...(this.handlers.get(type) ?? []), fn]);
  }
  message(data: ArrayBuffer): void {
    for (const fn of this.handlers.get('message') ?? []) fn({ data });
  }
}

async function until(cond: () => boolean, ms = 1000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 1));
  }
}

const RELAY = 'relay.example.com:8443';
const relayed = (extra: Partial<OutboundOptions> = {}): OutboundOptions => ({
  proxyIPMode: 'proxyip', proxyIPs: [RELAY], nat64Prefixes: [], dohUpstream: '', ...extra,
});
const direct = (extra: Partial<OutboundOptions> = {}): OutboundOptions =>
  relayed({ proxyIPMode: 'off', proxyIPs: [], ...extra });

/** Run one outbound for `address:port` with a VLESS response header, and return the client side. */
async function dial(address: string, port: number, opts: OutboundOptions) {
  const ws = new FakeWS();
  const remote: { value: Socket | null } = { value: null };
  await handleTCPOutbound(
    remote, address, port, enc('HELLO'), ws as unknown as WebSocket, new Uint8Array(VLESS_OK), opts, noLog,
  );
  return { ws, remote };
}

describe('a failed direct dial falls back to the relays (G04)', () => {
  const answer = { reply: [enc('world'), 'close'] as Step[] };

  for (const [name, behaviour] of [
    ['connect() throws', { connect: 'throw' }],
    ['the connection is refused (opened rejects)', { open: 'reject' }],
    ['the first write throws', { write: 'throw' }],
  ] as [string, Behaviour][]) {
    test(`${name}: the winner answers on the still-open WebSocket`, async () => {
      script({ 'example.com:443': behaviour, [RELAY]: answer });
      const { ws, remote } = await dial('example.com', 443, relayed());
      expect(dials).toEqual(['example.com:443', RELAY]);
      expect(written.get(RELAY)).toEqual(['HELLO']);
      expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
      expect(ws.events[0]).toBe('send');
      expect(remote.value).not.toBeNull();
    });
  }

  test('a read that errors before any byte: retried, and the WebSocket is not closed first', async () => {
    script({ 'example.com:443': { reply: [new Error('connection reset')] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.events.includes('close'));
    expect(dials).toEqual(['example.com:443', RELAY]);
    expect(ws.events).toEqual(['send', 'close']);
    expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
  });

  test('a socket that closes with zero bytes is still retried, as before', async () => {
    script({ 'example.com:443': { reply: ['close'] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.events.includes('close'));
    expect(dials).toEqual(['example.com:443', RELAY]);
    expect(ws.events).toEqual(['send', 'close']);
  });

  test('a read that errors AFTER data is not retried: the client is closed', async () => {
    script({ 'example.com:443': { reply: [enc('partial'), new Error('connection reset')] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.events.includes('close'));
    expect(dials).toEqual(['example.com:443']);
    expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('partial')]);
  });

  test('with no relay configured, a failed connect is one dial and a 1011 close', async () => {
    script({ 'example.com:443': { connect: 'throw' } });
    const { ws } = await dial('example.com', 443, direct());
    expect(dials).toEqual(['example.com:443']);
    expect(ws.sent).toEqual([]);
    expect(ws.closes).toEqual([[1011, 'destination unreachable']]);
  });

  test('a relay that fails too closes the client 1011, and nothing is dialled twice', async () => {
    script({ 'example.com:443': { reply: [new Error('connection reset')] }, [RELAY]: { connect: 'throw' } });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.closes.length > 0);
    expect(dials).toEqual(['example.com:443', RELAY]);
    expect(ws.closes).toEqual([[1011, 'destination unreachable']]);
  });

  test('a client that already left gets no relay dial', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    script({ 'example.com:443': { reply: [gate, new Error('connection reset')] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    ws.readyState = 2; // CLOSING: the client hung up while the dial was silent
    release();
    await until(() => ws.closes.length > 0);
    expect(dials).toEqual(['example.com:443']);
    expect(ws.sent).toEqual([]);
  });
});

describe('the dial guard closes refused destinations before any dial (G01)', () => {
  for (const [address, port, opts] of [
    ['10.0.0.1', 443, relayed()],
    ['192.168.1.1', 80, direct()],
    ['[::1]', 443, relayed()],
    ['::ffff:127.0.0.1', 443, relayed()],
    ['localhost', 8080, relayed()],
    ['mail.example.com', 25, relayed()],
    ['mail.example.com', 587, relayed({ blockMailSubmission: true })],
  ] as [string, number, OutboundOptions][]) {
    test(`${address}:${port} gets ${CLOSE_REFUSED}, nothing dialled or sent`, async () => {
      script({ [`${address}:${port}`]: { reply: [enc('x')] }, [RELAY]: { reply: [enc('x')] } });
      const { ws, remote } = await dial(address, port, opts);
      expect(dials).toEqual([]);
      expect(ws.sent).toEqual([]);
      expect(ws.closes).toEqual([[CLOSE_REFUSED, 'destination not allowed']]);
      expect(remote.value).toBeNull();
    });
  }

  test('587 is dialled normally while mail submission is allowed', async () => {
    script({ 'mail.example.com:587': { reply: [enc('220 ready'), 'close'] } });
    const { ws } = await dial('mail.example.com', 587, direct());
    await until(() => ws.sent.length > 0);
    expect(dials).toEqual(['mail.example.com:587']);
  });
});

describe('Cloudflare-hosted destinations go straight to the relays (G05)', () => {
  const answer = { reply: [enc('world'), 'close'] as Step[] };

  for (const address of ['app.workers.dev', 'SITE.pages.dev', 'edge.example.com', '104.16.0.1', '2606:4700::1111']) {
    test(`${address}: no direct dial when a relay is configured`, async () => {
      script({ [RELAY]: answer });
      const { ws } = await dial(address, 443, relayed({ workerHosts: ['edge.example.com'] }));
      expect(dials).toEqual([RELAY]);
      expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
    });
  }

  test('NAT64 mode maps a Cloudflare literal without dialling it first', async () => {
    script({ '[2001:db8:64::6810:0001]:443': answer });
    const { ws } = await dial('104.16.0.1', 443, direct({ proxyIPMode: 'nat64', nat64Prefixes: ['[2001:db8:64::]'] }));
    expect(dials).toEqual(['[2001:db8:64::6810:0001]:443']);
    expect(ws.sent.length).toBe(1);
  });

  test('with no relay configured, a Cloudflare destination is dialled direct as before', async () => {
    script({ 'app.workers.dev:443': answer });
    const { ws } = await dial('app.workers.dev', 443, direct());
    await until(() => ws.sent.length > 0);
    expect(dials).toEqual(['app.workers.dev:443']);
  });

  test('an ordinary destination still egresses directly', async () => {
    script({ 'example.com:443': answer, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed({ workerHosts: ['edge.example.com'] }));
    await until(() => ws.sent.length > 0);
    expect(dials).toEqual(['example.com:443']);
  });
});

describe('through the protocol handlers', () => {
  const UUID = '11111111-1111-4111-8111-111111111111';

  function vlessRequest(host: string, port: number, payload: string): ArrayBuffer {
    const id = UUID.replace(/-/g, '').match(/../g)!.map((h) => parseInt(h, 16));
    const name = enc(host);
    return new Uint8Array([0, ...id, 0, 1, port >> 8, port & 0xff, 2, name.length, ...name, ...enc(payload)]).buffer;
  }

  function trojanRequest(password: string, ip: number[], port: number, payload: string): ArrayBuffer {
    return new Uint8Array([
      ...enc(sha224Hex(password)), 0x0d, 0x0a, 1, 1, ...ip, port >> 8, port & 0xff, 0x0d, 0x0a, ...enc(payload),
    ]).buffer;
  }

  test('VLESS: chunks sent while the throw-path retry runs reach the winner, in order', async () => {
    script({ 'example.com:443': { connect: 'throw' }, [RELAY]: { reply: [enc('world'), new Promise(() => {})] } });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: UUID, outbound: relayed(), dohUpstream: '' });
    ws.message(vlessRequest('example.com', 443, 'HELLO'));
    ws.message(enc('MORE').buffer as ArrayBuffer);
    await until(() => (written.get(RELAY) ?? []).length === 2);
    expect(dials).toEqual(['example.com:443', RELAY]);
    expect(written.get(RELAY)).toEqual(['HELLO', 'MORE']);
    expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
  });

  test('VLESS: a private destination is refused with 1008', async () => {
    script({});
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: UUID, outbound: relayed(), dohUpstream: '' });
    ws.message(vlessRequest('10.1.2.3', 443, 'HELLO'));
    await until(() => ws.closes.length > 0);
    expect(dials).toEqual([]);
    expect(ws.closes).toEqual([[CLOSE_REFUSED, 'destination not allowed']]);
  });

  test('Trojan: port 25 is refused with 1008', async () => {
    script({});
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound: relayed() });
    ws.message(trojanRequest('pw', [192, 0, 2, 1], 25, 'EHLO'));
    await until(() => ws.closes.length > 0);
    expect(dials).toEqual([]);
    expect(ws.closes[0]).toEqual([CLOSE_REFUSED, 'destination not allowed']);
  });
});
