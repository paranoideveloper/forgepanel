/**
 * The upstream exit dialer (G08): the exact SOCKS5 (RFC 1928/1929) and HTTP
 * CONNECT bytes, replies that arrive in pieces, the bytes that follow a reply,
 * every way an exit can say no, TLS to an https:// exit, and the wiring into
 * the outbound path (the exit is the first dial, its address is guarded, and a
 * failed exit falls back to the relay race).
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { connectRequest, dialExit, socksRequest } from '../src/protocols/exit';
import { handleTCPOutbound, type OutboundOptions } from '../src/protocols/outbound';
import type { ProxyLink } from '../src/edge/chain';
import { FakeWS, net, script, unscript, until, enc, dec } from './_fakes';

const EXIT = 'exit.example.net:1080';
const socksExit = (creds: Partial<ProxyLink> = {}): ProxyLink =>
  ({ kind: 'socks5', host: 'exit.example.net', port: 1080, tls: false, ...creds });
const httpExit = (creds: Partial<ProxyLink> = {}): ProxyLink =>
  ({ kind: 'http', host: 'exit.example.net', port: 1080, tls: false, ...creds });

afterEach(unscript);

/**
 * A proxy on the far side of a socket: `answer` sees each write and returns the
 * reply chunks to send (several chunks model a reply split across reads).
 */
function proxy(answer: (written: Uint8Array, n: number) => Uint8Array[]) {
  const writes: Uint8Array[] = [];
  let ctl!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  const options: unknown[] = [];
  const sock = {
    opened: Promise.resolve({}),
    closed: new Promise<void>(() => {}),
    readable: new ReadableStream<Uint8Array>({ start(c) { ctl = c; } }),
    writable: new WritableStream<Uint8Array>({
      write(chunk) {
        const bytes = new Uint8Array(chunk);
        writes.push(bytes);
        for (const r of answer(bytes, writes.length)) ctl.enqueue(r);
      },
    }),
    close() { closed = true; try { ctl.close(); } catch { /* already */ } return Promise.resolve(); },
  };
  return {
    writes, options, isClosed: () => closed,
    behaviour: { serve: (o: unknown) => { options.push(o); return sock; } },
  };
}

/** A SOCKS5 server: `method` it picks, auth `status`, CONNECT `rep`, and what it sends right after the reply. */
function socksServer(o: { method?: number; status?: number; rep?: number; after?: string; split?: boolean } = {}) {
  const ok = [5, o.rep ?? 0, 0, 1, 192, 0, 2, 9, 0x04, 0x38];
  return proxy((w) => {
    const pieces = (b: number[]) => (o.split ? b.map((x) => new Uint8Array([x])) : [new Uint8Array(b)]);
    if (w[0] === 5 && w[1] !== 1) return pieces([5, o.method ?? (w.includes(2) && w[1] === 2 ? 2 : 0)]);
    if (w[0] === 1) return pieces([1, o.status ?? 0]);
    if (w[0] === 5 && w[1] === 1 && w[2] === 0 && w.length > 4) {
      return [...pieces(ok), ...(o.after ? [enc(o.after)] : [])];
    }
    // A greeting offering exactly one method.
    return pieces([5, o.method ?? 0]);
  });
}

async function readOne(sock: Socket): Promise<string> {
  const reader = sock.readable.getReader();
  const { value } = await reader.read();
  reader.releaseLock();
  return dec(value as Uint8Array);
}

describe('SOCKS5 CONNECT requests (RFC 1928)', () => {
  const port = [0x01, 0xbb]; // 443
  test('IPv4', () => {
    expect(Array.from(socksRequest('192.0.2.1', 443))).toEqual([5, 1, 0, 1, 192, 0, 2, 1, ...port]);
  });
  test('a domain', () => {
    expect(Array.from(socksRequest('example.com', 443))).toEqual([5, 1, 0, 3, 11, ...enc('example.com'), ...port]);
  });
  test('IPv6, with "::" expanded to all sixteen bytes, bracketed or not', () => {
    const want = [5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, ...port];
    for (const a of ['2001:db8::1', '[2001:db8::1]', '2001:db8:0:0:0:0:0:1', '2001:0db8:0000::0001']) {
      expect(Array.from(socksRequest(a, 443))).toEqual(want);
    }
    expect(Array.from(socksRequest('2001:db8::8a2e:370:7334', 443)).slice(4, 20))
      .toEqual([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x8a, 0x2e, 0x03, 0x70, 0x73, 0x34]);
    expect(Array.from(socksRequest('::ffff:192.0.2.1', 443)).slice(4, 20))
      .toEqual([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]);
    expect(Array.from(socksRequest('::', 80)).slice(4)).toEqual([...new Array(16).fill(0), 0, 80]);
  });
  test('a name over 255 bytes is refused', () => {
    expect(() => socksRequest(`${'a'.repeat(250)}.example`, 443)).toThrow('1 to 255');
  });
});

describe('dialling through a SOCKS5 exit', () => {
  test('without credentials: greeting 05 01 00, then the CONNECT', async () => {
    const srv = socksServer();
    script({ [EXIT]: srv.behaviour });
    await dialExit(socksExit(), 'example.com', 443);
    expect(srv.writes.map((w) => Array.from(w))).toEqual([[5, 1, 0], Array.from(socksRequest('example.com', 443))]);
    expect(net.dials).toEqual([EXIT]);
  });

  test('with credentials: offers 00 and 02, then the RFC 1929 sub-negotiation', async () => {
    const srv = socksServer();
    script({ [EXIT]: srv.behaviour });
    await dialExit(socksExit({ username: 'user', password: 'päss' }), '192.0.2.1', 443);
    const pass = enc('päss');
    expect(Array.from(srv.writes[0])).toEqual([5, 2, 0, 2]);
    expect(Array.from(srv.writes[1])).toEqual([1, 4, ...enc('user'), pass.length, ...pass]);
    expect(Array.from(srv.writes[2])).toEqual(Array.from(socksRequest('192.0.2.1', 443)));
  });

  test('replies split byte by byte still parse, and bytes after the reply are the first read', async () => {
    const srv = socksServer({ split: true, after: 'SSH-2.0-banner' });
    script({ [EXIT]: srv.behaviour });
    const sock = await dialExit(socksExit({ username: 'u', password: 'p' }), 'example.com', 22);
    expect(await readOne(sock)).toBe('SSH-2.0-banner');
  });

  for (const [what, srv, msg] of [
    ['rejects the credentials', () => socksServer({ status: 1 }), 'refused the username and password'],
    ['refuses the connection', () => socksServer({ rep: 5 }), 'connection refused'],
    ['accepts none of our methods', () => socksServer({ method: 0xff }), 'none of the offered'],
  ] as const) {
    test(`an exit that ${what} fails the dial and is closed`, async () => {
      const s = srv();
      script({ [EXIT]: s.behaviour });
      await expect(dialExit(socksExit({ username: 'u', password: 'p' }), 'example.com', 443)).rejects.toThrow(msg);
      expect(s.isClosed()).toBe(true);
    });
  }

  test('an exit that wants credentials we do not have fails the dial', async () => {
    script({ [EXIT]: socksServer({ method: 2 }).behaviour });
    await expect(dialExit(socksExit(), 'example.com', 443)).rejects.toThrow('wants a username');
  });

  test('an exit that never answers fails the dial at the deadline', async () => {
    const silent = proxy(() => []);
    script({ [EXIT]: silent.behaviour });
    await expect(dialExit(socksExit(), 'example.com', 443, 30)).rejects.toThrow('in time');
    expect(silent.isClosed()).toBe(true);
  });
});

describe('dialling through an HTTP CONNECT exit', () => {
  const ok = (rest = '') => proxy(() => [enc(`HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\n${rest}`)]);

  test('the request names the destination, brackets IPv6, and carries Basic credentials', () => {
    expect(dec(connectRequest(httpExit(), 'example.com', 443)))
      .toBe('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n');
    expect(dec(connectRequest(httpExit({ username: 'u', password: 'p' }), '2001:db8::1', 443)))
      .toBe('CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n');
  });

  test('a destination name that could end a header line is refused', () => {
    expect(() => connectRequest(httpExit(), 'example.com\r\nX-Evil: 1', 443)).toThrow('control characters');
  });

  test('bytes that follow the 200 in the same read are kept, not dropped', async () => {
    const srv = ok('220 smtp ready');
    script({ [EXIT]: srv.behaviour });
    const sock = await dialExit(httpExit(), 'example.com', 443);
    expect(await readOne(sock)).toBe('220 smtp ready');
  });

  test('a reply head split across reads still parses', async () => {
    const head = enc('HTTP/1.0 200 OK\r\n\r\nhello');
    script({ [EXIT]: proxy(() => Array.from(head, (b) => new Uint8Array([b]))).behaviour });
    const sock = await dialExit(httpExit(), 'example.com', 443);
    expect(await readOne(sock)).toBe('h'); // the first byte after the head, as it came
  });

  for (const [what, reply, msg] of [
    ['407', 'HTTP/1.1 407 Proxy Authentication Required\r\n\r\n', '407'],
    ['403', 'HTTP/1.1 403 Forbidden\r\n\r\n', '403'],
    ['not HTTP', 'SSH-2.0-x\r\n\r\n', 'HTTP response'],
    ['a head over 8 KiB', `HTTP/1.1 200 OK\r\nX: ${'a'.repeat(9000)}`, 'over 8192'],
  ] as const) {
    test(`an answer of ${what} fails the dial`, async () => {
      const srv = proxy(() => [enc(reply)]);
      script({ [EXIT]: srv.behaviour });
      await expect(dialExit(httpExit(), 'example.com', 443)).rejects.toThrow(msg);
      expect(srv.isClosed()).toBe(true);
    });
  }

  test('an https:// exit is dialled with TLS from the start; http:// is not', async () => {
    const tls = ok();
    script({ [EXIT]: tls.behaviour });
    await dialExit(httpExit({ tls: true }), 'example.com', 443);
    expect(tls.options).toEqual([{ secureTransport: 'on', allowHalfOpen: false }]);

    const plain = ok();
    script({ [EXIT]: plain.behaviour });
    await dialExit(httpExit(), 'example.com', 443);
    expect(plain.options).toEqual([undefined]);
  });
});

describe('the outbound path with an exit', () => {
  const RELAY = 'relay.example.com:8443';
  const opts = (extra: Partial<OutboundOptions> = {}): OutboundOptions => ({
    proxyIPMode: 'proxyip', proxyIPs: [RELAY], nat64Prefixes: [], dohUpstream: '', exit: socksExit(), ...extra,
  });

  async function dial(address: string, o: OutboundOptions) {
    const ws = new FakeWS();
    const remote: { value: Socket | null } = { value: null };
    await handleTCPOutbound(remote, address, 443, enc('HELLO'), ws as unknown as WebSocket, new Uint8Array([0, 0]), o, () => {});
    return { ws, remote };
  }

  test('the first dial goes to the exit, then the first payload, and the answer reaches the client', async () => {
    const srv = socksServer({ after: 'world' });
    script({ [EXIT]: srv.behaviour, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const { ws } = await dial('example.com', opts());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT]);
    expect(dec(srv.writes[2])).toBe('HELLO');
    expect(dec(ws.sent[0].subarray(2))).toBe('world');
  });

  test('a Cloudflare-hosted destination goes through the exit too, not the relay race', async () => {
    script({ [EXIT]: socksServer({ after: 'cf' }).behaviour, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const { ws } = await dial('104.16.0.1', opts());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT]);
  });

  test('an exit that cannot be reached falls back to the relay race', async () => {
    script({ [EXIT]: { connect: 'throw' }, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const { ws } = await dial('example.com', opts());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT, RELAY]);
    expect(dec(ws.sent[0].subarray(2))).toBe('relay');
  });

  test('an exit at a private address is never dialled', async () => {
    script({ '10.0.0.5:1080': socksServer().behaviour });
    const { ws } = await dial('example.com', opts({
      proxyIPMode: 'off', proxyIPs: [], exit: { kind: 'socks5', host: '10.0.0.5', port: 1080, tls: false },
    }));
    expect(net.dials).toEqual([]);
    expect(ws.closes).toEqual([[1011, 'destination unreachable']]);
  });

  test('the destination guard still runs first: no exit dial for a refused destination', async () => {
    script({ [EXIT]: socksServer().behaviour });
    const { ws } = await dial('192.168.1.1', opts());
    expect(net.dials).toEqual([]);
    expect(ws.closes[0][0]).toBe(1008);
  });
});

describe('exitStrict: the exit or nothing', () => {
  const RELAY = 'relay.example.com:8443';
  const opts = (extra: Partial<OutboundOptions> = {}): OutboundOptions => ({
    proxyIPMode: 'proxyip', proxyIPs: [RELAY], nat64Prefixes: [], dohUpstream: '', exit: socksExit(), ...extra,
  });
  const deadExit = async () => ({ updatedAt: '', entries: { [`exit:${EXIT}`]: { ok: false, latencyMs: null, at: Date.now(), detail: '' } } });

  async function dial(o: OutboundOptions) {
    const ws = new FakeWS();
    await handleTCPOutbound({ value: null }, 'example.com', 443, enc('HELLO'), ws as unknown as WebSocket, null, o, () => {});
    return ws;
  }

  /** An exit that says yes, takes the first payload, then closes without a byte back. */
  const silentExit = () => ({
    serve: () => {
      let ctl!: ReadableStreamDefaultController<Uint8Array>;
      return {
        opened: Promise.resolve({}),
        closed: new Promise<void>(() => {}),
        readable: new ReadableStream<Uint8Array>({ start(c) { ctl = c; } }),
        writable: new WritableStream<Uint8Array>({
          write(chunk) {
            const w = new Uint8Array(chunk);
            if (w[0] === 5 && w.length === 3) ctl.enqueue(new Uint8Array([5, 0]));
            else if (w[0] === 5 && w.length > 4) ctl.enqueue(new Uint8Array([5, 0, 0, 1, 192, 0, 2, 9, 0x04, 0x38]));
            else queueMicrotask(() => ctl.close()); // the first payload: the far side hangs up
          },
        }),
        close() { try { ctl.close(); } catch { /* closed */ } return Promise.resolve(); },
      };
    },
  });

  for (const [why, exit] of [
    ['cannot be reached', () => ({ connect: 'throw' })],
    ['refuses the connection', () => socksServer({ rep: 5 }).behaviour],
    ['takes the stream and closes having said nothing', silentExit],
  ] as const) {
    test(`on: an exit that ${why} closes the client 1011, and the relay is never dialled`, async () => {
      script({ [EXIT]: exit() as never, [RELAY]: { reply: [enc('relay'), 'close'] } });
      const ws = await dial(opts({ exitStrict: true }));
      await until(() => ws.closes.length > 0);
      expect(net.dials).toEqual([EXIT]);
      expect(ws.closes).toEqual([[1011, 'destination unreachable']]);
      expect(ws.sent).toEqual([]);
    });
  }

  test('off: an exit that refuses the connection falls back to the relay race', async () => {
    script({ [EXIT]: socksServer({ rep: 5 }).behaviour, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const ws = await dial(opts());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT, RELAY]);
  });

  test('off: an exit that closes having said nothing falls back to the relay race too', async () => {
    script({ [EXIT]: silentExit(), [RELAY]: { reply: [enc('relay'), 'close'] } });
    const ws = await dial(opts());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT, RELAY]);
  });

  test('off (the default): the same failure falls back to the relay race', async () => {
    script({ [EXIT]: { connect: 'throw' }, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const ws = await dial(opts());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT, RELAY]);
  });

  test('on, with the exit marked dead: it is still dialled (no other way out), and a revived one carries the stream', async () => {
    script({ [EXIT]: socksServer({ after: 'via exit' }).behaviour, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const ws = await dial(opts({ exitStrict: true, health: deadExit }));
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([EXIT]);
    expect(dec(ws.sent[0])).toBe('via exit');
  });

  test('on, with the exit marked dead and really down: 1011, the relay never dialled', async () => {
    script({ [EXIT]: { connect: 'throw' }, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const ws = await dial(opts({ exitStrict: true, health: deadExit }));
    await until(() => ws.closes.length > 0);
    expect(net.dials).toEqual([EXIT]);
    expect(ws.closes).toEqual([[1011, 'destination unreachable']]);
  });

  test('off, with the exit marked dead: skipped, straight to the relay race', async () => {
    script({ [EXIT]: socksServer().behaviour, [RELAY]: { reply: [enc('relay'), 'close'] } });
    const ws = await dial(opts({ health: deadExit }));
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual([RELAY]);
  });
});
