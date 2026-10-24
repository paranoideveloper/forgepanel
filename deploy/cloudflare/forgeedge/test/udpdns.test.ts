/**
 * DNS over the VLESS and Trojan UDP framings, answered by DoH (G03). Frames are
 * reassembled at every split offset by the carry-over buffer; Trojan UDP
 * (command 3) is answered only to port 53; the VLESS relay no longer drops a
 * datagram split across two messages; and both work over XHTTP.
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { FrameSplitter, answerFrame, type Framing } from '../src/protocols/udpdns';
import { vlessOverSocket } from '../src/protocols/vless';
import { trojanOverSocket } from '../src/protocols/trojan';
import { xhttpSession } from '../src/protocols/xhttp';
import type { OutboundOptions } from '../src/protocols/outbound';
import { sha224Hex } from '../src/common/sha';
import { FakeWS, script, unscript, until, enc, TEST_UUID } from './_fakes';

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; unscript(); });

const outbound: OutboundOptions = { proxyIPMode: 'off', proxyIPs: [], nat64Prefixes: [], dohUpstream: '' };
const DOH = 'https://doh.example.com/dns-query';
const u16 = (n: number) => [n >> 8, n & 0xff];
const join = (...parts: number[][]) => new Uint8Array(parts.flat());

/** A DNS query whose bytes say which one it is. */
const query = (id: number, size = 29) => Array.from({ length: size }, (_, i) => (i < 2 ? u16(id)[i] : (id + i) & 0xff));
const vlessFrame = (q: number[]) => [...u16(q.length), ...q];
const ADDRS: [string, number[]][] = [
  ['IPv4', [1, 192, 0, 2, 53]], ['domain', [3, 11, ...enc('example.com')]],
  ['IPv6', [4, 0x20, 0x01, 0x0d, 0xb8, ...new Array(11).fill(0), 0x35]],
];
const trojanFrame = (addr: number[], q: number[], port = 53) => [...addr, ...u16(port), ...u16(q.length), 0x0d, 0x0a, ...q];

/** A DoH upstream that answers each query with its own bytes reversed, and records what it was sent. */
function doh() {
  const seen: { url: string; type: string | null; body: number[] }[] = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    const body = Array.from(new Uint8Array(init.body as ArrayBuffer | Uint8Array));
    seen.push({ url: String(url), type: new Headers(init.headers as Record<string, string>).get('content-type'), body });
    return new Response(new Uint8Array([...body].reverse()));
  }) as unknown as typeof fetch;
  return seen;
}

function splitEverywhere(framing: Framing, stream: Uint8Array): Uint8Array[][] {
  const runs: Uint8Array[][] = [];
  for (let at = 0; at <= stream.length; at++) {
    const s = new FrameSplitter(framing);
    runs.push([...s.push(stream.slice(0, at)), ...s.push(stream.slice(at))].map((d) => d.payload));
  }
  return runs;
}

describe('the carry-over buffer', () => {
  test('VLESS: two datagrams come out whole wherever the stream is cut', () => {
    const q1 = query(1), q2 = query(2, 300);
    for (const got of splitEverywhere('vless', join(vlessFrame(q1), vlessFrame(q2)))) {
      expect(got.map((p) => Array.from(p))).toEqual([q1, q2]);
    }
  });

  for (const [name, addr] of ADDRS) {
    test(`Trojan ${name}: two datagrams come out whole wherever the stream is cut, with their source to answer from`, () => {
      const q1 = query(1), q2 = query(2);
      const stream = join(trojanFrame(addr, q1), trojanFrame(addr, q2));
      for (const got of splitEverywhere('trojan', stream)) {
        expect(got.map((p) => Array.from(p))).toEqual([q1, q2]);
      }
      const [d] = new FrameSplitter('trojan').push(stream);
      expect(Array.from(d.from)).toEqual([...addr, ...u16(53)]);
      expect(d.port).toBe(53);
    });
  }

  test('a malformed Trojan frame is an error, not a silent drop', () => {
    expect(() => new FrameSplitter('trojan').push(join([9, 1, 2, 3, 4, 0, 53, 0, 1, 0x0d, 0x0a, 7]))).toThrow('address type 9');
    expect(() => new FrameSplitter('trojan').push(join([1, 192, 0, 2, 53, 0, 53, 0, 1, 0, 0, 7]))).toThrow('CR LF');
  });

  test('answers are framed the way the query was', () => {
    const [d] = new FrameSplitter('trojan').push(join(trojanFrame(ADDRS[1][1], query(1))));
    expect(Array.from(answerFrame('trojan', d, new Uint8Array([7, 8, 9]))))
      .toEqual([...ADDRS[1][1], ...u16(53), 0, 3, 0x0d, 0x0a, 7, 8, 9]);
    expect(Array.from(answerFrame('vless', d, new Uint8Array([7, 8, 9])))).toEqual([0, 3, 7, 8, 9]);
  });
});

function trojanUdpHeader(port = 53, addr = [1, 192, 0, 2, 53]): number[] {
  return [...enc(sha224Hex('pw')), 0x0d, 0x0a, 3, ...addr, ...u16(port), 0x0d, 0x0a];
}

describe('Trojan UDP for DNS', () => {
  test('queries go to DoH and come back framed, including one split across two messages', async () => {
    const seen = doh();
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound, dohUpstream: DOH });
    const addr = ADDRS[1][1];
    const q1 = query(1), q2 = query(2);
    const second = trojanFrame(addr, q2);
    ws.message(join(trojanUdpHeader(), trojanFrame(addr, q1), second.slice(0, 7)).buffer);
    ws.message(new Uint8Array(second.slice(7)).buffer);
    await until(() => ws.sent.length === 2);

    expect(seen.map((s) => [s.url, s.type, s.body])).toEqual([
      [DOH, 'application/dns-message', q1], [DOH, 'application/dns-message', q2],
    ]);
    const answers = ws.sent.map((b) => Array.from(b));
    expect(answers).toContainEqual([...addr, ...u16(53), ...u16(q1.length), 0x0d, 0x0a, ...[...q1].reverse()]);
    expect(answers).toContainEqual([...addr, ...u16(53), ...u16(q2.length), 0x0d, 0x0a, ...[...q2].reverse()]);
  });

  test('a datagram to another port is dropped; the session goes on', async () => {
    const seen = doh();
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound, dohUpstream: DOH });
    ws.message(join(trojanUdpHeader(), trojanFrame(ADDRS[0][1], query(1), 5353), trojanFrame(ADDRS[0][1], query(2))).buffer);
    await until(() => ws.sent.length === 1);
    expect(seen.map((s) => s.body)).toEqual([query(2)]);
    expect(ws.closes).toEqual([]);
  });

  test('UDP to anything but port 53 is refused at the header, and nothing is asked of DoH', async () => {
    const seen = doh();
    script({});
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound, dohUpstream: DOH });
    ws.message(join(trojanUdpHeader(443), trojanFrame(ADDRS[0][1], query(1), 443)).buffer);
    await until(() => ws.closes.length > 0);
    expect(seen).toEqual([]);
  });

  test('over XHTTP, with the header and the frames cut at awkward places', async () => {
    doh();
    let ctl!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({ start(c) { ctl = c; } });
    const res = xhttpSession(new Request('https://w.example/xt/x', { method: 'POST', body }), (sock) => {
      trojanOverSocket(sock, '', { password: 'pw', outbound, dohUpstream: DOH, byteStream: true });
    });
    const q1 = query(1);
    const all = join(trojanUdpHeader(), trojanFrame(ADDRS[2][1], q1));
    for (const cut of [[0, 30], [30, 61], [61, 75], [75, all.length]]) ctl.enqueue(all.slice(cut[0], cut[1]));
    const reader = res.body!.getReader();
    const { value } = await reader.read();
    expect(Array.from(value!)).toEqual([...ADDRS[2][1], ...u16(53), ...u16(q1.length), 0x0d, 0x0a, ...[...q1].reverse()]);
  });
});

describe('VLESS UDP for DNS keeps a split datagram (it used to drop it)', () => {
  const vlessUdp = (payload: number[]) => {
    const name = enc('dns.example.com');
    const id = TEST_UUID.replace(/-/g, '').match(/../g)!.map((h) => parseInt(h, 16));
    return [0, ...id, 0, 2, ...u16(53), 2, name.length, ...name, ...payload];
  };

  test('a query cut across two messages is answered once, under the response header', async () => {
    const seen = doh();
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: TEST_UUID, outbound, dohUpstream: DOH });
    const q1 = query(1, 40), q2 = query(2, 40);
    const frames = [...vlessFrame(q1), ...vlessFrame(q2)];
    ws.message(new Uint8Array(vlessUdp(frames.slice(0, 20))).buffer);
    ws.message(new Uint8Array(frames.slice(20, 50)).buffer);
    ws.message(new Uint8Array(frames.slice(50)).buffer);
    await until(() => ws.sent.length === 2);
    expect(seen.map((s) => s.body)).toEqual([q1, q2]);
    const sent = ws.sent.map((b) => Array.from(b));
    const withHeader = sent.filter((b) => b[0] === 0 && b[1] === 0);
    expect(withHeader.length).toBe(1); // the [version, 0] prefix rides on the first answer only
    expect(sent.map((b) => (b === withHeader[0] ? b.slice(2) : b))).toContainEqual(vlessFrame([...q2].reverse()));
  });

  test('queries in one chunk are asked of DoH at the same time, not one after another', async () => {
    let started = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    globalThis.fetch = (async (_u: string, init: RequestInit) => {
      if (++started === 2) release();
      await gate; // a serial relay never gets the second request in: this would hang
      return new Response(new Uint8Array(init.body as ArrayBuffer));
    }) as unknown as typeof fetch;
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: TEST_UUID, outbound, dohUpstream: DOH });
    ws.message(new Uint8Array(vlessUdp([...vlessFrame(query(1)), ...vlessFrame(query(2))])).buffer);
    await until(() => ws.sent.length === 2);
  });
});
