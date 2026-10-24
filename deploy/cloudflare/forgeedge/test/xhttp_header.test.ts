/**
 * XHTTP's upload is a byte stream, so a VLESS or Trojan request header can
 * arrive split over any number of reads. The handlers collect it until it
 * parses (HeaderReader), then pass every byte after it on unchanged and in
 * order. A WebSocket message is a whole frame, and that path still parses the
 * first message alone.
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { HeaderReader, MAX_HEADER_BYTES, parseTrojanHeader, parseVlessHeader } from '../src/protocols/framing';
import { vlessOverSocket } from '../src/protocols/vless';
import { trojanOverSocket } from '../src/protocols/trojan';
import { xhttpSession } from '../src/protocols/xhttp';
import type { OutboundOptions } from '../src/protocols/outbound';
import { route } from '../src/router';
import { defaultConfig, KV_KEYS } from '../src/config/schema';
import { sha224Hex } from '../src/common/sha';
import { FakeWS, net, script, unscript, until, enc, TEST_UUID } from './_fakes';

const PASSWORD = 'pw';
const PAYLOAD = 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n';
const outbound: OutboundOptions = { proxyIPMode: 'off', proxyIPs: [], nat64Prefixes: [], dohUpstream: '' };
const never = new Promise<never>(() => {});

const uuid = TEST_UUID.replace(/-/g, '').match(/../g)!.map((h) => parseInt(h, 16));
const IPV4 = [192, 0, 2, 1];
const IPV6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]; // 2001:db8::1
const DOMAIN = [...enc('example.com')];

/** A request header for each protocol and address type, and where it dials. */
interface Case { proto: 'vless' | 'trojan'; name: string; header: number[]; dials: string }

const vless = (atype: number, addr: number[], addons: number[] = []) =>
  [0, ...uuid, addons.length, ...addons, 1, 443 >> 8, 443 & 0xff, atype, ...addr];
const trojan = (atype: number, addr: number[]) =>
  [...enc(sha224Hex(PASSWORD)), 0x0d, 0x0a, 1, atype, ...addr, 443 >> 8, 443 & 0xff, 0x0d, 0x0a];

const CASES: Case[] = [
  { proto: 'vless', name: 'IPv4', header: vless(1, IPV4), dials: '192.0.2.1:443' },
  { proto: 'vless', name: 'domain', header: vless(2, [DOMAIN.length, ...DOMAIN]), dials: 'example.com:443' },
  { proto: 'vless', name: 'IPv6', header: vless(3, IPV6), dials: '[2001:db8:0:0:0:0:0:1]:443' },
  { proto: 'vless', name: 'domain with addons', header: vless(2, [DOMAIN.length, ...DOMAIN], [0x0a, 3, 1, 2, 3]),
    dials: 'example.com:443' },
  { proto: 'trojan', name: 'IPv4', header: trojan(1, IPV4), dials: '192.0.2.1:443' },
  { proto: 'trojan', name: 'domain', header: trojan(3, [DOMAIN.length, ...DOMAIN]), dials: 'example.com:443' },
  { proto: 'trojan', name: 'IPv6', header: trojan(4, IPV6), dials: '[2001:db8:0:0:0:0:0:1]:443' },
];

const parse = (c: Case, b: ArrayBuffer) =>
  c.proto === 'vless' ? parseVlessHeader(b, TEST_UUID) : parseTrojanHeader(b, PASSWORD);

afterEach(unscript);

/** An upload body the test feeds. */
function upload() {
  let ctl!: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({ start(c) { ctl = c; } });
  return { stream, push: (b: Uint8Array) => ctl.enqueue(b) };
}

/** One XHTTP session, wired as the router wires it, fed `reads` as separate body reads. */
function session(c: Case, reads: Uint8Array[]) {
  const up = upload();
  const res = xhttpSession(new Request('https://w.example/x/', { method: 'POST', body: up.stream }), (sock) => {
    if (c.proto === 'vless') vlessOverSocket(sock, '', { uuid: TEST_UUID, outbound, dohUpstream: '', byteStream: true });
    else trojanOverSocket(sock, '', { password: PASSWORD, outbound, byteStream: true });
  });
  for (const r of reads) up.push(r);
  return res;
}

const written = (key: string) => (net.written.get(key) ?? []).join('');

describe('the parsers say when a header is merely incomplete', () => {
  for (const c of CASES) {
    test(`${c.proto} ${c.name}: every strict prefix is incomplete, the whole header parses`, () => {
      const full = new Uint8Array(c.header);
      for (let n = 0; n < full.length; n++) {
        const r = parse(c, full.slice(0, n).buffer);
        if (r.ok || !r.incomplete) throw new Error(`prefix of ${n} bytes: ${JSON.stringify(r)}`);
      }
      const r = parse(c, full.buffer);
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.rawDataIndex).toBe(full.length);
    });
  }

  test('real errors are not reported as incomplete', () => {
    const wrongUser = new Uint8Array(vless(1, IPV4));
    wrongUser[1] ^= 0xff;
    const badType = new Uint8Array(vless(9, IPV4));
    const emptyDomain = new Uint8Array(vless(2, [0, ...DOMAIN]));
    const wrongPassword = new Uint8Array(trojan(1, IPV4));
    wrongPassword[0] = 0x7a;
    const noCRLF = new Uint8Array(trojan(1, IPV4));
    noCRLF[56] = 0x20;
    for (const [what, r] of [
      ['wrong uuid', parseVlessHeader(wrongUser.buffer, TEST_UUID)],
      ['vless address type 9', parseVlessHeader(badType.buffer, TEST_UUID)],
      ['empty domain', parseVlessHeader(emptyDomain.buffer, TEST_UUID)],
      ['wrong password', parseTrojanHeader(wrongPassword.buffer, PASSWORD)],
      ['missing CRLF', parseTrojanHeader(noCRLF.buffer, PASSWORD)],
    ] as const) {
      if (r.ok || r.incomplete) throw new Error(`${what}: ${JSON.stringify(r)}`);
    }
  });
});

describe('XHTTP: a header split across reads', () => {
  for (const c of CASES) {
    const whole = new Uint8Array([...c.header, ...enc(PAYLOAD)]);

    test(`${c.proto} ${c.name}: split at every offset, it dials once and the payload follows in order`, async () => {
      for (let at = 1; at < whole.length; at++) {
        script({ [c.dials]: { reply: [never] } });
        session(c, [whole.slice(0, at), whole.slice(at)]);
        try {
          await until(() => written(c.dials) === PAYLOAD, 300);
        } catch {
          throw new Error(`split at ${at}: dials ${JSON.stringify(net.dials)}, wrote ${JSON.stringify(written(c.dials))}`);
        }
        expect(net.dials).toEqual([c.dials]);
      }
    });

    test(`${c.proto} ${c.name}: one byte per read`, async () => {
      script({ [c.dials]: { reply: [never] } });
      session(c, Array.from(whole, (b) => new Uint8Array([b])));
      await until(() => written(c.dials) === PAYLOAD);
      expect(net.dials).toEqual([c.dials]);
    });
  }

  test('a wrong uuid split across reads is refused as before: the session ends, nothing is dialled', async () => {
    const bad = new Uint8Array([...vless(1, IPV4), ...enc(PAYLOAD)]);
    bad[5] ^= 0xff;
    script({ '192.0.2.1:443': { reply: [never] } });
    const res = session(CASES[0], [bad.slice(0, 10), bad.slice(10, 30), bad.slice(30)]);
    expect(await res.text()).toBe('');
    expect(net.dials).toEqual([]);
  });

  test('a wrong Trojan password split across reads is refused the same way', async () => {
    const bad = new Uint8Array([...trojan(1, IPV4), ...enc(PAYLOAD)]);
    bad[0] = 0x7a;
    script({ '192.0.2.1:443': { reply: [never] } });
    const res = session(CASES[4], [bad.slice(0, 30), bad.slice(30)]);
    expect(await res.text()).toBe('');
    expect(net.dials).toEqual([]);
  });

  test('the router reads XHTTP headers as a stream', async () => {
    script({ 'example.com:443': { reply: [enc('HTTP/1.1 204 No Content\r\n\r\n'), never] } });
    const kv = new Map<string, string>([[KV_KEYS.config, JSON.stringify({
      ...defaultConfig(), vlessUUID: TEST_UUID, trojanPassword: PASSWORD, wsPathSalt: 's',
    })]]);
    const env = { KV: { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => { kv.set(k, v); } } };
    const up = upload();
    const res = await route(new Request('https://w.example/xv/abc/', {
      method: 'POST', body: up.stream, headers: { 'CF-Connecting-IP': '192.0.2.10' },
    }), env as never);
    const whole = new Uint8Array([...CASES[1].header, ...enc(PAYLOAD)]);
    up.push(whole.slice(0, 28)); // inside the domain
    up.push(whole.slice(28));
    await until(() => written('example.com:443') === PAYLOAD);
    const reader = res.body!.getReader();
    const { value } = await reader.read();
    expect(new TextDecoder().decode(value).slice(2)).toBe('HTTP/1.1 204 No Content\r\n\r\n');
  });
});

describe('HeaderReader bounds what it holds', () => {
  test(`past ${MAX_HEADER_BYTES} bytes without a whole header it refuses`, () => {
    const reader = new HeaderReader(() => ({ ok: false as const, message: 'short', incomplete: true as const }));
    expect(reader.feed(new ArrayBuffer(1024))).toBeNull();
    const out = reader.feed(new ArrayBuffer(1024));
    expect(out?.parsed.ok).toBe(false);
    expect(out?.parsed).not.toHaveProperty('incomplete');
    expect(out?.buf.byteLength).toBe(2048);
  });

  test('the largest real headers fit well inside the bound', () => {
    const domain = Array.from({ length: 255 }, () => 0x61);
    const longest = vless(2, [255, ...domain], Array.from({ length: 255 }, () => 0));
    expect(longest.length).toBe(533);
    expect(parseVlessHeader(new Uint8Array(longest).buffer, TEST_UUID).ok).toBe(true);
    expect(trojan(3, [255, ...domain]).length).toBe(320);
    expect(MAX_HEADER_BYTES).toBeGreaterThan(533);
  });
});

describe('WebSocket keeps parsing the first message alone', () => {
  test('a header split over two WS messages is refused, as before', async () => {
    script({ 'example.com:443': { reply: [never] } });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: TEST_UUID, outbound, dohUpstream: '' });
    const whole = new Uint8Array([...CASES[1].header, ...enc(PAYLOAD)]);
    ws.message(whole.slice(0, 28).buffer);
    await until(() => ws.closes.length > 0);
    ws.message(whole.slice(28).buffer);
    await new Promise((r) => setTimeout(r, 10));
    expect(net.dials).toEqual([]);
  });
});
