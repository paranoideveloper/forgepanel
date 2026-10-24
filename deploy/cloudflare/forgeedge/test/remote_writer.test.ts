/**
 * The upload side holds one writer per remote socket instead of taking one per
 * chunk (G13). Order is unchanged, and when a retry replaces the socket the
 * writer follows it. Merging queued chunks into larger writes was measured on
 * workerd too, and left out: it cost more per chunk than it saved.
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { vlessOverSocket } from '../src/protocols/vless';
import { trojanOverSocket } from '../src/protocols/trojan';
import type { OutboundOptions } from '../src/protocols/outbound';
import { FakeWS, net, script, unscript, until, enc, vlessRequest, trojanRequest, TEST_UUID } from './_fakes';

const TARGET = 'example.com:443';
const RELAY = 'relay.example.com:8443';
const never = new Promise<never>(() => {});
const direct: OutboundOptions = { proxyIPMode: 'off', proxyIPs: [], nat64Prefixes: [], dohUpstream: '' };
const relayed: OutboundOptions = { ...direct, proxyIPMode: 'proxyip', proxyIPs: [RELAY] };
const parts = Array.from({ length: 10 }, (_, i) => `part${i}`);

afterEach(unscript);

describe('one writer per remote socket (G13)', () => {
  test('VLESS: ten chunks after the first payload, in order, through one held writer', async () => {
    script({ [TARGET]: { reply: [never] } });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: TEST_UUID, outbound: direct, dohUpstream: '' });
    ws.message(vlessRequest('example.com', 443, 'HELLO'));
    for (const p of parts) ws.message(enc(p).buffer as ArrayBuffer);
    await until(() => (net.written.get(TARGET) ?? []).length === 11);
    expect(net.written.get(TARGET)).toEqual(['HELLO', ...parts]);
    // One for the first payload (the dial path), one held by the sink.
    expect(net.writers.get(TARGET)).toBe(2);
  });

  test('Trojan: the same', async () => {
    script({ '192.0.2.1:443': { reply: [never] } });
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound: direct });
    ws.message(trojanRequest('pw', [192, 0, 2, 1], 443, 'HELLO'));
    for (const p of parts) ws.message(enc(p).buffer as ArrayBuffer);
    await until(() => (net.written.get('192.0.2.1:443') ?? []).length === 11);
    expect(net.written.get('192.0.2.1:443')).toEqual(['HELLO', ...parts]);
    expect(net.writers.get('192.0.2.1:443')).toBe(2);
  });

  test('when a no-data exit hands the session to a relay, later chunks follow the new socket', async () => {
    let hangUp!: () => void;
    script({
      [TARGET]: { reply: [new Promise<void>((r) => { hangUp = r; }), 'close'] },
      [RELAY]: { reply: [enc('world'), never] },
    });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: TEST_UUID, outbound: relayed, dohUpstream: '' });
    ws.message(vlessRequest('example.com', 443, 'HELLO'));
    ws.message(enc('early').buffer as ArrayBuffer);
    await until(() => (net.written.get(TARGET) ?? []).length === 2);

    hangUp(); // the direct socket closes having said nothing: the relay race runs
    await until(() => ws.sent.length > 0);
    ws.message(enc('late').buffer as ArrayBuffer);
    await until(() => (net.written.get(RELAY) ?? []).length === 2);
    expect(net.written.get(TARGET)).toEqual(['HELLO', 'early']);
    expect(net.written.get(RELAY)).toEqual(['HELLO', 'late']);
  });
});
