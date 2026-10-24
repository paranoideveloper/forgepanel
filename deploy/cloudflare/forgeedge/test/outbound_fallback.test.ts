/**
 * The outbound dial path against scripted sockets: which failures reach the
 * relay race, that the client WebSocket is still open when the winner answers,
 * that refused destinations are never dialled, and that Cloudflare-hosted ones
 * skip the direct dial.
 *
 * `cloudflare:sockets` is stubbed in _setup.ts; each test installs a dialer
 * (_fakes.ts) that hands out fake sockets by `host:port` and records every dial.
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { handleTCPOutbound, CLOSE_REFUSED, type OutboundOptions } from '../src/protocols/outbound';
import { vlessOverSocket } from '../src/protocols/vless';
import { trojanOverSocket } from '../src/protocols/trojan';
import {
  FakeWS, net, script, unscript, until, enc, vlessRequest, trojanRequest, TEST_UUID, type Behaviour, type Step,
} from './_fakes';

const VLESS_OK = [0, 0];
const noLog = () => {};

afterEach(unscript);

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
      expect(net.dials).toEqual(['example.com:443', RELAY]);
      expect(net.written.get(RELAY)).toEqual(['HELLO']);
      expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
      expect(ws.events[0]).toBe('send');
      expect(remote.value).not.toBeNull();
    });
  }

  test('a read that errors before any byte: retried, and the WebSocket is not closed first', async () => {
    script({ 'example.com:443': { reply: [new Error('connection reset')] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.events.includes('close'));
    expect(net.dials).toEqual(['example.com:443', RELAY]);
    expect(ws.events).toEqual(['send', 'close']);
    expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
  });

  test('a socket that closes with zero bytes is still retried, as before', async () => {
    script({ 'example.com:443': { reply: ['close'] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.events.includes('close'));
    expect(net.dials).toEqual(['example.com:443', RELAY]);
    expect(ws.events).toEqual(['send', 'close']);
  });

  test('a read that errors AFTER data is not retried: the client is closed', async () => {
    script({ 'example.com:443': { reply: [enc('partial'), new Error('connection reset')] }, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.events.includes('close'));
    expect(net.dials).toEqual(['example.com:443']);
    expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('partial')]);
  });

  test('with no relay configured, a failed connect is one dial and a 1011 close', async () => {
    script({ 'example.com:443': { connect: 'throw' } });
    const { ws } = await dial('example.com', 443, direct());
    expect(net.dials).toEqual(['example.com:443']);
    expect(ws.sent).toEqual([]);
    expect(ws.closes).toEqual([[1011, 'destination unreachable']]);
  });

  test('a relay that fails too closes the client 1011, and nothing is dialled twice', async () => {
    script({ 'example.com:443': { reply: [new Error('connection reset')] }, [RELAY]: { connect: 'throw' } });
    const { ws } = await dial('example.com', 443, relayed());
    await until(() => ws.closes.length > 0);
    expect(net.dials).toEqual(['example.com:443', RELAY]);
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
    expect(net.dials).toEqual(['example.com:443']);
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
      expect(net.dials).toEqual([]);
      expect(ws.sent).toEqual([]);
      expect(ws.closes).toEqual([[CLOSE_REFUSED, 'destination not allowed']]);
      expect(remote.value).toBeNull();
    });
  }

  test('587 is dialled normally while mail submission is allowed', async () => {
    script({ 'mail.example.com:587': { reply: [enc('220 ready'), 'close'] } });
    const { ws } = await dial('mail.example.com', 587, direct());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual(['mail.example.com:587']);
  });
});

describe('Cloudflare-hosted destinations go straight to the relays (G05)', () => {
  const answer = { reply: [enc('world'), 'close'] as Step[] };

  for (const address of ['app.workers.dev', 'SITE.pages.dev', 'edge.example.com', '104.16.0.1', '2606:4700::1111']) {
    test(`${address}: no direct dial when a relay is configured`, async () => {
      script({ [RELAY]: answer });
      const { ws } = await dial(address, 443, relayed({ workerHosts: ['edge.example.com'] }));
      expect(net.dials).toEqual([RELAY]);
      expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
    });
  }

  test('NAT64 mode maps a Cloudflare literal without dialling it first', async () => {
    script({ '[2001:db8:64::6810:0001]:443': answer });
    const { ws } = await dial('104.16.0.1', 443, direct({ proxyIPMode: 'nat64', nat64Prefixes: ['[2001:db8:64::]'] }));
    expect(net.dials).toEqual(['[2001:db8:64::6810:0001]:443']);
    expect(ws.sent.length).toBe(1);
  });

  test('with no relay configured, a Cloudflare destination is dialled direct as before', async () => {
    script({ 'app.workers.dev:443': answer });
    const { ws } = await dial('app.workers.dev', 443, direct());
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual(['app.workers.dev:443']);
  });

  test('an ordinary destination still egresses directly', async () => {
    script({ 'example.com:443': answer, [RELAY]: answer });
    const { ws } = await dial('example.com', 443, relayed({ workerHosts: ['edge.example.com'] }));
    await until(() => ws.sent.length > 0);
    expect(net.dials).toEqual(['example.com:443']);
  });
});

describe('through the protocol handlers', () => {
  const UUID = TEST_UUID;

  test('VLESS: chunks sent while the throw-path retry runs reach the winner, in order', async () => {
    script({ 'example.com:443': { connect: 'throw' }, [RELAY]: { reply: [enc('world'), new Promise(() => {})] } });
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: UUID, outbound: relayed(), dohUpstream: '' });
    ws.message(vlessRequest('example.com', 443, 'HELLO'));
    ws.message(enc('MORE').buffer as ArrayBuffer);
    await until(() => (net.written.get(RELAY) ?? []).length === 2);
    expect(net.dials).toEqual(['example.com:443', RELAY]);
    expect(net.written.get(RELAY)).toEqual(['HELLO', 'MORE']);
    expect(Array.from(ws.sent[0])).toEqual([...VLESS_OK, ...enc('world')]);
  });

  test('VLESS: a private destination is refused with 1008', async () => {
    script({});
    const ws = new FakeWS();
    vlessOverSocket(ws as unknown as WebSocket, '', { uuid: UUID, outbound: relayed(), dohUpstream: '' });
    ws.message(vlessRequest('10.1.2.3', 443, 'HELLO'));
    await until(() => ws.closes.length > 0);
    expect(net.dials).toEqual([]);
    expect(ws.closes).toEqual([[CLOSE_REFUSED, 'destination not allowed']]);
  });

  test('Trojan: port 25 is refused with 1008', async () => {
    script({});
    const ws = new FakeWS();
    trojanOverSocket(ws as unknown as WebSocket, '', { password: 'pw', outbound: relayed() });
    ws.message(trojanRequest('pw', [192, 0, 2, 1], 25, 'EHLO'));
    await until(() => ws.closes.length > 0);
    expect(net.dials).toEqual([]);
    expect(ws.closes[0]).toEqual([CLOSE_REFUSED, 'destination not allowed']);
  });
});
