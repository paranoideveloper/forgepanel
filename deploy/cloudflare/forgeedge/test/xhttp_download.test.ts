/**
 * XHTTP download backpressure. The adapter reports what it holds for the
 * client, and the downstream pump stops reading the remote while that is over
 * DOWNLOAD_HIGH, so TCP slows the origin instead of the Worker's queue growing.
 * Both pumps are covered: the direct dial (pipeTo) and the relay race's winner
 * (a reader loop). Sends are also merged into DOWNLOAD_BATCH chunks (G14).
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { XhttpSocket, DOWNLOAD_BATCH, DOWNLOAD_HIGH, DOWNLOAD_LOW } from '../src/protocols/xhttp';
import { handleTCPOutbound, type OutboundOptions } from '../src/protocols/outbound';
import { net, script, unscript, until, enc, type Behaviour } from './_fakes';

const CHUNK = 4096;
const N = 1024; // 4 MiB from the origin: four times DOWNLOAD_HIGH
const TARGET = 'example.com:443';
const RELAY = 'relay.example.com:8443';
const HEADER = [0, 0];
const noLog = () => {};
const settle = () => new Promise((r) => setTimeout(r, 20));

/** Chunk i is filled with i mod 251, so order and loss both show in the bytes. */
const chunk = (i: number) => new Uint8Array(CHUNK).fill(i % 251);
const origin = (): Behaviour => ({ reply: [...Array.from({ length: N }, (_, i) => chunk(i)), 'close'] });
/** The same bytes from an origin slower than its client: a burst of 16 chunks every millisecond. */
const pacedOrigin = (): Behaviour => ({
  reply: [...Array.from({ length: N }, (_, i) => i % 16 === 0
    ? [new Promise((r) => setTimeout(r, i / 16)), chunk(i)] : [chunk(i)]).flat(), 'close'],
});

afterEach(unscript);

/** One outbound to the scripted origin, with an XHTTP adapter as the client socket. */
async function session(opts: Partial<OutboundOptions> = {}) {
  const sock = new XhttpSocket(new ReadableStream<Uint8Array>({ start() {} }));
  const remote: { value: Socket | null } = { value: null };
  await handleTCPOutbound(remote, 'example.com', 443, enc('GET'), sock as unknown as WebSocket, new Uint8Array(HEADER), {
    proxyIPMode: 'off', proxyIPs: [], nat64Prefixes: [], dohUpstream: '', ...opts,
  }, noLog);
  return sock;
}

/**
 * Read the whole download (the direct path leaves the socket open once the
 * origin is done, so this stops at the byte count), with `pace` between reads,
 * tracking the most the adapter ever held.
 */
async function drain(sock: XhttpSocket, pace?: () => Promise<unknown>) {
  const reader = sock.readable.getReader();
  const parts: Uint8Array[] = [];
  let peak = sock.bufferedAmount;
  for (let got = 0; got < HEADER.length + N * CHUNK;) {
    const { value, done } = await reader.read();
    if (done) break;
    parts.push(value);
    got += value.byteLength;
    peak = Math.max(peak, sock.bufferedAmount);
    if (pace) await pace();
  }
  reader.releaseLock();
  const all = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let at = 0;
  for (const p of parts) { all.set(p, at); at += p.byteLength; }
  return { all, peak };
}

/** The origin's bytes, as the client must see them: the VLESS header, then every chunk in order. */
function expectIntact(all: Uint8Array) {
  expect(all.byteLength).toBe(HEADER.length + N * CHUNK);
  expect(Array.from(all.subarray(0, 2))).toEqual(HEADER);
  for (let i = 0; i < N; i++) {
    const at = HEADER.length + i * CHUNK;
    if (all[at] !== i % 251 || all[at + CHUNK - 1] !== i % 251) throw new Error(`chunk ${i} out of place`);
  }
}

for (const [path, key] of [['direct dial', TARGET], ['relay winner', RELAY]] as const) {
  const opts: Partial<OutboundOptions> = key === RELAY ? { proxyIPMode: 'proxyip', proxyIPs: [RELAY] } : {};
  const scripted = (b: Behaviour) => script(key === RELAY ? { [TARGET]: { connect: 'throw' }, [RELAY]: b } : { [TARGET]: b });

  describe(`XHTTP download backpressure (${path})`, () => {
    test('a client that stops reading stops the origin read, with the queue bounded', async () => {
      scripted(origin());
      const sock = await session(opts);
      await until(() => (net.reads.get(key) ?? 0) > 0);
      await settle();

      // Held at the high mark (plus the chunk that crossed it), and not reading on.
      const paused = net.reads.get(key)!;
      expect(sock.bufferedAmount).toBeGreaterThan(DOWNLOAD_HIGH - CHUNK);
      expect(sock.bufferedAmount).toBeLessThanOrEqual(DOWNLOAD_HIGH + CHUNK + HEADER.length);
      expect(paused).toBeLessThan(N / 2);
      await settle();
      expect(net.reads.get(key)).toBe(paused);

      // A slow reader gets everything, in order, without the queue ever passing the mark.
      const { all, peak } = await drain(sock, async () => { await Promise.resolve(); });
      expectIntact(all);
      expect(peak).toBeLessThanOrEqual(DOWNLOAD_HIGH + CHUNK + HEADER.length);
      expect(net.reads.get(key)).toBe(N);
    });

    test('a client faster than its origin is never held', async () => {
      scripted(pacedOrigin());
      const sock = await session(opts);
      let held = 0;
      const drained = sock.drained.bind(sock);
      sock.drained = () => { const p = drained(); if (p) held++; return p; };
      const { all, peak } = await drain(sock);
      expectIntact(all);
      expect(held).toBe(0);
      expect(peak).toBeLessThan(DOWNLOAD_LOW);
    });

    test('a client that leaves while held releases the pump and the origin socket', async () => {
      scripted(origin());
      const sock = await session(opts);
      await until(() => sock.bufferedAmount > DOWNLOAD_HIGH);
      await sock.readable.cancel();
      expect(sock.readyState).toBe(3);
      await until(() => net.closed.includes(key));
      expect(net.reads.get(key)).toBeLessThan(N / 2);
    });
  });
}

describe('XHTTP download batching (G14)', () => {
  const idle = () => new XhttpSocket(new ReadableStream<Uint8Array>({ start() {} }));
  const PER_BATCH = DOWNLOAD_BATCH / CHUNK;

  test('4 KiB sends leave as full batches, in order; the remainder goes out on the next turn', async () => {
    const sock = idle();
    for (let i = 0; i < 2 * PER_BATCH + 8; i++) sock.send(chunk(i));
    expect(sock.bufferedAmount).toBe((2 * PER_BATCH + 8) * CHUNK);
    const reader = sock.readable.getReader();
    for (let b = 0; b < 2; b++) {
      const { value } = await reader.read();
      expect(value!.byteLength).toBe(DOWNLOAD_BATCH);
      for (let i = 0; i < PER_BATCH; i++) expect(value![i * CHUNK]).toBe((b * PER_BATCH + i) % 251);
    }
    const { value } = await reader.read(); // only the timer flushes this one
    expect(value!.byteLength).toBe(8 * CHUNK);
    expect(value![0]).toBe((2 * PER_BATCH) % 251);
  });

  test('a lone small send is not held for company, and is copied out of the batch buffer', async () => {
    const sock = idle();
    sock.send(enc('hi'));
    const { value } = await sock.readable.getReader().read();
    expect(new TextDecoder().decode(value)).toBe('hi');
    expect(value!.buffer.byteLength).toBe(2);
  });

  test('a send of a batch or more passes straight through, after whatever was waiting', async () => {
    const sock = idle();
    sock.send(chunk(1));
    sock.send(new Uint8Array(2 * DOWNLOAD_BATCH).fill(2));
    const reader = sock.readable.getReader();
    expect((await reader.read()).value).toEqual(chunk(1));
    expect((await reader.read()).value!.byteLength).toBe(2 * DOWNLOAD_BATCH);
  });

  test('close() sends what is waiting before ending the download', async () => {
    const sock = idle();
    sock.send(enc('tail'));
    sock.close();
    const reader = sock.readable.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe('tail');
    expect((await reader.read()).done).toBe(true);
  });
});
