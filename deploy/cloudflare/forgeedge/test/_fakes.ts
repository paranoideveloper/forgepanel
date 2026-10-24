/**
 * Scripted stand-ins for the data path's two sockets: the client WebSocket and
 * the remote TCP socket `cloudflare:sockets` would open. _setup.ts routes the
 * stubbed connect() to `globalThis.__testConnect`, which `script()` installs and
 * `unscript()` removes.
 */

import { sha224Hex } from '../src/common/sha';

/** What the remote does once read: chunks, a clean close, an error, or a pause until a promise settles. */
export type Step = Uint8Array | 'close' | Error | Promise<unknown>;

export interface Behaviour {
  connect?: 'throw';
  open?: 'reject';
  write?: 'throw';
  reply?: Step[];
}

export const enc = (s: string) => new TextEncoder().encode(s);
export const dec = (b: ArrayBuffer | Uint8Array) => new TextDecoder().decode(b);

/** What the scripted sockets saw: dials, the text written to each, and which were closed. */
export const net = {
  dials: [] as string[],
  written: new Map<string, string[]>(),
  closed: [] as string[],
};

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
        if (!net.written.has(key)) net.written.set(key, []);
        net.written.get(key)!.push(dec(chunk));
      },
    }),
    close() {
      net.closed.push(key);
      return Promise.resolve();
    },
  };
}

/** Install a dialer. An unscripted destination refuses the connect. */
export function script(map: Record<string, Behaviour>): void {
  net.dials = [];
  net.written = new Map();
  net.closed = [];
  (globalThis as { __testConnect?: unknown }).__testConnect = (addr: { hostname: string; port: number }) => {
    const key = `${addr.hostname}:${addr.port}`;
    net.dials.push(key);
    const b = map[key] ?? { connect: 'throw' };
    if (b.connect === 'throw') throw new Error(`connect refused: ${key}`);
    return fakeSocket(key, b);
  };
}

export function unscript(): void {
  delete (globalThis as { __testConnect?: unknown }).__testConnect;
}

/** The server side of a client WebSocket, recording what happened to it and in which order. */
export class FakeWS {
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
  message(data: ArrayBuffer | string): void {
    for (const fn of this.handlers.get('message') ?? []) fn({ data });
  }
}

export async function until(cond: () => boolean, ms = 1000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 1));
  }
}

export const TEST_UUID = '11111111-1111-4111-8111-111111111111';

/** A VLESS TCP request for `host:port` (domain address) carrying `payload`. */
export function vlessRequest(host: string, port: number, payload: string, uuid = TEST_UUID): ArrayBuffer {
  const id = uuid.replace(/-/g, '').match(/../g)!.map((h) => parseInt(h, 16));
  const name = enc(host);
  return new Uint8Array([0, ...id, 0, 1, port >> 8, port & 0xff, 2, name.length, ...name, ...enc(payload)]).buffer;
}

/** A Trojan CONNECT request for the IPv4 `ip:port` carrying `payload`. */
export function trojanRequest(password: string, ip: number[], port: number, payload: string): ArrayBuffer {
  return new Uint8Array([
    ...enc(sha224Hex(password)), 0x0d, 0x0a, 1, 1, ...ip, port >> 8, port & 0xff, 0x0d, 0x0a, ...enc(payload),
  ]).buffer;
}
