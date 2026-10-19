import { afterEach, describe, expect, test } from 'bun:test';
import { XhttpSocket, bridge, xhttpSession } from '../src/protocols/xhttp';
import { resetBackendHealth } from '../src/protocols/backend';
import { route } from '../src/router';
import { defaultConfig, KV_KEYS } from '../src/config/schema';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

/** An upload stream the test controls. */
function upload() {
  let ctl!: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({ start(c) { ctl = c; } });
  return { stream, push: (s: string) => ctl.enqueue(enc(s)), end: () => ctl.close() };
}

async function readAll(r: ReadableStream<Uint8Array>): Promise<string> {
  let out = '';
  const reader = r.getReader();
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return out;
    out += dec(value);
  }
}

const tick = () => new Promise((r) => setTimeout(r, 5));

/** Enough of a workerd WebSocket for the bridge. */
class FakeWS {
  sent: string[] = [];
  closed = false;
  private l = new Map<string, ((ev: unknown) => void)[]>();
  accept() {}
  send(d: Uint8Array) { this.sent.push(dec(d)); }
  close() { this.closed = true; }
  addEventListener(t: string, f: (ev: unknown) => void) { this.l.set(t, [...(this.l.get(t) ?? []), f]); }
  fire(t: string, ev: unknown = {}) { for (const f of this.l.get(t) ?? []) f(ev); }
}

describe('XhttpSocket (edge termination)', () => {
  test('upload chunks arrive as messages and send() becomes the download', async () => {
    const up = upload();
    const res = xhttpSession(new Request('https://w.example/xv/x', { method: 'POST', body: up.stream }), (sock) => {
      sock.addEventListener('message', (ev: MessageEvent) => {
        sock.send(enc('echo:' + dec(new Uint8Array(ev.data as ArrayBuffer))));
        if (dec(new Uint8Array(ev.data as ArrayBuffer)) === 'bye') sock.close();
      });
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('X-Accel-Buffering')).toBe('no');
    up.push('hi');
    await tick();
    up.push('bye');
    expect(await readAll(res.body!)).toBe('echo:hiecho:bye');
  });

  test('a finished upload does not cut the download; the session closing does', async () => {
    const up = upload();
    let closes = 0;
    let sockRef: WebSocket | null = null;
    const res = xhttpSession(new Request('https://w.example/xv/x', { method: 'POST', body: up.stream }), (sock) => {
      sockRef = sock;
      sock.addEventListener('close', () => { closes++; });
    });
    up.end();
    await tick();
    expect(closes).toBe(0);
    sockRef!.send(enc('late data'));
    sockRef!.close();
    expect(await readAll(res.body!)).toBe('late data');
    expect(closes).toBe(1);
  });

  test('the client going away fires close once', async () => {
    const up = upload();
    let closes = 0;
    const sock = new XhttpSocket(up.stream);
    sock.addEventListener('close', () => { closes++; });
    sock.start();
    await sock.readable.cancel();
    sock.close();
    expect(closes).toBe(1);
    expect(sock.readyState).toBe(3);
  });
});

describe('XHTTP → backend bridge', () => {
  test('upload goes to the WebSocket, WebSocket messages come back, ws close ends the download', async () => {
    const up = upload();
    const ws = new FakeWS();
    const res = bridge(up.stream, ws as unknown as WebSocket);
    up.push('a');
    up.push('b');
    await tick();
    expect(ws.sent).toEqual(['a', 'b']);
    ws.fire('message', { data: enc('from-backend').buffer });
    ws.fire('close');
    expect(await readAll(res.body!)).toBe('from-backend');
  });

  test('the client cancelling the download closes the backend WebSocket', async () => {
    const up = upload();
    const ws = new FakeWS();
    const res = bridge(up.stream, ws as unknown as WebSocket);
    await res.body!.cancel();
    expect(ws.closed).toBe(true);
  });
});

describe('router: XHTTP obeys the backend exit rules', () => {
  const orig = globalThis.fetch;
  afterEach(() => { globalThis.fetch = orig; resetBackendHealth(); });

  function env(backend: Record<string, unknown>, extra: Record<string, unknown> = {}) {
    const kv = new Map<string, string>();
    kv.set(KV_KEYS.config, JSON.stringify({
      ...defaultConfig(), vlessUUID: '11111111-1111-4111-8111-111111111111', trojanPassword: 'x', wsPathSalt: 's',
      backend: { ...defaultConfig().backend, ...backend }, ...extra,
    }));
    return { KV: { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => { kv.set(k, v); } } } as never;
  }
  const post = () => new Request('https://w.example/xv/abc/', {
    method: 'POST', body: new ReadableStream<Uint8Array>({ start() {} }), headers: { 'CF-Connecting-IP': '198.51.100.7' },
  });

  test('strict: every backend down → 502, never an edge exit', async () => {
    globalThis.fetch = (async () => { throw new Error('down'); }) as unknown as typeof fetch;
    const res = await route(post(), env({ enabled: true, urls: ['wss://a.example/fe', 'wss://b.example/fe'], fallbackToEdge: false }));
    expect(res.status).toBe(502);
  });

  test('a backend that accepts gets the bytes over a WebSocket at its pinned path', async () => {
    const ws = new FakeWS();
    const seen: string[] = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      seen.push(`${url} ${new Headers(init.headers as Record<string, string>).get("Upgrade")}`);
      return { status: 101, webSocket: ws } as unknown as Response;
    }) as unknown as typeof fetch;
    const res = await route(post(), env({ enabled: true, urls: ['wss://a.example/forgeedge'], fallbackToEdge: false }));
    expect(res.status).toBe(200);
    expect(seen).toEqual(['https://a.example/forgeedge websocket']);
  });

  test('turned off: an XHTTP POST gets the decoy, not a tunnel', async () => {
    globalThis.fetch = (async () => new Response('decoy')) as unknown as typeof fetch;
    const res = await route(post(), env({ enabled: false }, { xhttp: false }));
    expect(res.status).toBe(404);
  });
});
