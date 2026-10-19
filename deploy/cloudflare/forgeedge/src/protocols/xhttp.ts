/**
 * XHTTP "stream-one" — VLESS/Trojan over one long-lived HTTP POST.
 *
 * The client POSTs to the XHTTP path and keeps the request body open: the body
 * is the upload stream, and the 200 response body is the download stream. To an
 * observer it is one ordinary HTTP/2 request rather than a WebSocket upgrade,
 * which is the reason to offer it next to WS.
 *
 * Clients pick this mode only when the link says `mode=stream-one` (their
 * default over TLS is a multi-request mode a stateless Worker cannot serve), so
 * every XHTTP node the edge mints carries it explicitly.
 *
 * Two ways in:
 *   - edge termination: `XhttpSocket` gives the VLESS/Trojan sessions the same
 *     send/close/readyState/event surface a WebSocket does, so the existing
 *     handlers, DNS relay and NAT64 race run unchanged;
 *   - Backend Mode: the protocol bytes do not depend on the transport, so the
 *     Worker bridges the POST onto a WebSocket to the backend's existing WS
 *     inbound. The backends need no new listener.
 */

import type { BackendConfig } from '../config/schema';
import { WS_OPEN } from './ws';
import { backendTarget, markBackend, rankBackends } from './backend';

const WS_CLOSED = 3;

/** Response headers a streaming download needs (mirrors the reference server). */
export function xhttpHeaders(): Headers {
  return new Headers({
    'Content-Type': 'application/octet-stream',
    'Cache-Control': 'no-store',
    'X-Accel-Buffering': 'no',
  });
}

function asBytes(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data === 'string') return new TextEncoder().encode(data);
  return null;
}

type Listener = (ev: { data?: unknown; code?: number; reason?: string }) => void;

/**
 * A request/response pair presented as an accepted server-side WebSocket.
 *
 * - each upload chunk is delivered as a `message` event (an ArrayBuffer);
 * - `send()` writes to the download stream;
 * - `close()` ends the download; the client going away (the response stream
 *   cancelled, or the upload failing) fires `close` to the session.
 *
 * The upload ending cleanly is NOT a close: the download may still be
 * flushing, and closing then would truncate it — the same rule the WS handlers
 * follow. The session ends when the remote side finishes or the client leaves.
 */
export class XhttpSocket {
  readyState = WS_OPEN;
  binaryType = 'arraybuffer';
  readonly readable: ReadableStream<Uint8Array>;

  private ctl: ReadableStreamDefaultController<Uint8Array> | null = null;
  private readonly listeners = new Map<string, Listener[]>();
  private reader: { read(): Promise<{ value?: Uint8Array; done: boolean }>; cancel(): Promise<void> } | null = null;

  constructor(private readonly body: ReadableStream<Uint8Array>) {
    this.readable = new ReadableStream<Uint8Array>({
      start: (c) => { this.ctl = c; },
      // The client hung up (or Cloudflare dropped the request).
      cancel: () => { this.shutdown(true); },
    });
  }

  accept(): void { /* already open */ }

  addEventListener(type: string, fn: Listener): void {
    const bucket = this.listeners.get(type) ?? [];
    bucket.push(fn);
    this.listeners.set(type, bucket);
  }

  removeEventListener(type: string, fn: Listener): void {
    const bucket = this.listeners.get(type);
    if (bucket) this.listeners.set(type, bucket.filter((f) => f !== fn));
  }

  private emit(type: string, ev: Parameters<Listener>[0] = {}): void {
    for (const fn of [...(this.listeners.get(type) ?? [])]) {
      try { fn(ev); } catch { /* a listener must not break the pump */ }
    }
  }

  send(data: unknown): void {
    if (this.readyState !== WS_OPEN || !this.ctl) return;
    const bytes = asBytes(data);
    if (!bytes || bytes.byteLength === 0) return;
    try {
      // Copy: callers reuse their read buffers.
      this.ctl.enqueue(bytes.slice());
    } catch {
      this.shutdown(true);
    }
  }

  close(_code?: number, _reason?: string): void {
    this.shutdown(false);
  }

  /** Start reading the upload. Call after the session has installed its listeners. */
  start(): void {
    this.reader = this.body.getReader();
    void this.pump();
  }

  private async pump(): Promise<void> {
    const reader = this.reader;
    if (!reader) return;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return; // clean end of upload: see the class comment
        if (this.readyState !== WS_OPEN) return;
        if (value && value.byteLength) {
          const buf = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
          this.emit('message', { data: buf });
        }
      }
    } catch {
      this.shutdown(true);
    }
  }

  private shutdown(fromClient: boolean): void {
    if (this.readyState === WS_CLOSED) return;
    this.readyState = WS_CLOSED;
    try { this.ctl?.close(); } catch { /* already closed or cancelled */ }
    try { void this.reader?.cancel(); } catch { /* already released */ }
    this.emit('close', { code: fromClient ? 1001 : 1000, reason: '' });
  }
}

/** Run a protocol session over an XHTTP POST and return its streaming response. */
export function xhttpSession(
  request: Request,
  session: (sock: WebSocket) => void,
): Response {
  if (!request.body) return new Response('Bad Request', { status: 400 });
  const sock = new XhttpSocket(request.body);
  session(sock as unknown as WebSocket);
  sock.start();
  return new Response(sock.readable, { status: 200, headers: xhttpHeaders() });
}

/**
 * Bridge an XHTTP POST onto the backend's WebSocket inbound.
 *
 * Same pool, ranking and failure penalty as the WebSocket path. Returns ok:false
 * (with a 502) when every backend refused, so the router can apply the same
 * strict/fallback rule it applies to WebSockets.
 */
export async function xhttpToBackend(
  request: Request,
  cfg: BackendConfig,
): Promise<{ response: Response; ok: boolean }> {
  if (!request.body) return { response: new Response('Bad Request', { status: 400 }), ok: false };
  const list = (cfg.urls ?? []).length ? cfg.urls : (cfg.url ? [cfg.url] : []);
  const pool = [...new Set(list.map((u) => u.trim()).filter(Boolean))];
  if (!pool.length) return { response: new Response('Bad backend URL', { status: 500 }), ok: false };

  const incoming = new URL(request.url);
  const clientKey = request.headers.get('CF-Connecting-IP') ?? 'anon';
  const headers = new Headers({ Upgrade: 'websocket', Connection: 'Upgrade' });
  if (cfg.token) headers.set('X-ForgeEdge-Token', cfg.token);
  const timeoutMs = cfg.timeoutMs > 0 ? cfg.timeoutMs : 4000;
  const now = Date.now();
  const order = cfg.strategy === 'ordered' ? pool : rankBackends(pool, clientKey, now);
  const failures: string[] = [];

  for (const base of order) {
    const target = backendTarget(base, incoming);
    if (!target) { failures.push('bad url'); continue; }
    let upstream: Response;
    try {
      upstream = await fetch(target, {
        method: 'GET', headers, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (e) {
      markBackend(base, false, Date.now());
      failures.push(e instanceof Error ? e.message : String(e));
      continue;
    }
    const ws = (upstream as unknown as { webSocket?: WebSocket }).webSocket;
    if (upstream.status !== 101 || !ws) {
      markBackend(base, false, Date.now());
      failures.push(`status ${upstream.status}`);
      continue;
    }
    markBackend(base, true, Date.now());
    return { response: bridge(request.body, ws), ok: true };
  }
  return {
    response: new Response(`Backend unavailable (${failures.join('; ')})`, { status: 502 }),
    ok: false,
  };
}

/** Pump an upload stream into a WebSocket and the WebSocket into a download stream. */
export function bridge(upload: ReadableStream<Uint8Array>, ws: WebSocket): Response {
  ws.accept();
  ws.binaryType = 'arraybuffer';
  let closed = false;
  let ctl: ReadableStreamDefaultController<Uint8Array> | null = null;
  const reader = upload.getReader();

  const end = (closeWS: boolean) => {
    if (closed) return;
    closed = true;
    try { ctl?.close(); } catch { /* already closed */ }
    try { void reader.cancel(); } catch { /* released */ }
    if (closeWS) { try { ws.close(1000, ''); } catch { /* already closed */ } }
  };

  const download = new ReadableStream<Uint8Array>({
    start(c) {
      ctl = c;
      ws.addEventListener('message', (ev: MessageEvent) => {
        if (closed) return;
        const bytes = asBytes(ev.data);
        if (bytes && bytes.byteLength) {
          try { c.enqueue(bytes.slice()); } catch { end(true); }
        }
      });
      ws.addEventListener('close', () => end(false));
      ws.addEventListener('error', () => end(false));
    },
    cancel() { end(true); },
  });

  void (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done || closed) return; // a finished upload leaves the download running
        if (value && value.byteLength) ws.send(value);
      }
    } catch {
      end(true);
    }
  })();

  return new Response(download, { status: 200, headers: xhttpHeaders() });
}
