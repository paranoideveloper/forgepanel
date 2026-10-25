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
import { backendTarget, markBackend, rankBackends, type RelayMeter } from './backend';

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
 * Download bytes held for a client that reads slower than its remote sends.
 * Past DOWNLOAD_HIGH the downstream pump is told to wait (`drained`), so it
 * stops reading the remote socket and TCP slows the origin down; it resumes
 * once the client has taken the queue under DOWNLOAD_LOW.
 */
export const DOWNLOAD_HIGH = 1024 * 1024;
export const DOWNLOAD_LOW = 256 * 1024;

/**
 * Sends are merged into one chunk of up to this much before they reach the
 * response stream, flushed when full or on the next timer turn: a socket read
 * is ~4 KiB, and every chunk handed to the response costs a full trip through
 * the stream. Safe here and not on a WebSocket because `drained` bounds it.
 */
export const DOWNLOAD_BATCH = 64 * 1024;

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
 *
 * Unlike a WebSocket, a response body can push back, so the adapter also
 * reports what it holds (`bufferedAmount`) and lets the pump wait (`drained`).
 */
export class XhttpSocket {
  readyState = WS_OPEN;
  binaryType = 'arraybuffer';
  readonly readable: ReadableStream<Uint8Array>;

  private ctl: ReadableStreamDefaultController<Uint8Array> | null = null;
  private readonly listeners = new Map<string, Listener[]>();
  private reader: { read(): Promise<{ value?: Uint8Array; done: boolean }>; cancel(): Promise<void> } | null = null;
  private wait: Promise<void> | null = null;
  private wake: (() => void) | null = null;
  private unpark: (() => void) | null = null;
  private batch: Uint8Array | null = null;
  private batched = 0;
  private flushing = false;

  constructor(private readonly body: ReadableStream<Uint8Array>) {
    this.readable = new ReadableStream<Uint8Array>({
      start: (c) => { this.ctl = c; },
      // Called once the queue is under DOWNLOAD_LOW. While the pump is not
      // held there is nothing to tell it, so the call parks: the stream makes
      // no further pull() calls while one is pending, which would otherwise
      // cost one per chunk. Holding the pump (drained) releases it.
      pull: () => {
        if (this.wake) { this.resume(); return; }
        return new Promise<void>((r) => { this.unpark = r; });
      },
      // The client hung up (or Cloudflare dropped the request).
      cancel: () => { this.shutdown(true); },
    }, { highWaterMark: DOWNLOAD_LOW, size: (chunk) => chunk?.byteLength ?? 0 });
  }

  /** Download bytes sent and not yet taken by the client. */
  get bufferedAmount(): number {
    const room = this.ctl?.desiredSize;
    return this.batched + (room == null ? 0 : Math.max(0, DOWNLOAD_LOW - room));
  }

  /**
   * Null while the client keeps up. Past DOWNLOAD_HIGH, a promise that settles
   * once it has caught up or the session has ended; the pump awaits it.
   */
  drained(): Promise<void> | null {
    if (this.readyState !== WS_OPEN || this.bufferedAmount <= DOWNLOAD_HIGH) return null;
    if (!this.wait) {
      this.wait = new Promise<void>((r) => { this.wake = r; });
      this.release();
    }
    return this.wait;
  }

  private resume(): void {
    const wake = this.wake;
    this.wait = null;
    this.wake = null;
    wake?.();
  }

  /** Settle a parked pull(), so the stream calls it again once the queue is under DOWNLOAD_LOW. */
  private release(): void {
    const unpark = this.unpark;
    this.unpark = null;
    unpark?.();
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
    if (this.batched + bytes.byteLength > DOWNLOAD_BATCH) this.flush();
    if (bytes.byteLength >= DOWNLOAD_BATCH) {
      this.enqueue(bytes.slice()); // copy: callers reuse their read buffers
      return;
    }
    // Copied into the batch, which is never handed out until it is full or flushed.
    this.batch ??= new Uint8Array(DOWNLOAD_BATCH);
    this.batch.set(bytes, this.batched);
    this.batched += bytes.byteLength;
    if (this.batched === DOWNLOAD_BATCH) this.flush();
    else if (!this.flushing) {
      this.flushing = true;
      setTimeout(() => { this.flushing = false; this.flush(); }, 0);
    }
  }

  private flush(): void {
    if (!this.batched || !this.batch) return;
    // A mostly full batch is handed over as is. A sparse one is copied out and
    // its buffer kept, so the queue never holds 64 KiB for a few bytes and the
    // memory behind bufferedAmount stays within twice what it reports.
    let out: Uint8Array;
    if (this.batched >= DOWNLOAD_BATCH / 2) {
      out = this.batch.subarray(0, this.batched);
      this.batch = null;
    } else {
      out = this.batch.slice(0, this.batched);
    }
    this.batched = 0;
    this.enqueue(out);
  }

  private enqueue(bytes: Uint8Array): void {
    if (this.readyState !== WS_OPEN || !this.ctl) return;
    try {
      this.ctl.enqueue(bytes);
    } catch {
      this.shutdown(true);
    }
  }

  close(code?: number, _reason?: string): void {
    this.shutdown(false, code);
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

  private shutdown(fromClient: boolean, code?: number): void {
    if (this.readyState === WS_CLOSED) return;
    if (!fromClient) this.flush(); // the session's last bytes go out before the end
    this.readyState = WS_CLOSED;
    this.batch = null;
    this.batched = 0;
    try { this.ctl?.close(); } catch { /* already closed or cancelled */ }
    try { void this.reader?.cancel(); } catch { /* already released */ }
    this.resume(); // a pump waiting on drained() sees the close and stops
    this.release();
    this.emit('close', { code: code ?? (fromClient ? 1001 : 1000), reason: '' });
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
  meter?: RelayMeter,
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
    return { response: bridge(request.body, ws, meter), ok: true };
  }
  return {
    response: new Response(`Backend unavailable (${failures.join('; ')})`, { status: 502 }),
    ok: false,
  };
}

/**
 * Pump an upload stream into a WebSocket and the WebSocket into a download
 * stream. With a meter (a user with a cap), each direction is counted.
 */
export function bridge(upload: ReadableStream<Uint8Array>, ws: WebSocket, meter?: RelayMeter): Response {
  ws.accept();
  ws.binaryType = 'arraybuffer';
  let closed = false;
  let ctl: ReadableStreamDefaultController<Uint8Array> | null = null;
  const reader = upload.getReader();

  const end = (closeWS: boolean) => {
    if (closed) return;
    closed = true;
    meter?.done();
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
          meter?.down(bytes.byteLength);
          try { c.enqueue(bytes.slice()); } catch { end(true); }
        }
      });
      ws.addEventListener('close', () => end(false));
      ws.addEventListener('error', () => end(false));
    },
    cancel() { end(true); },
  });

  meter?.onKill(() => end(true));
  void (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done || closed) return; // a finished upload leaves the download running
        if (value && value.byteLength) {
          meter?.up(value.byteLength);
          ws.send(value);
        }
      }
    } catch {
      end(true);
    }
  })();

  return new Response(download, { status: 200, headers: xhttpHeaders() });
}
