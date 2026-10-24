/**
 * WebSocket ⇄ stream plumbing shared by the VLESS and Trojan handlers.
 */

import { ingressCap, type IngressCap } from './limits';

export const WS_OPEN = 1;
export const WS_CLOSING = 2;

/** The close for a client that outran its remote past the ingress cap: 1009, too big. */
export const CLOSE_INGRESS_FULL = 1009;

/** Decode the `sec-websocket-protocol` early-data header (base64url, per `?ed=`). */
export function decodeEarlyData(header: string): { data: ArrayBuffer | null; error: Error | null } {
  if (!header) return { data: null, error: null };
  try {
    const normalized = header.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(normalized);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return { data: bytes.buffer as ArrayBuffer, error: null };
  } catch (e) {
    return { data: null, error: e instanceof Error ? e : new Error(String(e)) };
  }
}

/**
 * Wrap the server side of a WebSocketPair as a ReadableStream of chunks.
 *
 * Messages arrive as fast as the client sends them and leave only as fast as
 * the remote socket takes them, and nothing slows the client down, so the queue
 * between is bounded by `cap`. One budget covers both bounds: a frame weighs its
 * length but never less than maxBytes/maxFrames, so the queue can hold neither
 * more bytes nor more frames than allowed. Past it the socket is closed 1009,
 * the queue is dropped, and `onOverflow` lets the caller free the rest.
 */
export function readableFromWebSocket(
  ws: WebSocket,
  earlyDataHeader: string,
  log: (msg: string, extra?: string) => void,
  cap: IngressCap = ingressCap(undefined),
  onOverflow: () => void = () => {},
): ReadableStream {
  let cancelled = false;
  const floor = cap.maxBytes / cap.maxFrames;
  const weigh = (chunk?: ArrayBuffer | string): number =>
    Math.max(typeof chunk === 'string' ? chunk.length : chunk?.byteLength ?? 0, floor);

  return new ReadableStream({
    start(controller) {
      ws.addEventListener('message', (event: MessageEvent) => {
        if (cancelled) return;
        const room = controller.desiredSize;
        if (room === null) return; // already closed or errored
        if (room < weigh(event.data)) {
          cancelled = true;
          log(`ingress queue over its cap (${cap.maxBytes} bytes or ${cap.maxFrames} frames); closing`);
          try { controller.error(new Error('ingress queue full')); } catch { /* already errored */ }
          try { if (ws.readyState === WS_OPEN) ws.close(CLOSE_INGRESS_FULL, 'ingress queue full'); } catch { /* closing */ }
          onOverflow();
          return;
        }
        controller.enqueue(event.data);
      });

      ws.addEventListener('close', () => {
        safeCloseWebSocket(ws);
        if (cancelled) return;
        try { controller.close(); } catch { /* already closed */ }
      });

      ws.addEventListener('error', (err: Event) => {
        log('websocket error');
        controller.error(err);
      });

      const { data, error } = decodeEarlyData(earlyDataHeader);
      if (error) controller.error(error);
      else if (data) controller.enqueue(data);
    },
    cancel(reason) {
      if (cancelled) return;
      log(`readable cancelled: ${String(reason)}`);
      cancelled = true;
      safeCloseWebSocket(ws);
    },
  }, { highWaterMark: cap.maxBytes, size: weigh });
}

/**
 * Write client chunks to whichever socket `remote` holds, through one writer
 * per socket instead of one per chunk (G13: ~20% more upload per CPU second on
 * workerd). A retry can replace the socket after a no-data exit, and the writer
 * follows it. Each write is awaited before the next, as before, so order holds.
 */
export function remoteWriter(remote: { value: Socket | null }): (chunk: ArrayBuffer) => Promise<void> {
  let sock: Socket | null = null;
  let writer: WritableStreamDefaultWriter | null = null;
  return (chunk) => {
    if (sock !== remote.value || !writer) {
      sock = remote.value!;
      writer = sock.writable.getWriter();
    }
    return writer.write(chunk);
  };
}

/**
 * Download backpressure, where the socket has any: the XHTTP adapter hands back
 * a promise to wait on while its client is behind (xhttp.ts `drained`). A
 * workerd WebSocket has none and always gets null; see pumpToWebSocket.
 */
export function sendRoom(ws: WebSocket): Promise<void> | null {
  const paced = ws as unknown as { drained?: () => Promise<void> | null };
  return typeof paced.drained === 'function' ? paced.drained() : null;
}

export function safeCloseWebSocket(ws: WebSocket): void {
  try {
    if (ws.readyState === WS_OPEN || ws.readyState === WS_CLOSING) ws.close();
  } catch (e) {
    console.error('safeCloseWebSocket', e);
  }
}

export function safeCloseSocket(socket: { close(): unknown } | null): void {
  if (!socket) return;
  try { socket.close(); } catch (e) { console.error('safeCloseSocket', e); }
}

/** Concatenate a header and a chunk without a Blob round-trip. */
export function concatBytes(head: Uint8Array, tail: ArrayBuffer | Uint8Array): Uint8Array {
  const t = tail instanceof Uint8Array ? tail : new Uint8Array(tail);
  const out = new Uint8Array(head.length + t.length);
  out.set(head, 0);
  out.set(t, head.length);
  return out;
}
