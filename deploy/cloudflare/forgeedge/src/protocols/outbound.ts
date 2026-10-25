/**
 * The Worker's outbound socket path: open TCP to the requested destination and
 * pump bytes back to the client WebSocket.
 *
 * The retry POLICY (which address to fall back to, and whether there is one at
 * all) lives in retry.ts so it stays testable outside workerd. This file is only
 * the I/O.
 *
 * The retry fires when the first attempt failed before producing a single
 * inbound byte: the connect or the first write threw, the read errored, or the
 * socket closed with ZERO bytes, which is the signature of a connection that was
 * accepted and then blackholed — exactly what a filtered path looks like, and
 * distinguishable from a destination that simply had nothing to say. The client
 * WebSocket stays open until the retry has had its turn.
 *
 * Two checks run before anything is dialled: the dial guard (dialguard.ts)
 * refuses SMTP and non-public literals outright, and a destination known to be
 * on Cloudflare goes straight to the relay race, since the direct dial cannot
 * succeed.
 *
 * With an exit configured (exit.ts), the first dial goes through the operator's
 * SOCKS5 or HTTP CONNECT proxy instead, for every destination: the exit is not
 * on Cloudflare, so it can reach Cloudflare-hosted ones too. The exit address
 * passes the same dial guard as the destination. A failed exit dial is a failed
 * dial: the relay race below is the fallback.
 */

import { connect } from 'cloudflare:sockets';
import { safeCloseSocket, safeCloseWebSocket, sendRoom, WS_OPEN, concatBytes } from './ws';
import { retryTarget, retryTargets, hasRelay, healthKey, isDead, type OutboundOptions } from './retry';
import { dialGuard } from './dialguard';
import { dialExit } from './exit';
import { classifyCF } from '../cleanip/cfcidr';
import { dialHost } from '../common/net';

export type { OutboundOptions };
export { retryTarget, retryTargets };

type Log = (msg: string, extra?: string) => void;

/**
 * The slice of a byte-stream reader this file uses. Declared locally to sidestep
 * the workerd/bun ambient-type disagreement over `ReadableStreamDefaultReader`
 * (readMany, and an overloaded getReader that resolves to the BYOB variant).
 */
interface SockReader {
  read(): Promise<{ value?: Uint8Array; done: boolean }>;
  releaseLock(): void;
}
const byteReader = (sock: Socket): SockReader =>
  sock.readable.getReader() as unknown as SockReader;

/**
 * How long a single retry candidate has to produce its FIRST inbound byte
 * before we abandon it and try the next. Public NAT64 gateways either fail the
 * connect() instantly (fast, no wait) or accept and then hang; this deadline
 * bounds the hang so one dead gateway costs ~4s, not the ~19s socket timeout.
 */
const RETRY_FIRST_BYTE_MS = 4000;

/** The close for a destination the dial guard refuses: 1008, policy violation. */
export const CLOSE_REFUSED = 1008;

/** Close the client socket unless it is already going. */
function closeClient(ws: WebSocket, code: number, reason: string): void {
  try {
    if (ws.readyState === WS_OPEN) ws.close(code, reason);
  } catch { /* closed under us */ }
}

/**
 * Connect, write the first payload, then stream both directions.
 * `responseHeader` is VLESS's 2-byte prelude (null for Trojan).
 */
export async function handleTCPOutbound(
  remote: { value: Socket | null },
  address: string,
  port: number,
  firstPayload: Uint8Array,
  ws: WebSocket,
  responseHeader: Uint8Array | null,
  opts: OutboundOptions,
  log: Log,
): Promise<void> {
  const verdict = dialGuard(address, port, opts);
  if (!verdict.ok) {
    log(`refused: ${verdict.reason}`);
    closeClient(ws, CLOSE_REFUSED, 'destination not allowed');
    return;
  }

  const connectAndWrite = async (addr: string, p: number): Promise<Socket> => {
    let sock: Socket;
    if (opts.exit) {
      const exitVerdict = dialGuard(opts.exit.host, opts.exit.port, opts);
      if (!exitVerdict.ok) throw new Error(`exit refused: ${exitVerdict.reason}`);
      // A dead exit costs every stream a failed dial, up to its handshake
      // deadline. Skip it, but only when the relay race can carry the stream:
      // with no relay, stale health would turn a working exit into a refusal.
      if (hasRelay(opts) && opts.health && !opts.exitStrict) {
        const health = await opts.health().catch(() => null);
        if (isDead(health, healthKey.exit(opts.exit), Date.now())) throw new Error('exit is marked dead by the health check');
      }
      sock = await dialExit(opts.exit, addr, p);
    } else {
      sock = connect({ hostname: dialHost(addr), port: p });
    }
    // When the client disconnects, `sock.closed` rejects with "Network
    // connection lost". That is the normal end of a proxied connection, not an
    // error; swallow it so it does not surface as an unhandled exception in the
    // Worker's error metrics. The retry path attaches its own handler too.
    sock.closed.catch(() => {});
    try {
      // `opened` rejects when the connection cannot be made (under workerd the
      // first write waits for the connection and throws too; awaiting `opened`
      // makes that explicit instead of an artefact of write buffering). Either
      // way a refused dial throws inside the client's FIRST write, where the
      // retry can still run before any later chunk reaches a dead socket.
      await sock.opened;
      const writer = sock.writable.getWriter();
      await writer.write(firstPayload);
      writer.releaseLock();
    } catch (e) {
      safeCloseSocket(sock);
      throw e;
    }
    // Set only once the socket works, so a failed dial never leaves a dead
    // socket where later client chunks would be written.
    remote.value = sock;
    log(`connected to ${addr}:${p}${opts.exit ? ` via exit ${opts.exit.host}:${opts.exit.port}` : ''}`);
    return sock;
  };

  // Called from exactly one place per connection: the Cloudflare bypass below,
  // the failed dial's catch, or the pump's no-data exit.
  const retry = async (): Promise<void> => {
    // The client already left: nothing to retry for.
    if (ws.readyState !== WS_OPEN) {
      safeCloseWebSocket(ws);
      return;
    }
    const targets = await retryTargets(address, port, opts);
    if (targets.length === 0) {
      log('no retry strategy configured; closing');
      closeClient(ws, 1011, 'destination unreachable');
      return;
    }
    log(`racing ${targets.map((t) => `${t.address}:${t.port}`).join(', ')}`);
    // Happy-eyeballs RACE: fire every candidate at once and keep the first that
    // actually returns bytes; abandon the rest. Public NAT64 gateways vary in
    // health BY DESTINATION (a gateway that answers instantly for one CF IP can
    // black-hole another), so walking them one-by-one made a bad-luck ordering
    // cost 4s per dead gateway — up to ~30s before ChatGPT loaded. Racing turns
    // that into "as fast as the fastest live gateway". Losing sockets are closed
    // and their duplicate ClientHellos to the destination simply time out
    // harmlessly. Only the winner ever writes to the WebSocket.
    let won = false;
    const probe = async (t: { address: string; port: number }): Promise<Probe> => {
      const sock = connect({ hostname: dialHost(t.address), port: t.port });
      sock.closed.catch(() => {});
      let reader: SockReader | null = null;
      try {
        const writer = sock.writable.getWriter();
        await writer.write(firstPayload);
        writer.releaseLock();
        reader = byteReader(sock);
        const timer = new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('probe timeout')), RETRY_FIRST_BYTE_MS));
        const { value, done } = await Promise.race([reader.read(), timer]);
        if (done || !value || value.byteLength === 0) throw new Error('no data');
        if (won) throw new Error('lost race'); // another candidate already won
        won = true;
        log(`retry winner ${t.address}:${t.port}`);
        return { sock, reader, first: value };
      } catch (e) {
        if (reader) { try { reader.releaseLock(); } catch { /* already released */ } }
        safeCloseSocket(sock);
        throw e;
      }
    };

    let winner: Probe;
    try {
      winner = await Promise.any(targets.map(probe));
    } catch {
      log('all retry targets failed');
      if (ws.readyState === WS_OPEN) ws.close(1011, 'destination unreachable');
      return;
    }

    remote.value = winner.sock;
    try {
      if (ws.readyState === WS_OPEN) {
        ws.send(responseHeader ? concatBytes(responseHeader, winner.first) : (winner.first as unknown as ArrayBuffer));
      }
    } catch (e) {
      log('retry first-chunk send failed', String(e));
    }
    void pumpReaderToWebSocket(winner.reader, winner.sock, ws, log).finally(() => safeCloseWebSocket(ws));
  };

  // exitStrict: the exit or nothing. Every failure that would fall back to the
  // relay race (a failed dial, a refused handshake, an exit that closed having
  // said nothing) closes the client the way a deploy with no relay does, so
  // the destination never sees any IP but the exit's.
  const fallback = opts.exit && opts.exitStrict
    ? async (): Promise<void> => {
      if (ws.readyState !== WS_OPEN) { safeCloseWebSocket(ws); return; }
      log('the exit failed and exitStrict is on; closing');
      closeClient(ws, 1011, 'destination unreachable');
    }
    : retry;

  // A destination that cannot work direct skips the doomed dial. Awaited, like
  // the dial below: this runs inside the client's first write, so later chunks
  // wait and then flow to the winner.
  // No relay configured: dial direct anyway, so a wrong classification (a stale range list) is never worse than before.
  const cf = classifyCF(address, opts.workerHosts);
  if (cf && hasRelay(opts) && !opts.exit) {
    log(`destination is on cloudflare (${cf}); racing the relays`);
    await retry();
    return;
  }

  try {
    const sock = await connectAndWrite(address, port);
    // Do NOT await the remote→ws relay here. This function is awaited from inside
    // the ws→remote sink.write() of the FIRST client chunk; awaiting the full
    // relay (which only resolves when the remote closes) blocks every subsequent
    // client→remote chunk, so any multi-round-trip protocol — a TLS handshake to
    // the destination, i.e. nearly all real traffic — deadlocks and the client
    // sees "unexpected eof". Run it in the background; the open WebSocket keeps
    // the isolate alive. remote.value is already set, so later chunks flow
    // straight to the socket.
    void pumpToWebSocket(sock, ws, responseHeader, fallback, log)
      .catch((e) => log('relay error', String(e)));
  } catch (e) {
    // The same signal as a socket that answered nothing, caught earlier: the
    // client WebSocket is still open and no later chunk has gone anywhere.
    log('connection failed', String(e));
    await fallback();
  }
}

/**
 * Pipe socket → WebSocket, prefixing `responseHeader` onto the first chunk.
 *
 * Backpressure: over XHTTP, sendRoom() holds this pump while the client is
 * behind, which stops the socket read and lets TCP slow the origin down.
 *
 * Over a WebSocket there is NO backpressure, and nothing here can add it:
 * ws.send() never pushes back, and workerd leaves `bufferedAmount` undefined
 * on the server socket, so there is no signal to wait on. A client that reads
 * slower than the origin sends grows the Worker's outgoing buffer without
 * bound (local workerd, 2 MB/s client: ~75 MB/s of growth, 1.5 GB in 20 s).
 * What paces it today is the cost of one send per ~4 KiB socket read, which is
 * why sends are NOT batched on this path: batching cut CPU ~10x but removed
 * that pacing, and workerd ran out of memory mid-transfer every time.
 */
export async function pumpToWebSocket(
  socket: Socket,
  ws: WebSocket,
  responseHeader: Uint8Array | null,
  retry: (() => Promise<void>) | null,
  log: Log,
): Promise<void> {
  let header = responseHeader;
  let sawData = false;

  const sink = new WritableStream({
    write(chunk: ArrayBuffer | Uint8Array, controller) {
      sawData = true;
      if (ws.readyState !== WS_OPEN) {
        controller.error(new Error('webSocket is not open'));
        return;
      }
      if (header) {
        ws.send(concatBytes(header, chunk));
        header = null;
      } else {
        ws.send(chunk as ArrayBuffer);
      }
      // A pending write holds pipeTo, so the socket is not read until it settles.
      return sendRoom(ws) ?? undefined;
    },
    close() { log(`remote readable closed, sawData=${sawData}`); },
    abort(reason) { log('remote readable aborted', String(reason)); safeCloseSocket(socket); },
  });

  let failed = false;
  try {
    await socket.readable.pipeTo(sink);
  } catch (e) {
    log('pumpToWebSocket exception', String(e));
    safeCloseSocket(socket);
    failed = true;
  }

  // Nothing came back — closed empty or errored before a byte. The client
  // WebSocket is still open, so the retry's winner can answer on it; closing it
  // first would leave the winner nowhere to send.
  if (!sawData && retry) return retry();
  if (failed) safeCloseWebSocket(ws);
}

/**
 * A won race: the socket that produced the first byte, its reader (with that
 * first chunk already consumed and returned in `first`), ready to keep pumping.
 */
interface Probe {
  sock: Socket;
  reader: SockReader;
  first: Uint8Array;
}

/**
 * Continue draining an already-locked socket reader into the WebSocket, after
 * the race has consumed and forwarded its first chunk. Mirror of the tail of
 * pumpToWebSocket, but driven from a reader rather than a fresh pipeTo (the
 * race already holds the reader lock).
 */
export async function pumpReaderToWebSocket(
  reader: SockReader,
  socket: Socket,
  ws: WebSocket,
  log: Log,
): Promise<void> {
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (ws.readyState !== WS_OPEN) break;
      if (value && value.byteLength) ws.send(value as unknown as ArrayBuffer);
      const room = sendRoom(ws); // XHTTP only, as in pumpToWebSocket
      if (room) await room;
    }
  } catch (e) {
    log('winner pump exception', String(e));
  } finally {
    try { reader.releaseLock(); } catch { /* already released */ }
    safeCloseSocket(socket);
  }
}
