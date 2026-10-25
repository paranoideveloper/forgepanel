/**
 * Trojan over WebSocket, terminated at the edge.
 *
 * CONNECT is proxied through `cloudflare:sockets`. UDP ASSOCIATE (command 3) is
 * accepted only to port 53 and answered by DoH (udpdns.ts), since a Worker has
 * no UDP socket; `parseTrojanHeader` refuses any other UDP. Full UDP is Backend
 * Mode's job.
 */

import { getGlobalConfig } from '../config/runtime';
import { HeaderReader, parseTrojanHeader } from './framing';
import { handleTCPOutbound, type OutboundOptions } from './outbound';
import { readableFromWebSocket, remoteWriter, safeCloseSocket, safeCloseWebSocket } from './ws';
import { releaseConnection, type ConnHandle, type IngressCap } from './limits';
import { AcctSession, type AccountsContext } from '../accounts/session';
import { makeDnsRelay } from './udpdns';

export interface TrojanHandlerOptions {
  password: string;
  outbound: OutboundOptions;
  /** The limiter slot the router took for this connection, given back on close. */
  handle?: ConnHandle;
  /** The transport is a byte stream (XHTTP): see VlessHandlerOptions.byteStream. */
  byteStream?: boolean;
  /** Where DNS-over-UDP (command 3, port 53) is forwarded. */
  dohUpstream?: string;
  /** Bound on client-to-remote data queued for this connection (see ws.ts). */
  ingress?: IngressCap;
  /** Per-user accounts: see VlessHandlerOptions.accounts. */
  accounts?: AccountsContext;
}

export function trojanOverWS(request: Request, opts: TrojanHandlerOptions): Response {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
  server.accept();
  server.binaryType = 'arraybuffer';
  trojanOverSocket(server, request.headers.get('sec-websocket-protocol') || '', opts);
  return new Response(null, { status: 101, webSocket: client });
}

/**
 * The protocol session on an accepted socket. A WebSocket from trojanOverWS, or the
 * XHTTP stream adapter (xhttp.ts), which presents a request/response pair
 * through the same send/close/readyState/event surface.
 */
export function trojanOverSocket(server: WebSocket, earlyData: string, opts: TrojanHandlerOptions): void {

  // Both events, before anything that can throw — see the same hook in vless.ts.
  const acct = opts.accounts ? new AcctSession(opts.accounts) : null;
  const release = () => {
    releaseConnection(opts.handle);
    acct?.release();
  };
  server.addEventListener('close', release);
  server.addEventListener('error', release);

  let address = '';
  let tag = '';
  const log = (msg: string, extra?: string) => {
    // Per-connection lines name the destinations people visit: only at the
    // verbose levels an operator turns on to debug, never by default.
    const lvl = getGlobalConfig()?.logLevel;
    if (lvl !== 'info' && lvl !== 'debug') return;
    console.log(`[trojan ${address}:${tag}] ${msg}`, extra ?? '');
  };

  const remote: { value: Socket | null } = { value: null };
  const writeRemote = remoteWriter(remote);
  // With accounts, the check is a lookup of the digest the client sent: no
  // hashing per connection, the shared password's hash is computed once.
  const check = acct ? acct.trojan() : opts.password;
  const header = opts.byteStream ? new HeaderReader((b) => parseTrojanHeader(b, check)) : null;
  const readable = readableFromWebSocket(server, earlyData, log, opts.ingress, () => {
    // See vless.ts: the flooding client's close event cannot be waited for.
    release();
    safeCloseSocket(remote.value);
  });
  let down = server;

  let udpWrite: ((chunk: ArrayBuffer) => Promise<void>) | null = null;

  const sink = new WritableStream({
    async write(chunk: ArrayBuffer) {
      acct?.up(chunk.byteLength);
      if (udpWrite) return udpWrite(chunk);
      if (remote.value) return writeRemote(chunk);

      let parsed;
      if (header) {
        const got = header.feed(chunk);
        if (!got) return; // the rest of the header is still on its way
        ({ buf: chunk, parsed } = got);
      } else {
        parsed = parseTrojanHeader(chunk, check);
      }
      if (!parsed.ok) throw new Error(parsed.message);
      if (acct) {
        down = acct.admit(server, chunk.byteLength, () => {
          safeCloseSocket(remote.value);
          safeCloseWebSocket(server);
        });
      }

      address = parsed.addressRemote;
      tag = `${parsed.portRemote} ${parsed.command === 3 ? 'udp' : 'tcp'}`;

      const payload = new Uint8Array(chunk, parsed.rawDataIndex);
      if (parsed.command === 3) {
        // The rest of the stream is UDP frames, each one a DNS query.
        // `down`: the answers are counted like any download.
        udpWrite = makeDnsRelay(down, 'trojan', null, opts.dohUpstream ?? '', log);
        await udpWrite(payload.slice().buffer);
        return;
      }
      await handleTCPOutbound(
        remote, parsed.addressRemote, parsed.portRemote,
        payload, down, null, opts.outbound, log,
      );
    },
    close() { safeCloseSocket(remote.value); },
    abort(reason) { log('readable aborted', String(reason)); },
  });

  readable.pipeTo(sink).catch((e) => {
    log('pipeTo error', String(e));
    safeCloseSocket(remote.value);
    safeCloseWebSocket(server);
  });

}
