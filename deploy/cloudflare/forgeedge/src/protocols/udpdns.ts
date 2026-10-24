/**
 * DNS over the VLESS and Trojan UDP framings, answered by DoH (G03).
 *
 * A Worker has no UDP socket, so DNS is the only UDP it can carry honestly:
 * each datagram is POSTed to DoH and the answer is framed back the way the
 * client framed its query. Port 53 only; full UDP is Backend Mode's job.
 *
 *   VLESS   [len u16][payload]
 *   Trojan  [atyp][addr][port u16][len u16][CR LF][payload]
 *
 * Frames can arrive split across reads (the XHTTP upload is a byte stream, and
 * nothing stops a WebSocket client from splitting one), so the parser keeps a
 * carry-over buffer: a partial frame waits for the rest instead of being lost.
 * This is the client's live DNS, so nothing here is cached (unlike dns/resolve.ts).
 */

import { WS_OPEN, concatBytes } from './ws';

type Log = (msg: string, extra?: string) => void;

const DEFAULT_DOH = 'https://cloudflare-dns.com/dns-query';

/** DoH calls one relay keeps in flight; past it, the client's next chunk waits. */
const MAX_IN_FLIGHT = 8;

/** One query out of the stream, with the frame header its answer goes back under. */
export interface Datagram {
  payload: Uint8Array;
  /** Trojan's [atyp][addr][port], echoed as the answer's source; empty for VLESS. */
  from: Uint8Array;
  /** The query's port (53 for every query this relay answers). */
  port: number;
}

export type Framing = 'vless' | 'trojan';

/** The frame starting at `at`, or null when the buffer ends before it does. Throws on a malformed one. */
function nextFrame(framing: Framing, buf: Uint8Array, at: number): { dgram: Datagram; end: number } | null {
  const u16 = (i: number) => (buf[i] << 8) | buf[i + 1];
  if (framing === 'vless') {
    if (at + 2 > buf.byteLength) return null;
    const end = at + 2 + u16(at);
    if (end > buf.byteLength) return null;
    return { dgram: { payload: buf.slice(at + 2, end), from: new Uint8Array(0), port: 53 }, end };
  }
  if (at + 1 > buf.byteLength) return null;
  const atyp = buf[at];
  let addrEnd: number;
  if (atyp === 1) addrEnd = at + 1 + 4;
  else if (atyp === 4) addrEnd = at + 1 + 16;
  else if (atyp === 3) {
    if (at + 2 > buf.byteLength) return null;
    addrEnd = at + 2 + buf[at + 1];
  } else {
    throw new Error(`trojan udp frame has address type ${atyp}`);
  }
  const head = addrEnd + 2 + 2 + 2; // port, length, CR LF
  if (head > buf.byteLength) return null;
  if (buf[addrEnd + 4] !== 0x0d || buf[addrEnd + 5] !== 0x0a) throw new Error('trojan udp frame has no CR LF');
  const end = head + u16(addrEnd + 2);
  if (end > buf.byteLength) return null;
  return {
    dgram: { payload: buf.slice(head, end), from: buf.slice(at, addrEnd + 2), port: u16(addrEnd) },
    end,
  };
}

/**
 * Cuts a stream of chunks into datagrams. A frame cut short by the end of a
 * chunk is held and completed by the next one; the most it holds is one frame.
 */
export class FrameSplitter {
  private held = new Uint8Array(0);

  constructor(private readonly framing: Framing) {}

  push(chunk: Uint8Array): Datagram[] {
    let buf = chunk;
    if (this.held.byteLength) {
      buf = new Uint8Array(this.held.byteLength + chunk.byteLength);
      buf.set(this.held, 0);
      buf.set(chunk, this.held.byteLength);
    }
    const out: Datagram[] = [];
    let at = 0;
    for (;;) {
      const next = nextFrame(this.framing, buf, at);
      if (!next) break;
      out.push(next.dgram);
      at = next.end;
    }
    this.held = buf.slice(at);
    return out;
  }
}

/** The frame an answer goes back in. */
export function answerFrame(framing: Framing, dgram: Datagram, answer: Uint8Array): Uint8Array {
  const len = new Uint8Array([answer.byteLength >> 8, answer.byteLength & 0xff]);
  if (framing === 'vless') return concatBytes(len, answer);
  const out = new Uint8Array(dgram.from.byteLength + 4 + answer.byteLength);
  out.set(dgram.from, 0);
  out.set(len, dgram.from.byteLength);
  out.set([0x0d, 0x0a], dgram.from.byteLength + 2);
  out.set(answer, dgram.from.byteLength + 4);
  return out;
}

/**
 * The relay for one UDP session on `ws`: feed it the client's chunks, and each
 * datagram's DoH answer is sent back as it arrives (DNS over UDP has no order to
 * keep). VLESS prefixes its response header to the first answer. A datagram
 * that fails at DoH is dropped, as UDP would drop it; one to another port is
 * dropped too.
 */
export function makeDnsRelay(
  ws: WebSocket,
  framing: Framing,
  responseHeader: Uint8Array | null,
  dohUpstream: string,
  log: Log,
): (chunk: ArrayBuffer) => Promise<void> {
  const splitter = new FrameSplitter(framing);
  let prefix = responseHeader;
  const inFlight = new Set<Promise<void>>();

  const answer = async (dgram: Datagram): Promise<void> => {
    try {
      const res = await fetch(dohUpstream || DEFAULT_DOH, {
        method: 'POST',
        headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' },
        body: dgram.payload,
      });
      if (!res.ok) { log(`dns relay: upstream answered ${res.status}`); return; }
      const reply = answerFrame(framing, dgram, new Uint8Array(await res.arrayBuffer()));
      if (ws.readyState !== WS_OPEN) return;
      ws.send(prefix ? concatBytes(prefix, reply) : reply);
      prefix = null;
    } catch (e) {
      log('dns relay error', String(e));
    }
  };

  return async (chunk: ArrayBuffer) => {
    for (const dgram of splitter.push(new Uint8Array(chunk))) {
      if (dgram.port !== 53) { log(`dns relay: dropped a datagram to port ${dgram.port}`); continue; }
      while (inFlight.size >= MAX_IN_FLIGHT) await Promise.race(inFlight);
      const p = answer(dgram).finally(() => inFlight.delete(p));
      inFlight.add(p);
    }
  };
}
