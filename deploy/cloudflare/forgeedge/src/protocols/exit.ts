/**
 * The upstream exit (G08): reach the destination THROUGH the operator's own
 * SOCKS5 proxy (RFC 1928, username/password per RFC 1929) or HTTP CONNECT
 * proxy, so the destination sees that host's IP rather than Cloudflare's.
 *
 * dialExit hands back a Socket that behaves like a direct one once the proxy
 * has said yes: any bytes that came in behind the proxy's reply (a destination
 * that speaks first, or a proxy that pipelines) are the first its readable
 * gives, and writes go straight through. The pumps in outbound.ts run unchanged.
 *
 * An https:// exit is dialled with TLS from the first byte. If TLS cannot be
 * set up the dial fails; it never falls back to plaintext to that proxy.
 * SOCKS5 and http:// exits are plaintext between the Worker and the proxy, so
 * only what the client itself encrypted (HTTPS, TLS) stays private on that hop.
 */

import { connect } from 'cloudflare:sockets';
import type { ProxyLink } from '../edge/chain';
import { dialHost, hostPort, ipv4ToInt, ipv6ToGroups } from '../common/net';
import { b64EncodeUtf8 } from '../common/encoding';
import { safeCloseSocket } from './ws';

/** How long the proxy may take, connect to "yes", before the exit counts as dead. */
export const EXIT_HANDSHAKE_MS = 5000;

/** The most of an HTTP CONNECT reply head that is read before giving up on it. */
const MAX_REPLY_HEAD = 8192;

const TE = new TextEncoder();
const TD = new TextDecoder();
const HEAD_END = TE.encode('\r\n\r\n');

/** SOCKS5 reply codes (RFC 1928 §6), for the error a failed CONNECT throws. */
const SOCKS_REPLY: Record<number, string> = {
  1: 'general failure', 2: 'not allowed by the proxy\'s rules', 3: 'network unreachable',
  4: 'host unreachable', 5: 'connection refused', 6: 'TTL expired',
  7: 'command not supported', 8: 'address type not supported',
};

interface ByteReader {
  read(): Promise<{ value?: Uint8Array; done: boolean }>;
  cancel(reason?: unknown): Promise<void>;
  releaseLock(): void;
}

/** Open a stream to `host:port` through `exit`. Throws, with the socket closed, if the exit says no. */
export async function dialExit(
  exit: ProxyLink, host: string, port: number, deadlineMs = EXIT_HANDSHAKE_MS,
): Promise<Socket> {
  const sock = connect(
    { hostname: dialHost(exit.host), port: exit.port },
    exit.tls ? { secureTransport: 'on', allowHalfOpen: false } : undefined,
  );
  sock.closed.catch(() => {});
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('exit did not complete its handshake in time')), deadlineMs);
  });
  const handshake = negotiate(sock, exit, host, port);
  handshake.catch(() => {}); // a loser of the race below must not surface as unhandled
  try {
    const rest = await Promise.race([handshake, deadline]);
    return rest.byteLength ? withHead(sock, rest) : sock;
  } catch (e) {
    safeCloseSocket(sock);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/** Run the proxy's handshake; returns whatever arrived after its final reply. */
async function negotiate(sock: Socket, exit: ProxyLink, host: string, port: number): Promise<Uint8Array> {
  await sock.opened;
  const wire = new Wire(sock);
  try {
    if (exit.kind === 'socks5') await socks5(wire, exit, host, port);
    else await httpConnect(wire, exit, host, port);
    return wire.rest();
  } finally {
    wire.release();
  }
}

async function socks5(wire: Wire, exit: ProxyLink, host: string, port: number): Promise<void> {
  const auth = exit.username !== undefined;
  // Offer "no authentication", and username/password too when there are credentials.
  await wire.write(auth ? new Uint8Array([5, 2, 0, 2]) : new Uint8Array([5, 1, 0]));
  const [version, method] = await wire.take(2);
  if (version !== 5) throw new Error('exit is not a SOCKS5 proxy');
  if (method === 2) {
    if (!auth) throw new Error('exit wants a username and password');
    const user = TE.encode(exit.username!);
    const pass = TE.encode(exit.password ?? '');
    await wire.write(new Uint8Array([1, user.length, ...user, pass.length, ...pass]));
    const [, status] = await wire.take(2);
    if (status !== 0) throw new Error('exit refused the username and password');
  } else if (method !== 0) {
    throw new Error(method === 0xff ? 'exit accepts none of the offered authentication methods' : `exit chose unknown method ${method}`);
  }

  await wire.write(socksRequest(host, port));
  const [ver, reply, , atyp] = await wire.take(4);
  if (ver !== 5) throw new Error('exit sent a malformed SOCKS5 reply');
  if (reply !== 0) throw new Error(`exit could not connect: ${SOCKS_REPLY[reply] ?? `reply ${reply}`}`);
  // Skip the bound address and port; nothing here needs them.
  const addrLen = atyp === 1 ? 4 : atyp === 4 ? 16 : atyp === 3 ? (await wire.take(1))[0] : -1;
  if (addrLen < 0) throw new Error(`exit replied with address type ${atyp}`);
  await wire.take(addrLen + 2);
}

/**
 * A SOCKS5 CONNECT request for `host:port`: an IPv4 literal, an IPv6 literal
 * (bracketed or not, `::` expanded to all 16 bytes), or else a domain name.
 */
export function socksRequest(host: string, port: number): Uint8Array {
  const h = host.replace(/^\[|\]$/g, '');
  let addr: number[];
  const v4 = ipv4ToInt(h);
  const v6 = v4 === null ? ipv6ToGroups(h) : null;
  if (v4 !== null) {
    addr = [1, v4 >>> 24, (v4 >>> 16) & 0xff, (v4 >>> 8) & 0xff, v4 & 0xff];
  } else if (v6) {
    addr = [4, ...v6.flatMap((g) => [g >> 8, g & 0xff])];
  } else {
    const name = TE.encode(h);
    if (name.length === 0 || name.length > 255) throw new Error(`a SOCKS5 destination name is 1 to 255 bytes, not ${name.length}`);
    addr = [3, name.length, ...name];
  }
  return new Uint8Array([5, 1, 0, ...addr, port >> 8, port & 0xff]);
}

async function httpConnect(wire: Wire, exit: ProxyLink, host: string, port: number): Promise<void> {
  await wire.write(connectRequest(exit, host, port));
  const head = TD.decode(await wire.takeThrough(HEAD_END, MAX_REPLY_HEAD));
  const m = head.match(/^HTTP\/1\.[01] (\d{3})/);
  if (!m) throw new Error('exit did not answer CONNECT with an HTTP response');
  const status = Number(m[1]);
  if (status === 407) throw new Error('exit wants proxy credentials (407)');
  if (status < 200 || status > 299) throw new Error(`exit answered CONNECT with ${status}`);
}

/** The CONNECT request head: the authority in the request line and in Host, Basic credentials if any. */
export function connectRequest(exit: ProxyLink, host: string, port: number): Uint8Array {
  const h = host.replace(/^\[|\]$/g, '');
  // The name comes from the client: no byte of it may end a header line.
  if (/[\s\x00-\x1f\x7f]/.test(h)) throw new Error('destination name has whitespace or control characters');
  const authority = hostPort(h, port);
  let head = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
  if (exit.username !== undefined) {
    head += `Proxy-Authorization: Basic ${b64EncodeUtf8(`${exit.username}:${exit.password ?? ''}`)}\r\n`;
  }
  return TE.encode(`${head}\r\n`);
}

/** The socket during a handshake: exact-length reads over a carry-over buffer, and writes. */
class Wire {
  private buf: Uint8Array = new Uint8Array(0);
  private readonly reader: ByteReader;
  private readonly writer: WritableStreamDefaultWriter;

  constructor(sock: Socket) {
    this.reader = sock.readable.getReader() as unknown as ByteReader;
    this.writer = sock.writable.getWriter();
  }

  write(bytes: Uint8Array): Promise<void> { return this.writer.write(bytes); }

  /** Exactly `n` bytes, reading more as needed. */
  async take(n: number): Promise<Uint8Array> {
    while (this.buf.byteLength < n) await this.more();
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }

  /** Everything up to and including the first `marker`, which must come within `max` bytes. */
  async takeThrough(marker: Uint8Array, max: number): Promise<Uint8Array> {
    for (let from = 0; ;) {
      const at = indexOf(this.buf, marker, from);
      if (at >= 0) return this.take(at + marker.byteLength);
      if (this.buf.byteLength >= max) throw new Error(`exit reply head is over ${max} bytes`);
      from = Math.max(0, this.buf.byteLength - marker.byteLength + 1);
      await this.more();
    }
  }

  /** What has been read but not taken. */
  rest(): Uint8Array { return this.buf; }

  release(): void {
    try { this.reader.releaseLock(); } catch { /* a read is still pending: the socket is closing */ }
    try { this.writer.releaseLock(); } catch { /* already released */ }
  }

  private async more(): Promise<void> {
    const { value, done } = await this.reader.read();
    if (done) throw new Error('exit closed the connection during its handshake');
    if (!value?.byteLength) return;
    const next = new Uint8Array(this.buf.byteLength + value.byteLength);
    next.set(this.buf, 0);
    next.set(value, this.buf.byteLength);
    this.buf = next;
  }
}

function indexOf(hay: Uint8Array, needle: Uint8Array, from: number): number {
  outer: for (let i = from; i + needle.byteLength <= hay.byteLength; i++) {
    for (let j = 0; j < needle.byteLength; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

/** `sock`, with `head` given out before anything else its readable yields. */
function withHead(sock: Socket, head: Uint8Array): Socket {
  let reader: ByteReader | null = null;
  let first: Uint8Array | null = head;
  const readable = new ReadableStream<Uint8Array>({
    async pull(c) {
      if (first) { c.enqueue(first); first = null; return; }
      reader ??= sock.readable.getReader() as unknown as ByteReader;
      const { value, done } = await reader.read();
      if (done) c.close();
      else if (value) c.enqueue(value);
    },
    cancel(reason) { return reader ? reader.cancel(reason) : sock.readable.cancel(reason); },
  }, { highWaterMark: 0 });
  return {
    readable,
    get writable() { return sock.writable; },
    get closed() { return sock.closed; },
    get opened() { return sock.opened; },
    get upgraded() { return sock.upgraded; },
    get secureTransport() { return sock.secureTransport; },
    close: () => sock.close(),
    startTls: (options?: TlsOptions) => sock.startTls(options),
  } as Socket;
}
