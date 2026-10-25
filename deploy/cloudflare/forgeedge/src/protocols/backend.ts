/**
 * BACKEND MODE — the architectural centrepiece.
 *
 * A Cloudflare Worker cannot run a native TCP proxy for arbitrary protocols and
 * cannot touch UDP at all. `connect()` gives outbound TCP only; there is no UDP
 * socket, no raw IP, no QUIC. That is not a limitation ForgeEdge can engineer
 * around — it is the platform contract. So every protocol beyond
 * VLESS/Trojan-over-WebSocket, and every UDP flow (QUIC, WireGuard, FaceTime,
 * WhatsApp and Telegram calls, games), simply cannot terminate at the edge.
 *
 * Backend Mode is the honest answer: the Worker stops being a proxy and becomes
 * a WebSocket relay in front of the operator's OWN ForgePanel VPS. The VPS runs
 * the real Xray/sing-box, so it has the full protocol matrix and real UDP. The
 * Worker still contributes what only it can:
 *
 *   - a Cloudflare-anycast entry IP that is hard to block wholesale,
 *   - TLS termination on Cloudflare's certificate, on any of the CDN ports,
 *   - the panel, the subscription, the DoH endpoint and the clean-IP rotation.
 *
 * Wire contract with the VPS: the backend must expose a WebSocket endpoint that
 * speaks the SAME inbound protocol the client used (a ws inbound in Xray/
 * sing-box). The Worker forwards the upgrade verbatim — same path, same
 * `sec-websocket-protocol` early data, same query — so the backend sees exactly
 * what the client sent and no re-framing happens anywhere.
 */

import type { BackendConfig } from '../config/schema';

/** Compose the backend URL for an incoming request, preserving path and query. */
export function backendTarget(backendURL: string, incoming: URL): string | null {
  let u: URL;
  try {
    u = new URL(backendURL);
  } catch {
    return null;
  }
  // A backend URL with a path pins the endpoint; otherwise the client's path
  // (which carries the per-user WS path) is preserved.
  if (u.pathname === '/' || u.pathname === '') u.pathname = incoming.pathname;
  u.search = incoming.search;
  // ws:// and wss:// are accepted for convenience; fetch() needs http(s).
  if (u.protocol === 'ws:') u.protocol = 'http:';
  if (u.protocol === 'wss:') u.protocol = 'https:';
  return u.toString();
}

/**
 * Byte counts for a relayed session whose end the Worker can see: the JS relay
 * for users with a cap (accounts/session.ts backendGate).
 */
export interface RelayMeter {
  up(n: number): void;
  down(n: number): void;
  /** The relay ended, or never started; called at most once by the relay. */
  done(): void;
  /** How to end the relay if the user is cut off. */
  onKill(close: () => void): void;
}

export interface BackendResult {
  response: Response;
  /** False when the backend refused and the caller should fall back to edge termination. */
  ok: boolean;
}

// --- the backend pool -----------------------------------------------------------
//
// A pool of the operator's servers (one Cloudflare Tunnel hostname each). Every
// client is ranked over the pool by rendezvous hashing on its IP: the same
// client always lands on the same server (a stable exit IP — fewer account
// security challenges), different clients spread evenly, and removing a server
// moves only the clients that were on it. A server that just failed is tried
// last for FAIL_PENALTY_MS, so one dead box costs a client one timeout, not one
// per connection. The health map is per isolate, which is exactly the scope of
// the connections it is protecting.

const FAIL_PENALTY_MS = 30_000;
const unhealthyUntil = new Map<string, number>();

/** Test seam: forget every health mark. */
export function resetBackendHealth(): void {
  unhealthyUntil.clear();
}

export function markBackend(url: string, ok: boolean, now: number): void {
  if (ok) unhealthyUntil.delete(url);
  else unhealthyUntil.set(url, now + FAIL_PENALTY_MS);
}

/** FNV-1a, 32-bit: cheap, well spread, and plenty for picking among a few servers. */
function hash32(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

/** The order in which this client tries the pool: healthy first, each part by rendezvous score. */
export function rankBackends(urls: string[], key: string, now: number): string[] {
  const scored = urls.map((u) => ({ u, s: hash32(`${key}|${u}`) }));
  scored.sort((a, b) => b.s - a.s);
  const healthy = scored.filter((x) => (unhealthyUntil.get(x.u) ?? 0) <= now).map((x) => x.u);
  const sick = scored.filter((x) => (unhealthyUntil.get(x.u) ?? 0) > now).map((x) => x.u);
  return [...healthy, ...sick];
}

function poolOf(cfg: BackendConfig): string[] {
  const list = (cfg.urls ?? []).length ? cfg.urls : (cfg.url ? [cfg.url] : []);
  return [...new Set(list.map((u) => u.trim()).filter(Boolean))];
}

/** workerd rejects these close codes outright, so forwarding one silently fails. */
export function safeCloseCode(code: number): number {
  if (!Number.isInteger(code) || code < 1000 || code >= 5000) return 1000;
  if (code === 1004 || code === 1005 || code === 1006 || code === 1015) return 1000;
  return code;
}

/** A close reason may be at most 123 UTF-8 bytes. */
export function safeCloseReason(reason: string): string {
  const enc = new TextEncoder();
  if (enc.encode(reason).length <= 123) return reason;
  let out = '';
  for (const ch of reason) {
    if (enc.encode(out + ch).length > 123) break;
    out += ch;
  }
  return out;
}

/**
 * Forward a WebSocket upgrade to the backend and splice the two sockets.
 *
 * Cloudflare returns the upstream `webSocket` on a 101 response, so the relay is
 * a byte pump in both directions with no protocol awareness — which is exactly
 * what keeps VLESS/Trojan/VMess/anything-else working unchanged.
 */
export async function forwardToBackend(
  request: Request,
  cfg: BackendConfig,
  meter?: RelayMeter,
): Promise<BackendResult> {
  const pool = poolOf(cfg);
  const incoming = new URL(request.url);
  if (!pool.length) {
    return { response: new Response('Bad backend URL', { status: 500 }), ok: false };
  }

  const headers = new Headers(request.headers);
  const clientKey = headers.get('CF-Connecting-IP') ?? 'anon';
  headers.delete('Host');
  headers.delete('Sec-WebSocket-Extensions');
  // cf-* headers describe the CLIENT↔Worker hop and confuse an origin that
  // inspects them; drop them so the backend sees a clean upgrade.
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith('cf-')) headers.delete(key);
  }
  headers.set('Connection', 'Upgrade');
  headers.set('Upgrade', 'websocket');
  if (cfg.token) headers.set('X-ForgeEdge-Token', cfg.token);

  const order = cfg.strategy === 'ordered'
    ? rankOrdered(pool, Date.now())
    : rankBackends(pool, clientKey, Date.now());
  const timeoutMs = cfg.timeoutMs > 0 ? cfg.timeoutMs : 4000;
  const failures: string[] = [];

  // Every attempt is the same bodiless GET (the early data rides in a header),
  // so a refused or dead server costs nothing to retry on the next one.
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
    const upstreamWS = (upstream as unknown as { webSocket?: WebSocket }).webSocket;
    if (upstream.status !== 101 || !upstreamWS) {
      markBackend(base, false, Date.now());
      failures.push(`status ${upstream.status}`);
      continue;
    }
    markBackend(base, true, Date.now());

    // Native: hand the un-accepted upstream socket straight back. workerd then
    // splices client and backend itself — no JavaScript per frame, real flow
    // control, and close codes propagated by the runtime. A metered session
    // takes the JS relay instead: only it sees the bytes.
    if (cfg.nativeRelay && !meter) return { response: upstream, ok: true };
    return { response: jsRelay(upstreamWS, meter), ok: true };
  }

  return {
    response: new Response(`Backend unavailable (${failures.join('; ')})`, { status: 502 }),
    ok: false,
  };
}

/** Pool order for strategy 'ordered': as listed, healthy first. */
function rankOrdered(urls: string[], now: number): string[] {
  const healthy = urls.filter((u) => (unhealthyUntil.get(u) ?? 0) <= now);
  return [...healthy, ...urls.filter((u) => !healthy.includes(u))];
}

/** The JS pump: behind nativeRelay=false as an escape hatch, and for metered sessions. */
function jsRelay(upstreamWS: WebSocket, meter?: RelayMeter): Response {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
  server.accept();
  server.binaryType = 'arraybuffer';
  upstreamWS.accept();
  upstreamWS.binaryType = 'arraybuffer';
  relayPair(server, upstreamWS, meter);
  return new Response(null, { status: 101, webSocket: client });
}

function messageBytes(data: unknown): number {
  if (data instanceof ArrayBuffer) return data.byteLength;
  if (ArrayBuffer.isView(data)) return data.byteLength;
  return typeof data === 'string' ? data.length : 0;
}

/** Splice two accepted sockets; with a meter, count each direction and report the end once. */
export function relayPair(client: WebSocket, upstream: WebSocket, meter?: RelayMeter): void {
  let ended = false;
  const end = () => {
    if (ended) return;
    ended = true;
    meter?.done();
  };
  const relay = (from: WebSocket, to: WebSocket, count?: (n: number) => void) => {
    from.addEventListener('message', (ev: MessageEvent) => {
      count?.(messageBytes(ev.data));
      try { to.send(ev.data as ArrayBuffer | string); } catch { /* peer gone */ }
    });
    from.addEventListener('close', (ev: CloseEvent) => {
      end();
      // A vanished peer reports 1006, which workerd refuses to send — the throw
      // used to be swallowed and the other leg was never closed.
      try { to.close(safeCloseCode(ev.code), safeCloseReason(ev.reason ?? '')); } catch { /* already closed */ }
    });
    from.addEventListener('error', () => {
      end();
      try { to.close(1011, 'relay error'); } catch { /* already closed */ }
    });
  };

  relay(client, upstream, meter && ((n) => meter.up(n)));
  relay(upstream, client, meter && ((n) => meter.down(n)));
  meter?.onKill(() => {
    try { client.close(1000, ''); } catch { /* already closed */ }
    try { upstream.close(1000, ''); } catch { /* already closed */ }
  });
}

/**
 * Ask the backend to run a task the Worker cannot — today, the UDP probe behind
 * the WARP endpoint scanner. Returns null when there is no usable backend, so
 * callers degrade to "candidates, unmeasured" instead of inventing latencies.
 */
export async function backendControl<T>(
  cfg: BackendConfig,
  path: string,
  body: unknown,
): Promise<T | null> {
  if (!cfg.enabled || !cfg.url) return null;
  let base: URL;
  try { base = new URL(cfg.url); } catch { return null; }
  if (base.protocol === 'ws:') base.protocol = 'http:';
  if (base.protocol === 'wss:') base.protocol = 'https:';
  base.pathname = path;
  base.search = '';

  try {
    const res = await fetch(base.toString(), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(cfg.token ? { 'X-ForgeEdge-Token': cfg.token } : {}),
      },
      body: JSON.stringify(body),
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  }
}
