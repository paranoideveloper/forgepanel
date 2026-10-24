/**
 * Live data-path probe: speak real VLESS and real Trojan over a real WebSocket
 * to a running ForgeEdge Worker, and prove bytes reach an origin and come back.
 *
 * This is the check the unit tests cannot make. `test/framing.test.ts` proves
 * the parsers agree with the spec; this proves the whole path — WebSocket
 * upgrade, early-data header, header parse, `cloudflare:sockets` connect,
 * bidirectional pump — actually moves traffic under workerd.
 *
 *   bun run testdata/wsprobe.ts <worker-origin> <vless-uuid> <trojan-password> [public-host]
 *
 * The positive probes fetch `http://<public-host>/` (default example.com) through
 * the tunnel and pass on an HTTP status line coming back. The dial guard refuses
 * loopback, so a local origin cannot be the target; instead one is started on a
 * free port and the Worker must REFUSE to reach it (close 1008, nothing sent),
 * as it must for port 25.
 */

import { createHash } from 'node:crypto';

const [, , origin, uuid, trojanPassword, publicHost = 'example.com'] = process.argv;
if (!origin || !uuid || !trojanPassword) {
  console.error('usage: bun run testdata/wsprobe.ts <worker-origin> <uuid> <trojan-password> [public-host]');
  process.exit(2);
}

const TE = new TextEncoder();
const TD = new TextDecoder();

function uuidToBytes(u: string): Uint8Array {
  const hex = u.replace(/-/g, '');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const be16 = (n: number) => new Uint8Array([(n >> 8) & 0xff, n & 0xff]);

/** VLESS: ver | uuid | optLen | cmd | port | atype | addr | payload */
function vlessRequest(host: string, port: number, payload: Uint8Array): Uint8Array {
  return concat(
    new Uint8Array([0]),
    uuidToBytes(uuid),
    new Uint8Array([0]),
    new Uint8Array([1]),
    be16(port),
    new Uint8Array([2, host.length]),
    TE.encode(host),
    payload,
  );
}

/** Trojan: hex(sha224(pw)) | CRLF | cmd | atype | addr | port | CRLF | payload */
function trojanRequest(host: string, port: number, payload: Uint8Array): Uint8Array {
  const digest = createHash('sha224').update(trojanPassword).digest('hex');
  return concat(
    TE.encode(digest),
    new Uint8Array([0x0d, 0x0a, 1, 3, host.length]),
    TE.encode(host),
    be16(port),
    new Uint8Array([0x0d, 0x0a]),
    payload,
  );
}

const MARKER = 'forgeedge-origin-ok';

/** A one-shot HTTP origin on this machine, so a refusal cannot be a dead port. */
function startOrigin(): { port: number; stop: () => void } {
  const server = Bun.serve({
    port: 0,
    fetch: (req) => new Response(`${MARKER} path=${new URL(req.url).pathname}`, {
      headers: { 'content-type': 'text/plain' },
    }),
  });
  return { port: server.port, stop: () => server.stop(true) };
}

const STATUS_LINE = /^(?:\0\0)?HTTP\/1\.[01] \d{3}/;

async function probe(label: string, wsPath: string, build: (h: string, p: number, b: Uint8Array) => Uint8Array) {
  const httpGet = TE.encode(`GET / HTTP/1.1\r\nHost: ${publicHost}\r\nConnection: close\r\n\r\n`);
  const request = build(publicHost, 80, httpGet);

  const url = origin.replace(/^http/, 'ws') + wsPath;
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';

  const received: Uint8Array[] = [];
  const done = new Promise<'ok' | 'timeout' | string>((resolve) => {
    const timer = setTimeout(() => resolve('timeout'), 8000);
    ws.onopen = () => ws.send(request);
    ws.onmessage = (ev) => {
      received.push(new Uint8Array(ev.data as ArrayBuffer));
      const text = TD.decode(concat(...received));
      if (STATUS_LINE.test(text)) { clearTimeout(timer); resolve('ok'); }
    };
    ws.onerror = () => { clearTimeout(timer); resolve('websocket error'); };
    ws.onclose = (ev) => {
      clearTimeout(timer);
      const text = TD.decode(concat(...received));
      resolve(STATUS_LINE.test(text) ? 'ok' : `closed ${ev.code} ${ev.reason || ''}`.trim());
    };
  });

  const result = await done;
  try { ws.close(); } catch { /* already closed */ }

  const body = TD.decode(concat(...received));
  if (result === 'ok') {
    console.log(`  ${label}: OK — ${publicHost} answered through the tunnel`);
    console.log(`    bytes back: ${body.length}`);
    console.log(`    first line: ${body.split('\r\n')[0].replace(/^\0\0/, '[vless hdr]')}`);
    return true;
  }
  console.log(`  ${label}: FAILED — ${result}`);
  if (body) console.log(`    partial: ${JSON.stringify(body.slice(0, 120))}`);
  return false;
}

/** The dial guard: the Worker must close 1008 without dialling or sending anything. */
async function refused(label: string, wsPath: string, request: Uint8Array) {
  const ws = new WebSocket(origin.replace(/^http/, 'ws') + wsPath);
  ws.binaryType = 'arraybuffer';
  let gotData = false;
  const outcome = await new Promise<string>((resolve) => {
    const timer = setTimeout(() => resolve('still open after 4s'), 4000);
    ws.onopen = () => ws.send(request);
    ws.onmessage = () => { gotData = true; };
    ws.onerror = () => { clearTimeout(timer); resolve('websocket error'); };
    ws.onclose = (ev) => { clearTimeout(timer); resolve(`closed ${ev.code}`); };
  });
  try { ws.close(); } catch { /* already closed */ }
  const ok = !gotData && outcome === 'closed 1008';
  console.log(`  ${label}: ${ok ? 'REFUSED' : 'FAILED'} (${outcome}, data back: ${gotData})`);
  return ok;
}

const okVless = await probe('VLESS  over WS', '/vl/livecheck', vlessRequest);
const okTrojan = await probe('Trojan over WS', '/tr/livecheck', trojanRequest);

// A live origin on this machine, so a refusal is the guard and not a dead port.
const local = startOrigin();
const localGet = TE.encode(`GET /probe HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`);
const okLoopback = await refused('VLESS  to a loopback origin', '/vl/livecheck',
  vlessRequest('127.0.0.1', local.port, localGet));
const okSmtp = await refused('Trojan to port 25', '/tr/livecheck',
  trojanRequest(publicHost, 25, TE.encode('EHLO probe\r\n')));
local.stop();

const ok = okVless && okTrojan && okLoopback && okSmtp;
console.log(ok ? '\nDATA PATH: both protocols proxied real TCP; the guard refused loopback and SMTP.' : '\nDATA PATH: FAILED');
process.exit(ok ? 0 : 1);
