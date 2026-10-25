/**
 * Outbound tester and health map (G43): is each proxyIP relay, NAT64 prefix and
 * the exit actually carrying traffic to Cloudflare right now?
 *
 * Each candidate gets what real traffic sends it: a TLS ClientHello for a
 * Cloudflare host. Alive means a ServerHello came back, and the latency is the
 * time to that first answer. A plaintext probe (cleanip/probe.ts) cannot tell
 * whether an SNI relay forwards, and a bare connect proves nothing at all.
 *
 * The results go to KV (forgeedge:health) from the cron, about four writes a
 * day, and from the panel's manual test. The data path reads them through a
 * per-isolate cache, only when a retry runs or an exit is about to be dialled.
 * Health is seen from one colo and may differ in another, so it only steers: a
 * target known dead is left out of the race for HEALTH_PENALTY_MS unless every
 * target is (retry.ts byHealth), and a dead exit is skipped only when a relay
 * can carry the stream instead (outbound.ts).
 */

import { connect } from 'cloudflare:sockets';
import type { Env } from '../env';
import { KV_KEYS, type EdgeConfig } from '../config/schema';
import { getJSON, putJSON } from '../config/store';
import { exitLink } from '../edge/chain';
import { dialHost, parseHostPort, toNAT64 } from '../common/net';
import { resolveIPv4 } from '../dns/resolve';
import { dialGuard } from './dialguard';
import { healthKey, type HealthEntry, type OutboundHealth } from './retry';
import { dialExit } from './exit';
import { safeCloseSocket } from './ws';

/** A Cloudflare-operated host every candidate is asked to reach. */
export const PROBE_HOST = 'speed.cloudflare.com';

/** How long a candidate has to answer the ClientHello. */
const PROBE_MS = 4000;

/** Probes run this many at a time: a Worker holds only six connections open at once. */
const PROBE_CONCURRENCY = 4;

/** Ceiling on candidates per run, so a long list cannot exhaust the subrequest budget. */
const MAX_PROBES = 16;

/** How long an isolate trusts its copy of the health map before reading KV again. */
const HEALTH_CACHE_MS = 5 * 60_000;

// --- the probe ------------------------------------------------------------

/**
 * A TLS ClientHello for `sni`, acceptable to a TLS 1.3 or 1.2 server: an x25519
 * key share, the usual suites, groups and signature algorithms. `random` gives
 * the 32-byte random, session id and key share (96 bytes); only the reply's
 * first record matters, so the handshake is never finished.
 */
export function clientHello(sni: string, random: Uint8Array): Uint8Array {
  const name = new TextEncoder().encode(sni);
  const u16 = (n: number) => [n >> 8, n & 0xff];
  const ext = (type: number, body: number[]) => [...u16(type), ...u16(body.length), ...body];
  const suites = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8];
  const sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
  const extensions = [
    ...ext(0x0000, [...u16(name.length + 3), 0, ...u16(name.length), ...name]),     // server_name
    ...ext(0x000a, [...u16(6), ...u16(0x001d), ...u16(0x0017), ...u16(0x0018)]),     // supported_groups
    ...ext(0x000b, [1, 0]),                                                           // ec_point_formats
    ...ext(0x000d, [...u16(sigs.length * 2), ...sigs.flatMap(u16)]),                  // signature_algorithms
    ...ext(0x002b, [4, ...u16(0x0304), ...u16(0x0303)]),                              // supported_versions
    ...ext(0x0033, [...u16(36), ...u16(0x001d), ...u16(32), ...random.subarray(64, 96)]), // key_share
  ];
  const body = [
    0x03, 0x03, ...random.subarray(0, 32),
    32, ...random.subarray(32, 64),
    ...u16(suites.length * 2), ...suites.flatMap(u16),
    1, 0,
    ...u16(extensions.length), ...extensions,
  ];
  const handshake = [1, (body.length >> 16) & 0xff, ...u16(body.length & 0xffff), ...body];
  return new Uint8Array([0x16, 0x03, 0x01, ...u16(handshake.length), ...handshake]);
}

/** A ServerHello starts a handshake record (22) whose first message is type 2. */
function judge(head: Uint8Array): { ok: boolean; detail: string } {
  if (head[0] === 0x16 && head[5] === 0x02) return { ok: true, detail: 'tls server hello' };
  if (head[0] === 0x15) return { ok: false, detail: 'tls alert' };
  return { ok: false, detail: 'not a tls reply' };
}

/** Open a socket with `open`, send a ClientHello for PROBE_HOST, and time the first answer. */
export async function probeTLS(open: () => Promise<Socket>, deadlineMs = PROBE_MS): Promise<Omit<HealthEntry, 'at'>> {
  const start = Date.now();
  let sock = null as Socket | null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('no answer in time')), deadlineMs);
  });
  const attempt = (async () => {
    sock = await open();
    const writer = sock.writable.getWriter();
    await writer.write(clientHello(PROBE_HOST, crypto.getRandomValues(new Uint8Array(96))));
    writer.releaseLock();
    const reader = sock.readable.getReader() as unknown as { read(): Promise<{ value?: Uint8Array; done: boolean }> };
    let head = new Uint8Array(0);
    while (head.byteLength < 6) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) { const next = new Uint8Array(head.byteLength + value.byteLength); next.set(head); next.set(value, head.byteLength); head = next; }
    }
    return head;
  })();
  attempt.catch(() => {});
  try {
    const head = await Promise.race([attempt, deadline]);
    const latencyMs = Date.now() - start;
    if (head.byteLength < 6) return { ok: false, latencyMs: null, detail: 'closed without answering' };
    const verdict = judge(head);
    return { ...verdict, latencyMs: verdict.ok ? latencyMs : null };
  } catch (e) {
    return { ok: false, latencyMs: null, detail: e instanceof Error ? e.message : String(e) };
  } finally {
    clearTimeout(timer);
    safeCloseSocket(sock);
  }
}

/** One thing to test: its health key, a label for the panel, and how to open it. */
export interface Candidate {
  key: string;
  kind: 'relay' | 'nat64' | 'exit';
  label: string;
  /** Why it is not dialled at all (the dial guard), if so. */
  refused?: string;
  open: () => Promise<Socket>;
}

/**
 * Everything configured that can carry traffic to Cloudflare: every proxyIPs
 * relay and NAT64 prefix (whichever mode is on, so either can be checked before
 * switching to it) and the exit. NAT64 prefixes are tested with PROBE_HOST's own
 * IPv4 mapped into them.
 */
export async function outboundCandidates(cfg: EdgeConfig): Promise<Candidate[]> {
  const guard = { blockMailSubmission: cfg.blockMailSubmission, nat64Prefixes: cfg.nat64Prefixes };
  const out: Candidate[] = [];
  const direct = (host: string, port: number) => async () => connect({ hostname: dialHost(host), port });

  for (const raw of cfg.proxyIPs ?? []) {
    const { host, port } = parseHostPort(raw.trim(), true);
    if (!host) continue;
    const p = port || 443;
    const v = dialGuard(host, p, guard);
    out.push({ key: healthKey.relay(raw), kind: 'relay', label: raw.trim(), refused: v.ok ? undefined : v.reason, open: direct(host, p) });
  }

  if ((cfg.nat64Prefixes ?? []).length) {
    const [v4] = await resolveIPv4(PROBE_HOST, cfg.dohUpstream);
    for (const prefix of cfg.nat64Prefixes) {
      const mapped = v4 ? toNAT64(v4, prefix) : null;
      out.push({
        key: healthKey.nat64(prefix), kind: 'nat64', label: prefix.trim(),
        refused: v4 ? (mapped ? undefined : 'not a valid prefix') : `could not resolve ${PROBE_HOST}`,
        open: direct(mapped ?? '', 443),
      });
    }
  }

  const exit = exitLink(cfg.exitMode, cfg.exit);
  if (exit) {
    const v = dialGuard(exit.host, exit.port, guard);
    out.push({
      key: healthKey.exit(exit), kind: 'exit', label: `${exit.kind} ${exit.host}:${exit.port}`,
      refused: v.ok ? undefined : v.reason, open: () => dialExit(exit, PROBE_HOST, 443),
    });
  }
  return out.slice(0, MAX_PROBES);
}

export interface ProbeReport extends HealthEntry { key: string; kind: Candidate['kind']; label: string }

/** Probe every candidate, a few at a time. */
export async function probeOutbounds(candidates: Candidate[], now = () => Date.now()): Promise<ProbeReport[]> {
  const reports: ProbeReport[] = new Array(candidates.length);
  let next = 0;
  const worker = async () => {
    while (next < candidates.length) {
      const i = next++;
      const c = candidates[i];
      const r = c.refused
        ? { ok: false, latencyMs: null, detail: c.refused }
        : await probeTLS(c.open);
      reports[i] = { key: c.key, kind: c.kind, label: c.label, ...r, at: now() };
    }
  };
  await Promise.all(Array.from({ length: Math.min(PROBE_CONCURRENCY, candidates.length) }, worker));
  return reports;
}

/**
 * The cron's health task: probe everything and keep the result, one KV write a
 * run, none when the operator turned it off or there is nothing to test. It
 * belongs with the 6-hourly tasks, so it adds about four writes a day.
 */
export async function runHealthCron(env: Env, cfg: EdgeConfig): Promise<void> {
  if (!cfg.outboundHealthCron) return;
  const candidates = await outboundCandidates(cfg);
  if (!candidates.length) return;
  const reports = await probeOutbounds(candidates);
  await saveHealth(env, reports);
  console.log(`[forgeedge] outbound health: ${reports.filter((r) => r.ok).length}/${reports.length} alive`);
}

// --- the stored map -------------------------------------------------------

let cached: { value: OutboundHealth | null; at: number } | null = null;

/** Write a run's results as the whole map (targets no longer configured drop out). */
export async function saveHealth(env: Env, reports: ProbeReport[], now = Date.now()): Promise<OutboundHealth> {
  const health: OutboundHealth = { updatedAt: new Date(now).toISOString(), entries: {} };
  for (const r of reports) health.entries[r.key] = { ok: r.ok, latencyMs: r.latencyMs, at: r.at, detail: r.detail };
  await putJSON(env, KV_KEYS.health, health);
  cached = { value: health, at: now };
  return health;
}

/** The health map, from this isolate's copy while it is fresh. Never throws: no map is a fine answer. */
export async function loadHealth(env: Env, now = Date.now()): Promise<OutboundHealth | null> {
  if (cached && now - cached.at < HEALTH_CACHE_MS) return cached.value;
  try {
    const value = await getJSON<OutboundHealth>(env, KV_KEYS.health);
    cached = { value: value && typeof value === 'object' && value.entries ? value : null, at: now };
  } catch {
    cached = { value: cached?.value ?? null, at: now };
  }
  return cached.value;
}

/** Test seam: forget the isolate's copy. */
export function resetHealthCache(): void {
  cached = null;
}

/** For /api/status: counts and per-target state, no details. */
export function healthSummary(h: OutboundHealth | null): {
  updatedAt: string | null; alive: number; dead: number;
  entries: Record<string, { ok: boolean; latencyMs: number | null }>;
} {
  const entries: Record<string, { ok: boolean; latencyMs: number | null }> = {};
  let alive = 0;
  for (const [k, e] of Object.entries(h?.entries ?? {})) {
    entries[k] = { ok: e.ok, latencyMs: e.latencyMs };
    if (e.ok) alive++;
  }
  return { updatedAt: h?.updatedAt ?? null, alive, dead: Object.keys(entries).length - alive, entries };
}
