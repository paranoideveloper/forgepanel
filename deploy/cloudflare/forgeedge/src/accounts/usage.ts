/**
 * Per-isolate usage metering: the counters, the live sessions, and the paced
 * writes of usage parts.
 *
 * Each isolate keeps cumulative counters per user for each UTC day and writes
 * them to its OWN key, `forgeedge:acct:<YYYYMMDD>:<isolate>`. One writer per
 * key: no race, an idempotent retry, no deletes (a 4-day TTL), and never two
 * writes a second to one key. A failed write keeps the counters, and the next
 * cumulative write supersedes it, so nothing is counted twice.
 *
 * Writes are paced by a token bucket of capacity 1 that refills every
 * `flushMs`, which the fold derives from `accounts.usageWriteBudget`. An isolate
 * with no live sessions and at least 1 MiB unwritten may flush early (it is
 * likely to be evicted); that borrows the next token, so the long-run rate
 * stays the same. At UTC midnight a once-a-day extra token writes the previous
 * day's final part.
 *
 * Client IPs live only here, in memory, normalised to /64 for IPv6, and only
 * to count live sessions. They are never written: a part holds counters and
 * the peak NUMBER of distinct IPs, nothing else.
 *
 * The data path reaches the registry through accounts/session.ts: admit a
 * session, meter its upload and wrap its download socket, release it on close,
 * and register how to close it if its user is cut off. A Worker without users
 * never admits, meters or writes anything.
 */

import type { Env } from '../env';
import { KV_KEYS } from '../config/schema';
import { randomSecurePath } from '../config/store';
import {
  admits, dayKey, factsFor, remaining, userState, type LocalDelta,
} from './policy';
import type { PartDoc, Principal, UsageDoc, UsageFacts, UserState } from './types';

export const DEFAULT_FLUSH_MS = 30 * 60_000;
const EARLY_FLUSH_BYTES = 1 << 20;
const EARLY_FLUSH_AFTER_MS = 10 * 60_000;
/** A live session re-checks its user after this much byte activity, then at most this often. */
export const ACTIVITY_RECHECK_MS = 30_000;
/** Parts outlive the 2-day archive grace with room to spare. */
export const PART_TTL_S = 4 * 86_400;

/** Where parts are written. A Durable Object backend could replace the KV one. */
export interface UsageSink {
  putPart(key: string, part: PartDoc, ttlSeconds: number): Promise<void>;
}

export function kvSink(env: Env): UsageSink {
  return {
    putPart: (key, part, ttl) =>
      env.KV.put(key, JSON.stringify(part), { expirationTtl: ttl, metadata: { at: part.at } }),
  };
}

export type Refusal = Exclude<UserState, 'active' | 'not_started'> | 'concurrent' | 'devices';

export interface LimitsView {
  enabled: boolean;
  perUUIDConcurrent: number;
}

/** One admitted session. */
export interface AcctHandle {
  uid: string;
  principal: Principal;
  /** /64-normalised; memory only. */
  ip: string;
  released: boolean;
  killed: boolean;
  kills: (() => void)[];
  /** When the session last re-checked its user, and what to call to do it again. */
  checkedAt: number;
  activity?: () => void;
  /** A deferred close is already scheduled (see closeSoon). */
  closing?: boolean;
}

/** The members of a WebSocket the down path uses; `drained` is the XHTTP adapter's backpressure. */
export interface DownSocket {
  readonly readyState: number;
  send(data: unknown): void;
  close(code?: number, reason?: string): void;
  drained?: () => Promise<void> | null;
}

interface Counters {
  up: number;
  down: number;
  conns: number;
  first: number;
  last: number;
  peak: number;
  /** What the last successful write carried. */
  fu: number;
  fd: number;
  fc: number;
}

interface Live {
  handles: Set<AcctHandle>;
  ips: Map<string, number>;
}

/** IPv6 → its /64, so one device's rotating privacy addresses count once. IPv4 unchanged. */
export function normIP(ip: string): string {
  const s = ip.trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (!s.includes(':')) return s;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(s);
  if (mapped) return mapped[1];
  const [head, tail] = s.split('::');
  const hs = head ? head.split(':') : [];
  const ts = tail === undefined ? [] : (tail ? tail.split(':') : []);
  const groups = tail === undefined ? hs : [...hs, ...Array(Math.max(0, 8 - hs.length - ts.length)).fill('0'), ...ts];
  return `${groups.slice(0, 4).map((g) => (parseInt(g || '0', 16) || 0).toString(16)).join(':')}::/64`;
}

function byteLength(data: unknown): number {
  if (data instanceof ArrayBuffer) return data.byteLength;
  if (ArrayBuffer.isView(data)) return data.byteLength;
  if (typeof data === 'string') return data.length;
  return 0;
}

export class UsageRegistry {
  private readonly days = new Map<string, Map<string, Counters>>();
  private readonly live = new Map<string, Live>();
  /** Bytes a capped user may still move before this isolate cuts them off. */
  private readonly capLeft = new Map<string, number>();
  private base: UsageDoc | null = null;
  private flushMs = DEFAULT_FLUSH_MS;
  /**
   * The bucket as a time: it holds one token from `readyAt` on, and a fraction
   * (or a debt) before. Kept as a time rather than a running float so repeated
   * small refills cannot drift.
   */
  private readyAt = 0;
  private lastFlush = 0;
  private rolloverDay = '';
  private iso = '';
  /** When a flush started, 0 when none runs; a put that never settles stops blocking after a minute. */
  private flushingSince = 0;

  constructor(private readonly mintIso: () => string = () => randomSecurePath(8)) {}

  /** The folded usage; also the cue to re-check every live session against it. */
  setBase(base: UsageDoc | null, now = Date.now()): void {
    this.base = base;
    // A new interval applies to the wait already running, debt and all.
    const flushMs = base?.flushMs || DEFAULT_FLUSH_MS;
    if (this.readyAt) this.readyAt += flushMs - this.flushMs;
    this.flushMs = flushMs;
    for (const live of [...this.live.values()]) {
      const h = live.handles.values().next().value;
      if (h && !this.verdictAdmits(h.principal, now)) this.killUser(h.uid);
    }
  }

  facts(p: Principal, now = Date.now()): UsageFacts {
    return factsFor(p, this.base, now, this.localDelta(p.uid, now));
  }

  /** This isolate's unwritten counters for today, and the first time it saw the user. */
  localDelta(uid: string, now = Date.now()): LocalDelta {
    const c = this.days.get(dayKey(now))?.get(uid);
    let first = 0;
    for (const book of this.days.values()) {
      const f = book.get(uid)?.first ?? 0;
      if (f && (!first || f < first)) first = f;
    }
    if (!c) return { up: 0, down: 0, conns: 0, first, last: 0 };
    return { up: c.up - c.fu, down: c.down - c.fd, conns: c.conns - c.fc, first, last: c.last };
  }

  /** The policy verdict; on admission it also refreshes the bytes a capped user has left here. */
  private verdict(p: Principal, now: number): UserState {
    const f = this.facts(p, now);
    const state = userState(p, f, now);
    const left = remaining(p, f);
    if (admits(state) && left !== null) this.capLeft.set(p.uid, left);
    return state;
  }

  private verdictAdmits(p: Principal, now: number): boolean {
    return admits(this.verdict(p, now));
  }

  private cell(uid: string, now: number): Counters {
    const day = dayKey(now);
    let book = this.days.get(day);
    if (!book) {
      book = new Map();
      this.days.set(day, book);
    }
    let c = book.get(uid);
    if (!c) {
      c = { up: 0, down: 0, conns: 0, first: 0, last: 0, peak: 0, fu: 0, fd: 0, fc: 0 };
      book.set(uid, c);
    }
    return c;
  }

  admit(p: Principal, rawIp: string, now = Date.now(), limits?: LimitsView):
    { ok: true; handle: AcctHandle } | { ok: false; reason: Refusal } {
    const state = this.verdict(p, now);
    if (!admits(state)) return { ok: false, reason: state as Refusal };
    const ip = normIP(rawIp);
    const live = this.live.get(p.uid);
    // The shared credential is the whole family behind a bot link: never
    // throttled per device or per session.
    if (p.kind !== 'shared') {
      const cap = p.conc || (limits?.perUUIDConcurrent ?? 0);
      if (limits?.enabled && cap > 0 && (live?.handles.size ?? 0) >= cap) return { ok: false, reason: 'concurrent' };
      if (p.dev > 0 && ip && !live?.ips.has(ip) && (live?.ips.size ?? 0) >= p.dev) return { ok: false, reason: 'devices' };
    }

    const c = this.cell(p.uid, now);
    c.conns++;
    if (!c.first) c.first = now;
    c.last = now;
    const h: AcctHandle = { uid: p.uid, principal: p, ip, released: false, killed: false, kills: [], checkedAt: now };
    const l = live ?? { handles: new Set<AcctHandle>(), ips: new Map<string, number>() };
    this.live.set(p.uid, l);
    l.handles.add(h);
    if (ip) l.ips.set(ip, (l.ips.get(ip) ?? 0) + 1);
    if (l.ips.size > c.peak) c.peak = l.ips.size;
    return { ok: true, handle: h };
  }

  /** A session the edge cannot see the end of (the native backend relay): counted, but no live slot. */
  book(p: Principal, now = Date.now()): void {
    const c = this.cell(p.uid, now);
    c.conns++;
    if (!c.first) c.first = now;
    c.last = now;
  }

  private meter(h: AcctHandle, n: number, down: boolean, now: number): void {
    if (h.killed) {
      this.closeSoon(h);
      return;
    }
    if (n <= 0) return;
    const c = this.cell(h.uid, now);
    if (down) c.down += n;
    else c.up += n;
    c.last = now;
    if (h.activity && now - h.checkedAt >= ACTIVITY_RECHECK_MS) {
      h.checkedAt = now;
      h.activity();
    }
    const left = this.capLeft.get(h.uid);
    if (left !== undefined) {
      this.capLeft.set(h.uid, left - n);
      if (left - n <= 0) {
        this.killUser(h.uid);
        this.closeSoon(h); // this one is metering, so this is its own request
      }
    }
  }

  meterUp(h: AcctHandle, n: number, now = Date.now()): void {
    this.meter(h, n, false, now);
  }

  meterDown(h: AcctHandle, n: number, now = Date.now()): void {
    this.meter(h, n, true, now);
  }

  /**
   * A facade over the client socket that counts every byte sent down it. It
   * keeps the XHTTP adapter's `drained`, or the download would lose its
   * backpressure (ws.ts sendRoom looks for it).
   */
  wrapDown<T extends DownSocket>(h: AcctHandle, socket: T): T {
    const reg = this;
    const facade: DownSocket = {
      get readyState() { return socket.readyState; },
      send(data: unknown) {
        if (h.killed) {
          reg.closeSoon(h);
          return;
        }
        reg.meterDown(h, byteLength(data));
        socket.send(data as never);
      },
      close(code?: number, reason?: string) { socket.close(code, reason); },
    };
    if (typeof socket.drained === 'function') facade.drained = () => socket.drained!();
    return facade as unknown as T;
  }

  release(h: AcctHandle | undefined): void {
    if (!h || h.released) return;
    h.released = true;
    const l = this.live.get(h.uid);
    if (!l) return;
    l.handles.delete(h);
    if (h.ip) {
      const n = (l.ips.get(h.ip) ?? 1) - 1;
      if (n > 0) l.ips.set(h.ip, n);
      else l.ips.delete(h.ip);
    }
    if (l.handles.size === 0) {
      this.live.delete(h.uid);
      this.capLeft.delete(h.uid);
    }
  }

  onKill(h: AcctHandle, fn: () => void): void {
    if (h.killed) fn();
    else h.kills.push(fn);
  }

  onActivity(h: AcctHandle, fn: () => void): void {
    h.activity = fn;
  }

  /**
   * Cut off every live session of a user in this isolate; returns how many.
   *
   * Only marks them and frees their slots. A session's sockets belong to the
   * request that opened them, and workerd must not be asked to close them from
   * any other: one request closing another's socket spun the isolate at full
   * CPU. Each session closes itself from its own request, at its next byte in
   * either direction (meter, wrapDown) or on its own poll (accounts/session.ts).
   */
  killUser(uid: string): number {
    const l = this.live.get(uid);
    if (!l) return 0;
    const handles = [...l.handles];
    for (const h of handles) {
      h.killed = true;
      this.release(h);
    }
    return handles.length;
  }

  /**
   * Close a killed session from its own request, but outside the stream
   * callback that noticed: meter and wrapDown run inside the very pipes whose
   * sockets the closers end, and closing a socket from inside its own pipe's
   * write spun workerd at full CPU. Scheduled once; the timer belongs to the
   * request that created it, the session's own.
   */
  closeSoon(h: AcctHandle): void {
    if (h.closing) return;
    h.closing = true;
    setTimeout(() => this.closeKilled(h), 0);
  }

  /** Run a killed session's closers. Call only from the session's own request (closeSoon, its poll). */
  closeKilled(h: AcctHandle): void {
    for (const fn of h.kills) {
      try { fn(); } catch { /* not this request's socket: the session's next byte retries */ }
    }
  }

  /** Whether a session was cut off; its own request should stop and close it. */
  isKilled(h: AcctHandle): boolean {
    return h.killed;
  }

  /** Re-run the policy for a live session with its current principal (null = gone). */
  recheck(h: AcctHandle, p: Principal | null, now = Date.now()): boolean {
    // Already cut off (say, by the directory reload this recheck just did):
    // a recheck runs from the session's own activity, so it can close it.
    if (h.killed) {
      this.closeSoon(h);
      return false;
    }
    if (!p || p.uid !== h.uid || !this.verdictAdmits(p, now)) {
      this.killUser(h.uid);
      this.closeSoon(h); // a recheck runs from the session's own activity
      return false;
    }
    h.principal = p;
    return true;
  }

  /** Today's counters for a user in this isolate, written or not. */
  totals(uid: string, now = Date.now()): { up: number; down: number; conns: number } {
    const c = this.days.get(dayKey(now))?.get(uid);
    return { up: c?.up ?? 0, down: c?.down ?? 0, conns: c?.conns ?? 0 };
  }

  liveSessions(uid: string): number {
    return this.live.get(uid)?.handles.size ?? 0;
  }

  liveIPs(uid: string): number {
    return this.live.get(uid)?.ips.size ?? 0;
  }

  private dirty(book: Map<string, Counters>): boolean {
    for (const c of book.values()) {
      if (c.up !== c.fu || c.down !== c.fd || c.conns !== c.fc) return true;
    }
    return false;
  }

  private unwrittenBytes(book: Map<string, Counters>): number {
    let n = 0;
    for (const c of book.values()) n += c.up - c.fu + c.down - c.fd;
    return n;
  }

  private async write(sink: UsageSink, day: string, book: Map<string, Counters>, now: number): Promise<boolean> {
    if (!this.iso) this.iso = this.mintIso();
    const u: PartDoc['u'] = {};
    const snap = new Map<Counters, [number, number, number]>();
    for (const [uid, c] of book) {
      u[uid] = [c.up, c.down, c.conns, c.first, c.last, c.peak];
      snap.set(c, [c.up, c.down, c.conns]);
    }
    try {
      await sink.putPart(`${KV_KEYS.acctPrefix}${day}:${this.iso}`, { v: 1, day, at: now, u }, PART_TTL_S);
    } catch {
      return false;
    }
    for (const [c, [up, down, conns]] of snap) {
      c.fu = up;
      c.fd = down;
      c.fc = conns;
    }
    return true;
  }

  private take(now: number): void {
    this.readyAt = Math.max(this.readyAt, now) + this.flushMs;
  }

  /** Write what is due. Returns the number of part writes. */
  async maybeFlush(sink: UsageSink, now = Date.now()): Promise<number> {
    if (this.flushingSince && now - this.flushingSince < 60_000) return 0;
    this.flushingSince = now;
    try {
      const today = dayKey(now);
      let writes = 0;

      // Days before today: their final part, on the once-a-day rollover token.
      for (const day of [...this.days.keys()].sort()) {
        if (day >= today) continue;
        const book = this.days.get(day)!;
        if (!this.dirty(book)) {
          this.days.delete(day);
          continue;
        }
        if (this.rolloverDay === today) {
          if (now < this.readyAt) continue;
          this.take(now);
        }
        this.rolloverDay = today;
        writes++;
        if (await this.write(sink, day, book, now)) this.days.delete(day);
      }

      const book = this.days.get(today);
      if (book && this.dirty(book)) {
        // Early: no live sessions (likely to be evicted), at least part of a
        // token, 10 minutes since the last write and a megabyte unwritten.
        const early = this.live.size === 0 && now > this.readyAt - this.flushMs
          && now - this.lastFlush >= EARLY_FLUSH_AFTER_MS && this.unwrittenBytes(book) >= EARLY_FLUSH_BYTES;
        if (now >= this.readyAt || early) {
          this.take(now);
          writes++;
          if (await this.write(sink, today, book, now)) this.lastFlush = now;
        }
      }
      return writes;
    } finally {
      this.flushingSince = 0;
    }
  }
}

let isolateRegistry: UsageRegistry | null = null;

/** This isolate's registry, created on first use (never at module load). */
export function registry(): UsageRegistry {
  if (!isolateRegistry) isolateRegistry = new UsageRegistry();
  return isolateRegistry;
}

/** Tests only. */
export function resetRegistry(): void {
  isolateRegistry = null;
}

/** Pace a part write; with an execution context it runs after the response. */
export function maybeFlush(env: Env, ctx?: { waitUntil(p: Promise<unknown>): void }, now = Date.now()): Promise<number> {
  const p = registry().maybeFlush(kvSink(env), now).catch(() => 0);
  ctx?.waitUntil(p);
  return p;
}
