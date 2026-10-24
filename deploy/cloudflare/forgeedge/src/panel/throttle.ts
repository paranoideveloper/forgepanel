/**
 * Sign-in attempt throttle — a per-IP brake on guessing panel credentials.
 *
 * Same scope as `protocols/limits.ts`, for the same reasons: the table is a
 * module global, so it is per-isolate and advisory. An attacker who lands in
 * several isolates gets a budget in each. It still turns an unlimited online
 * guessing rate into a handful of attempts per hour, and it costs no KV at all —
 * writing each attempt would let a brute-force run spend the free plan's 1,000
 * writes a day in minutes.
 *
 * Each surface is counted apart: the admin password (`/login`), the deploy
 * token as a bearer on `/api/…` (what the forgot-password form sends), and the
 * same token on the machine feed push (`/<securePath>/feed`). An operator who
 * mistypes the password into a lockout can still recover with the token
 * straight away, and a guessing run on one surface never blocks the others.
 *
 * Backoff: the first FREE_FAILURES misses cost nothing; each later one locks the
 * client out twice as long as the one before, from BASE_LOCK_MS up to
 * MAX_LOCK_MS. A success clears the record. While locked, an attempt is refused
 * BEFORE the credential is checked — otherwise a lockout would only change the
 * error code, not the guessing rate.
 *
 * IPv6 clients are keyed by their /64: a single subscriber line holds a whole
 * /64, so per-address keys would hand an attacker 2^64 fresh budgets.
 */

export type Surface = 'password' | 'token' | 'feed';

export type Verdict = { ok: true } | { ok: false; retryAfter: number };

const FREE_FAILURES = 5;
const BASE_LOCK_MS = 1000;
const MAX_LOCK_MS = 15 * 60_000;
/** A record idle this long is forgotten, and its failure count with it. */
const ENTRY_TTL_MS = 60 * 60_000;
const SWEEP_EVERY_MS = 60_000;
/** Ceiling on tracked clients, so a wide attack cannot exhaust isolate memory. */
const MAX_ENTRIES = 10_000;

interface Entry { failures: number; lockedUntil: number; lastSeen: number }

const entries = new Map<string, Entry>();
let lastSweep = 0;

/** `2001:db8:1:2:…` → `2001:db8:1:2::/64`; IPv4 is returned as is. */
export function clientKey(ip: string): string {
  if (!ip.includes(':')) return ip;
  // IPv4-mapped (`::ffff:192.0.2.1`) is an IPv4 client; its /64 is everyone's.
  if (ip.includes('.')) return ip.slice(ip.lastIndexOf(':') + 1);
  const lower = ip.toLowerCase();
  const [head, tail] = lower.split('::', 2);
  const left = head ? head.split(':') : [];
  let groups = left;
  if (tail !== undefined) {
    const right = tail ? tail.split(':') : [];
    groups = [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  }
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

function sweep(now: number): void {
  if (now - lastSweep < SWEEP_EVERY_MS) return;
  lastSweep = now;
  for (const [k, e] of entries) {
    if (e.lockedUntil <= now && now - e.lastSeen >= ENTRY_TTL_MS) entries.delete(k);
  }
}

/**
 * May this client try a credential now?
 *
 * An absent CF-Connecting-IP (local dev, a service binding) is not throttled,
 * as in `limits.ts`: Cloudflare sets the header on every request from the
 * internet, so only callers that never crossed the edge lack it.
 */
export function attemptAllowed(surface: Surface, ip: string, now: number = Date.now()): Verdict {
  if (!ip) return { ok: true };
  const e = entries.get(`${surface}|${clientKey(ip)}`);
  if (!e || e.lockedUntil <= now) return { ok: true };
  return { ok: false, retryAfter: Math.ceil((e.lockedUntil - now) / 1000) };
}

export function attemptFailed(surface: Surface, ip: string, now: number = Date.now()): void {
  if (!ip) return;
  sweep(now);
  const key = `${surface}|${clientKey(ip)}`;
  let e = entries.get(key);
  if (!e) {
    // The oldest record goes first. Dropping it only hands that client a fresh
    // budget, which is cheaper than letting the table grow without bound.
    if (entries.size >= MAX_ENTRIES) {
      const oldest = entries.keys().next();
      if (!oldest.done) entries.delete(oldest.value);
    }
    e = { failures: 0, lockedUntil: 0, lastSeen: now };
    entries.set(key, e);
  }
  e.failures += 1;
  e.lastSeen = now;
  if (e.failures >= FREE_FAILURES) {
    e.lockedUntil = now + Math.min(MAX_LOCK_MS, BASE_LOCK_MS * 2 ** (e.failures - FREE_FAILURES));
  }
}

export function attemptSucceeded(surface: Surface, ip: string): void {
  if (ip) entries.delete(`${surface}|${clientKey(ip)}`);
}

/** Test seam, mirroring `resetLimiter` in protocols/limits.ts. */
export function resetThrottle(): void {
  entries.clear();
  lastSweep = 0;
}
