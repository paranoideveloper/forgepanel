/**
 * Which stored clean IPs one subscription fetch advertises.
 *
 * Every address becomes ports × protocols entries, so a store refreshed from a
 * few sources plus the random Cloudflare IPs turns into a subscription of
 * hundreds of entries, which a phone takes minutes to ping or hangs on. With
 * `cleanIPPerSub` set, a fetch carries the manual IPs (always, and first) and at
 * most that many clean IPs in all, the rest taken from the store:
 *
 *   daily  drawn with the subscriber's token and the UTC date as the seed: the
 *          same set all day, so the config a user picked survives the client's
 *          auto-update, and a different set per subscriber and per day, so a
 *          family spreads over the pool and a blocked set is gone tomorrow.
 *   fetch  a fresh CSPRNG draw on every fetch: the widest coverage, at the cost
 *          of the list changing under the user on each update.
 *   off    the first ones in store order: no rotation.
 *
 * At 0, the default, the whole store is served exactly as before.
 */

import type { EdgeConfig } from '../config/schema';
import { sha256Bytes } from '../common/sha';

/** A source of uniform 32-bit unsigned integers. */
export type Uint32Source = () => number;

/** crypto.getRandomValues, buffered. Made per call: a Worker may not draw random values at global scope. */
export function cryptoSource(): Uint32Source {
  const buf = new Uint32Array(64);
  let i = buf.length;
  return () => {
    if (i === buf.length) {
      crypto.getRandomValues(buf);
      i = 0;
    }
    return buf[i++];
  };
}

const TE = new TextEncoder();

/** SHA-256 in counter mode over `seed`: one seed, one stream. */
export function seededSource(seed: string): Uint32Source {
  let block: Uint8Array = new Uint8Array(0);
  let counter = 0;
  let i = 0;
  return () => {
    if (i + 4 > block.length) {
      block = sha256Bytes(TE.encode(`${seed}#${counter++}`));
      i = 0;
    }
    const v = ((block[i] << 24) | (block[i + 1] << 16) | (block[i + 2] << 8) | block[i + 3]) >>> 0;
    i += 4;
    return v;
  };
}

/**
 * A uniform integer in [0, k). Values past the last whole multiple of k are
 * drawn again: `r % k` alone favours the low results whenever k does not
 * divide 2^32.
 */
export function uniformBelow(k: number, next: Uint32Source): number {
  const limit = Math.floor(0x1_0000_0000 / k) * k;
  for (;;) {
    const r = next();
    if (r < limit) return r % k;
  }
}

/** `n` items without replacement, in random order: a partial Fisher-Yates shuffle. */
export function sampleN<T>(items: readonly T[], n: number, next: Uint32Source): T[] {
  const a = items.slice();
  const take = Math.min(Math.max(0, n), a.length);
  for (let i = 0; i < take; i++) {
    const j = i + uniformBelow(a.length - i, next);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a.slice(0, take);
}

/**
 * The stored entries a fetch advertises after the manual ones. `subject` keys
 * the daily draw: the subscriber's token, empty for the shared link.
 */
export function storeEntriesFor(
  cfg: Pick<EdgeConfig, 'cleanIPs' | 'cleanIPPerSub' | 'cleanIPRotate'>,
  entries: readonly string[],
  subject: string,
  now = new Date(),
): string[] {
  const cap = cfg.cleanIPPerSub ?? 0;
  if (!(cap > 0)) return [...entries];
  // A manual IP is served anyway; drawing it again would waste a slot.
  const manual = new Set(cfg.cleanIPs);
  const pool = entries.filter((e) => !manual.has(e));
  const room = Math.max(0, cap - manual.size);
  switch (cfg.cleanIPRotate) {
    case 'off':
      return pool.slice(0, room);
    case 'fetch':
      return sampleN(pool, room, cryptoSource());
    default:
      return sampleN(pool, room, seededSource(`${subject}|${now.toISOString().slice(0, 10)}`));
  }
}
