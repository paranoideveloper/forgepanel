/**
 * Admin password hashing.
 *
 * A stored hash names its own scheme, so the scheme can change without locking
 * anyone out:
 *
 *   pbkdf2-sha256$<iterations>$<base64url digest>   current
 *   <64 hex characters>                             legacy: one salted SHA-256
 *
 * A legacy hash still verifies, and `verifyPassword` says `rehash` so the login
 * that just proved the password can store the current form in its place. The
 * same flag fires when the stored iteration count is not today's, so changing
 * PBKDF2_ITERATIONS upgrades every operator on their next sign-in.
 *
 * The iteration count is set by the CPU limit, not by taste. A sign-in runs one
 * derivation inside the free plan's ~10 ms CPU budget per request. In local
 * workerd on a host without SHA extensions (the slow case) 10,000 rounds took
 * ~6 ms, 20,000 ~9 ms and 100,000 ~53 ms; Cloudflare's own servers hash several
 * times faster. 10,000 leaves headroom for the rest of the request; more would
 * make every sign-in a candidate for the CPU-limit error. Production workerd
 * also refuses PBKDF2 above 100,000 rounds, so a stored count above that is
 * treated as corrupt rather than attempted.
 */

import { b64RawURL } from './encoding';
import { timingSafeEqual } from './http';
import { sha256Hex } from './sha';

const TE = new TextEncoder();

export const PBKDF2_ITERATIONS = 10_000;
const MAX_ITERATIONS = 100_000;
const SCHEME = 'pbkdf2-sha256';

export interface PasswordCheck {
  ok: boolean;
  /** The password is right but stored in an older form: store a fresh hash. */
  rehash: boolean;
}

/** The original scheme. Only ever used to verify hashes written before PBKDF2. */
export function legacyPasswordHash(salt: string, password: string): string {
  return sha256Hex(`forgeedge:${salt}:${password}`);
}

async function pbkdf2(salt: string, password: string, iterations: number): Promise<string> {
  const key = await crypto.subtle.importKey('raw', TE.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: TE.encode(`forgeedge:${salt}`), iterations }, key, 256,
  );
  return b64RawURL(new Uint8Array(bits));
}

export async function hashPassword(salt: string, password: string): Promise<string> {
  return `${SCHEME}$${PBKDF2_ITERATIONS}$${await pbkdf2(salt, password, PBKDF2_ITERATIONS)}`;
}

export async function verifyPassword(salt: string, password: string, stored: string): Promise<PasswordCheck> {
  const no: PasswordCheck = { ok: false, rehash: false };
  // A password is never set shorter than 10 characters, so the empty string can
  // only be wrong; it also must not reach importKey on every anonymous POST.
  if (!stored || !password) return no;

  const parts = stored.split('$');
  if (parts.length === 3 && parts[0] === SCHEME) {
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS) return no;
    const ok = timingSafeEqual(await pbkdf2(salt, password, iterations), parts[2]);
    return { ok, rehash: ok && iterations !== PBKDF2_ITERATIONS };
  }

  const ok = timingSafeEqual(legacyPasswordHash(salt, password), stored);
  return { ok, rehash: ok };
}
