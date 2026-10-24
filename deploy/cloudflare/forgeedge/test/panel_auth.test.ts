// First-run admin setup used to accept the FIRST anonymous POST: the secure path
// is inside every subscription URL, so anyone holding a user's link could claim
// the panel. The first password may now only be set with the deploy token.
import { beforeEach, describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig } from '../src/config/schema';
import {
  hashPassword, legacyPasswordHash, verifyPassword, PBKDF2_ITERATIONS,
} from '../src/common/password';
import { attemptAllowed, attemptFailed, attemptSucceeded, clientKey, resetThrottle } from '../src/panel/throttle';

const PATH = 'abcdefghjkmnpqrs23456789';
const TOKEN = 'deploy-push-token-0123456789';

function makeKV(seed: Record<string, unknown>) {
  const store = new Map<string, string>();
  for (const [k, v] of Object.entries(seed)) store.set(k, JSON.stringify(v));
  const kv = {
    store,
    puts: 0,
    failPuts: false,
    async get(key: string, opts?: { type?: string }) {
      const raw = store.get(key);
      if (raw === undefined) return null;
      return opts?.type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) {
      if (kv.failPuts) throw new Error('KV put() limit exceeded for the day.');
      kv.puts++;
      store.set(key, value);
    },
    async delete(key: string) { store.delete(key); },
  };
  return kv;
}

function freshEnv(adminHash = '') {
  const cfg = { ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't', wsPathSalt: 's' };
  const secrets = {
    securePath: PATH, sessionKey: 'session-key-1', feedPushToken: TOKEN,
    adminSalt: 'salt', adminHash, createdAt: 'x', rotatedAt: 'x',
  };
  const kv = makeKV({ [KV_KEYS.config]: cfg, [KV_KEYS.secrets]: secrets });
  return { env: { KV: kv } as never, kv };
}

const storedSecrets = (kv: ReturnType<typeof makeKV>) => JSON.parse(kv.store.get(KV_KEYS.secrets)!);

function login(password: string, bearer?: string, ip?: string): Request {
  return new Request(`https://w.example/${PATH}/api/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
      ...(ip ? { 'CF-Connecting-IP': ip } : {}),
    },
    body: JSON.stringify({ password }),
  });
}

const cookieOf = (res: Response) => (res.headers.get('Set-Cookie') ?? '').split(';')[0];
const configWith = (cookie: string) =>
  new Request(`https://w.example/${PATH}/api/config`, { headers: { Cookie: cookie } });

beforeEach(() => resetThrottle());

describe('first-run admin setup', () => {
  test('is refused without the deploy token, and nothing is stored', async () => {
    const { env, kv } = freshEnv();
    const res = await route(login('attacker-password-123'), env);
    expect(res.status).toBe(401);
    expect(storedSecrets(kv).adminHash).toBe('');
  });

  test('is refused with a wrong token', async () => {
    const { env, kv } = freshEnv();
    const res = await route(login('attacker-password-123', 'not-the-token'), env);
    expect(res.status).toBe(401);
    expect(storedSecrets(kv).adminHash).toBe('');
  });

  test('succeeds with the deploy token', async () => {
    const { env, kv } = freshEnv();
    const res = await route(login('owner-password-123', TOKEN), env);
    expect(res.status).toBe(200);
    expect(storedSecrets(kv).adminHash).not.toBe('');
  });
});

describe('PUT api/password', () => {
  const put = (password: string, auth: Record<string, string>) => new Request(`https://w.example/${PATH}/api/password`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json', ...auth }, body: JSON.stringify({ password }),
  });

  test('is refused without authentication', async () => {
    const { env, kv } = freshEnv();
    const res = await route(put('new-password-123', {}), env);
    expect(res.status).toBe(401);
    expect(storedSecrets(kv).adminHash).toBe('');
  });

  test('rejects a short password', async () => {
    const { env } = freshEnv();
    const res = await route(put('short', { Authorization: `Bearer ${TOKEN}` }), env);
    expect(res.status).toBe(400);
  });

  test('sets the password with the deploy token, and it then signs in', async () => {
    const { env } = freshEnv();
    const res = await route(put('chosen-by-user-123', { Authorization: `Bearer ${TOKEN}` }), env);
    expect(res.status).toBe(200);
    const signin = await route(login('chosen-by-user-123'), env);
    expect(signin.status).toBe(200);
  });

  test('a password change signs out every existing session', async () => {
    const { env } = freshEnv();
    await route(put('first-password-123', { Authorization: `Bearer ${TOKEN}` }), env);
    const signin = await route(login('first-password-123'), env);
    const cookie = (signin.headers.get('Set-Cookie') ?? '').split(';')[0];
    const cfgReq = () => new Request(`https://w.example/${PATH}/api/config`, { headers: { Cookie: cookie } });
    expect((await route(cfgReq(), env)).status).toBe(200);
    await route(put('second-password-123', { Authorization: `Bearer ${TOKEN}` }), env);
    expect((await route(cfgReq(), env)).status).toBe(401);
  });
});

describe('password hashing (PBKDF2, with the salted SHA-256 it replaced)', () => {
  test('a new hash is PBKDF2, names its scheme and count, and verifies', async () => {
    const h = await hashPassword('salt', 'owner-password-123');
    expect(h.startsWith(`pbkdf2-sha256$${PBKDF2_ITERATIONS}$`)).toBe(true);
    expect(await verifyPassword('salt', 'owner-password-123', h)).toEqual({ ok: true, rehash: false });
    expect((await verifyPassword('salt', 'owner-password-124', h)).ok).toBe(false);
    expect((await verifyPassword('other-salt', 'owner-password-123', h)).ok).toBe(false);
  });

  test('a legacy hash still verifies, and asks to be rehashed', async () => {
    const legacy = legacyPasswordHash('salt', 'owner-password-123');
    expect(legacy).toMatch(/^[0-9a-f]{64}$/);
    expect(await verifyPassword('salt', 'owner-password-123', legacy)).toEqual({ ok: true, rehash: true });
    expect(await verifyPassword('salt', 'wrong-password-123', legacy)).toEqual({ ok: false, rehash: false });
  });

  test('a stored iteration count that is not today\'s verifies and asks to be rehashed', async () => {
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('owner-password-123'), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode('forgeedge:salt'), iterations: 1000 }, key, 256);
    const b64 = Buffer.from(bits).toString('base64url');
    expect(await verifyPassword('salt', 'owner-password-123', `pbkdf2-sha256$1000$${b64}`)).toEqual({ ok: true, rehash: true });
  });

  test('a corrupt or out-of-range stored hash never verifies', async () => {
    const good = await hashPassword('salt', 'owner-password-123');
    const digest = good.split('$')[2];
    for (const stored of [
      `pbkdf2-sha256$0$${digest}`, `pbkdf2-sha256$100001$${digest}`, `pbkdf2-sha256$ten$${digest}`,
      `pbkdf2-sha256$${PBKDF2_ITERATIONS}`, `pbkdf2-sha512$${PBKDF2_ITERATIONS}$${digest}`, 'not-a-hash', '',
    ]) {
      expect((await verifyPassword('salt', 'owner-password-123', stored)).ok, stored).toBe(false);
    }
  });

  test('first-run setup stores a PBKDF2 hash', async () => {
    const { env, kv } = freshEnv();
    expect((await route(login('owner-password-123', TOKEN), env)).status).toBe(200);
    expect(storedSecrets(kv).adminHash.startsWith('pbkdf2-sha256$')).toBe(true);
  });

  test('signing in with a legacy hash upgrades it in place and signs nobody out', async () => {
    const { env, kv } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    const before = storedSecrets(kv);
    const first = await route(login('owner-password-123'), env);
    expect(first.status).toBe(200);
    const after = storedSecrets(kv);
    expect(after.adminHash.startsWith('pbkdf2-sha256$')).toBe(true);
    expect(after.adminSalt).not.toBe(before.adminSalt);
    expect(after.sessionKey).toBe(before.sessionKey);
    // The cookie issued during the upgrade keeps working, and so does the password.
    expect((await route(configWith(cookieOf(first)), env)).status).toBe(200);
    const puts = kv.puts;
    expect((await route(login('owner-password-123'), env)).status).toBe(200);
    expect(kv.puts).toBe(puts); // already current: nothing more to write
  });

  test('a failed upgrade write does not fail the sign-in', async () => {
    const { env, kv } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    kv.failPuts = true;
    const res = await route(login('owner-password-123'), env);
    expect(res.status).toBe(200);
    expect(storedSecrets(kv).adminHash).toBe(legacyPasswordHash('salt', 'owner-password-123'));
  });
});

describe('sign-in throttle', () => {
  test('five misses are free, then each one locks the client out twice as long', () => {
    const ip = '192.0.2.10';
    let now = 1_000_000;
    for (let i = 0; i < 4; i++) {
      attemptFailed('password', ip, now);
      expect(attemptAllowed('password', ip, now).ok).toBe(true);
    }
    attemptFailed('password', ip, now); // 5th
    expect(attemptAllowed('password', ip, now)).toEqual({ ok: false, retryAfter: 1 });
    now += 1000;
    expect(attemptAllowed('password', ip, now).ok).toBe(true);
    attemptFailed('password', ip, now); // 6th → 2 s
    expect(attemptAllowed('password', ip, now)).toEqual({ ok: false, retryAfter: 2 });
    now += 2000;
    attemptFailed('password', ip, now); // 7th → 4 s
    expect(attemptAllowed('password', ip, now)).toEqual({ ok: false, retryAfter: 4 });
    for (let i = 0; i < 30; i++) attemptFailed('password', ip, now);
    expect(attemptAllowed('password', ip, now)).toEqual({ ok: false, retryAfter: 15 * 60 }); // capped
  });

  test('a success clears the record; surfaces and clients are counted apart', () => {
    const now = 1_000_000;
    for (let i = 0; i < 5; i++) attemptFailed('password', '192.0.2.10', now);
    expect(attemptAllowed('password', '192.0.2.10', now).ok).toBe(false);
    expect(attemptAllowed('token', '192.0.2.10', now).ok).toBe(true);
    expect(attemptAllowed('password', '192.0.2.11', now).ok).toBe(true);
    attemptSucceeded('password', '192.0.2.10');
    expect(attemptAllowed('password', '192.0.2.10', now).ok).toBe(true);
  });

  test('IPv6 clients share one budget per /64; a missing client IP is not throttled', () => {
    expect(clientKey('2001:db8:1:2:aaaa::1')).toBe('2001:db8:1:2::/64');
    expect(clientKey('2001:0db8:0001:0002:0:0:0:9')).toBe('2001:db8:1:2::/64');
    expect(clientKey('2001:db8::1')).toBe('2001:db8:0:0::/64');
    expect(clientKey('::ffff:192.0.2.7')).toBe('192.0.2.7');
    const now = 1_000_000;
    for (let i = 0; i < 5; i++) attemptFailed('password', `2001:db8:1:2::${i + 1}`, now);
    expect(attemptAllowed('password', '2001:db8:1:2:ffff::9', now).ok).toBe(false);
    expect(attemptAllowed('password', '2001:db8:1:3::1', now).ok).toBe(true);
    for (let i = 0; i < 10; i++) attemptFailed('password', '', now);
    expect(attemptAllowed('password', '', now).ok).toBe(true);
  });

  test('a locked client is refused before the password is checked — even the right one', async () => {
    const { env } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    for (let i = 0; i < 5; i++) {
      expect((await route(login('guess-password-' + i, undefined, '192.0.2.10'), env)).status).toBe(401);
    }
    const locked = await route(login('owner-password-123', undefined, '192.0.2.10'), env);
    expect(locked.status).toBe(429);
    expect(locked.headers.get('Retry-After')).toBe('1');
    expect(locked.headers.get('Set-Cookie')).toBeNull();
    // Another client is unaffected.
    expect((await route(login('owner-password-123', undefined, '192.0.2.11'), env)).status).toBe(200);
  });
});

describe('logout', () => {
  const logout = (cookie?: string, method = 'POST') => new Request(`https://w.example/${PATH}/api/logout`, {
    method, headers: cookie ? { Cookie: cookie } : {},
  });

  test('ends the session on the server, not just in the browser', async () => {
    const { env, kv } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    const cookie = cookieOf(await route(login('owner-password-123'), env));
    expect((await route(configWith(cookie), env)).status).toBe(200);
    const keyBefore = storedSecrets(kv).sessionKey;

    const res = await route(logout(cookie), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('Set-Cookie')).toContain('Max-Age=0');
    expect(storedSecrets(kv).sessionKey).not.toBe(keyBefore);
    // A copy of the old cookie no longer opens anything.
    expect((await route(configWith(cookie), env)).status).toBe(401);
  });

  test('an anonymous logout clears the cookie but writes nothing', async () => {
    const { env, kv } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    await route(login('owner-password-123'), env); // settle the hash upgrade write
    const puts = kv.puts;
    const keyBefore = storedSecrets(kv).sessionKey;
    const res = await route(logout(), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('Set-Cookie')).toContain('Max-Age=0');
    expect(kv.puts).toBe(puts);
    expect(storedSecrets(kv).sessionKey).toBe(keyBefore);
  });

  test('is POST only', async () => {
    const { env } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    expect((await route(logout(undefined, 'GET'), env)).status).toBe(405);
  });
});

describe('changing the password from a session', () => {
  test('keeps this browser signed in under the new key and signs out the rest', async () => {
    const { env } = freshEnv(legacyPasswordHash('salt', 'owner-password-123'));
    const mine = cookieOf(await route(login('owner-password-123'), env));
    const other = cookieOf(await route(login('owner-password-123'), env));
    const res = await route(new Request(`https://w.example/${PATH}/api/password`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', Cookie: mine },
      body: JSON.stringify({ password: 'brand-new-password-1' }),
    }), env);
    expect(res.status).toBe(200);
    const fresh = cookieOf(res);
    expect(fresh).not.toBe(mine);
    expect((await route(configWith(fresh), env)).status).toBe(200);
    expect((await route(configWith(mine), env)).status).toBe(401);
    expect((await route(configWith(other), env)).status).toBe(401);
    expect((await route(login('owner-password-123'), env)).status).toBe(401);
    expect((await route(login('brand-new-password-1'), env)).status).toBe(200);
  });

  test('rejects a password longer than 256 characters', async () => {
    const { env } = freshEnv();
    const res = await route(new Request(`https://w.example/${PATH}/api/password`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({ password: 'x'.repeat(257) }),
    }), env);
    expect(res.status).toBe(400);
  });
});

describe('feed push throttle', () => {
  const push = (bearer: string, ip: string) => new Request(`https://w.example/${PATH}/feed`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearer}`, 'CF-Connecting-IP': ip },
    body: JSON.stringify({ version: 1, generated_at: 'x', users: [{ id: 'u1', sub_token: 'tok-1', nodes: [] }] }),
  });

  test('wrong push tokens lock the IP out, before the token is checked', async () => {
    const { env, kv } = freshEnv();
    for (let i = 0; i < 5; i++) expect((await route(push('guess-' + i, '192.0.2.70'), env)).status).toBe(401);
    const locked = await route(push(TOKEN, '192.0.2.70'), env);
    expect(locked.status).toBe(429);
    expect(locked.headers.get('Retry-After')).toBe('1');
    expect(kv.store.has(KV_KEYS.feed)).toBe(false);
    // Its own surface: the panel login from that IP is untouched, and the real
    // panel host pushing from elsewhere is accepted.
    expect((await route(login('owner-password-123', TOKEN, '192.0.2.70'), env)).status).toBe(200);
    expect((await route(push(TOKEN, '192.0.2.71'), env)).status).toBe(200);
    expect(kv.store.has(KV_KEYS.feed)).toBe(true);
  });
});
