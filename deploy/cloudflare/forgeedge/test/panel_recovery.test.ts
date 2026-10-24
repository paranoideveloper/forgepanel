// Forgot-password: a new admin password set with the deploy token (the feed
// push token the bot already holds) through the bearer-authenticated
// PUT api/password. The panel never asks for a Cloudflare API token to do it,
// and token guesses go through the same per-IP throttle as password guesses.
import { beforeEach, describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { panelHTML } from '../src/panel/ui';
import { KV_KEYS, defaultConfig } from '../src/config/schema';
import { legacyPasswordHash } from '../src/common/password';
import { resetThrottle } from '../src/panel/throttle';

const PATH = 'abcdefghjkmnpqrs23456789';
const TOKEN = 'deploy-push-token-0123456789';
const OLD = 'old-password-123';

function makeKV(seed: Record<string, unknown>) {
  const store = new Map<string, string>();
  for (const [k, v] of Object.entries(seed)) store.set(k, JSON.stringify(v));
  return {
    store,
    async get(key: string, opts?: { type?: string }) {
      const raw = store.get(key);
      if (raw === undefined) return null;
      return opts?.type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) { store.set(key, value); },
    async delete(key: string) { store.delete(key); },
  };
}

function freshEnv() {
  const cfg = { ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't', wsPathSalt: 's' };
  const secrets = {
    securePath: PATH, sessionKey: 'session-key-1', feedPushToken: TOKEN,
    adminSalt: 'salt', adminHash: legacyPasswordHash('salt', OLD), createdAt: 'x', rotatedAt: 'x',
  };
  return { KV: makeKV({ [KV_KEYS.config]: cfg, [KV_KEYS.secrets]: secrets }) } as never;
}

interface Init { method?: string; body?: string; headers?: Record<string, string>; ip?: string }
const api = (route_: string, init: Init = {}) => new Request(`https://w.example/${PATH}/api/${route_}`, {
  method: init.method, body: init.body,
  headers: { ...init.headers, ...(init.ip ? { 'CF-Connecting-IP': init.ip } : {}) },
});
const login = (password: string, ip?: string) => api('login', {
  method: 'POST', ip, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }),
});
// Exactly what the login page's forgot-password form sends.
const recover = (token: string, password: string, ip?: string) => api('password', {
  method: 'PUT', ip,
  headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
  body: JSON.stringify({ password }),
});
const config = (cookie: string, extra: Record<string, string> = {}, ip?: string) =>
  api('config', { ip, headers: { Cookie: cookie, ...extra } });
const cookieOf = (res: Response) => (res.headers.get('Set-Cookie') ?? '').split(';')[0];

beforeEach(() => resetThrottle());

describe('forgot password with the deploy token', () => {
  test('sets the new password, signs in this browser, and signs out every other session', async () => {
    const env = freshEnv();
    const stolen = cookieOf(await route(login(OLD), env));
    expect((await route(config(stolen), env)).status).toBe(200);

    const res = await route(recover(TOKEN, 'recovered-password-1'), env);
    expect(res.status).toBe(200);
    // The answer carries a session, so the form needs no second sign-in.
    expect((await route(config(cookieOf(res)), env)).status).toBe(200);
    expect((await route(config(stolen), env)).status).toBe(401);
    expect((await route(login(OLD), env)).status).toBe(401);
    expect((await route(login('recovered-password-1'), env)).status).toBe(200);
  });

  test('a wrong token is refused and changes nothing', async () => {
    const env = freshEnv();
    const res = await route(recover('not-the-deploy-token', 'attacker-password-1'), env);
    expect(res.status).toBe(401);
    expect(res.headers.get('Set-Cookie')).toBeNull();
    expect((await route(login(OLD), env)).status).toBe(200);
    expect((await route(login('attacker-password-1'), env)).status).toBe(401);
  });

  test('token guesses are throttled per IP, and a locked IP is refused even the right token', async () => {
    const env = freshEnv();
    for (let i = 0; i < 5; i++) {
      expect((await route(recover('guess-' + i, 'attacker-password-1', '192.0.2.20'), env)).status).toBe(401);
    }
    const locked = await route(recover(TOKEN, 'owner-password-12', '192.0.2.20'), env);
    expect(locked.status).toBe(429);
    expect(Number(locked.headers.get('Retry-After'))).toBeGreaterThan(0);
    expect((await route(login(OLD), env)).status).toBe(200); // unchanged
    // The owner on another connection recovers normally.
    expect((await route(recover(TOKEN, 'owner-password-12', '192.0.2.21'), env)).status).toBe(200);
  });

  test('a password lockout does not block recovery, and recovery lifts it', async () => {
    const env = freshEnv();
    const ip = '192.0.2.30';
    for (let i = 0; i < 5; i++) await route(login('mistyped-' + i, ip), env);
    expect((await route(login(OLD, ip), env)).status).toBe(429);
    expect((await route(recover(TOKEN, 'remembered-now-1', ip), env)).status).toBe(200);
    expect((await route(login('remembered-now-1', ip), env)).status).toBe(200);
  });

  test('a caller with a session is never throttled for a stale bearer beside it', async () => {
    const env = freshEnv();
    const cookie = cookieOf(await route(login(OLD), env));
    for (let i = 0; i < 8; i++) {
      const res = await route(config(cookie, { Authorization: 'Bearer stale-token' }, '192.0.2.40'), env);
      expect(res.status).toBe(200);
    }
  });
});

describe('forgot-password UI', () => {
  const loginSection = (html: string) => html.slice(html.indexOf('<section class="login"'), html.indexOf('</section>'));

  test('the login page offers recovery with the deploy token once a password exists', () => {
    const html = panelHTML(PATH, false);
    const section = loginSection(html);
    expect(section).toContain('id="forgot"');
    expect(section).toContain('id="recover" hidden');
    expect(section).toContain('id="rtok"');
    expect(section).toContain('توکن استقرار');
    // The form posts to the bearer-authenticated password route.
    expect(html).toContain("api('/password'");
    expect(html).toContain("Authorization: 'Bearer ' + tok");
  });

  test('it never asks for a Cloudflare API token', () => {
    const section = loginSection(panelHTML(PATH, false));
    expect(section).not.toMatch(/cloudflare|api token|CF_API/i);
  });

  test('first run keeps its own token form and shows no recovery link', () => {
    const section = loginSection(panelHTML(PATH, true));
    expect(section).toContain('id="tok"');
    expect(section).not.toContain('id="forgot"');
  });
});
