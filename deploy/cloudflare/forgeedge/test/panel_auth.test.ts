// First-run admin setup used to accept the FIRST anonymous POST: the secure path
// is inside every subscription URL, so anyone holding a user's link could claim
// the panel. The first password may now only be set with the deploy token.
import { describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig } from '../src/config/schema';

const PATH = 'abcdefghjkmnpqrs23456789';
const TOKEN = 'deploy-push-token-0123456789';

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

function login(password: string, bearer?: string): Request {
  return new Request(`https://w.example/${PATH}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}) },
    body: JSON.stringify({ password }),
  });
}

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
