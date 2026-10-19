// The config store must never treat a FAILED read as a missing key. A read error
// that bootstraps defaults silently wipes the operator's backend settings and
// UUID (every user disconnected) and then burns the daily KV write quota.
import { afterEach, describe, expect, setSystemTime, test } from 'bun:test';
import {
  loadConfig, loadSecrets, saveConfig, KVReadError,
} from '../src/config/store';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { route } from '../src/router';

type Mode = 'ok' | 'throw' | 'corrupt';

function makeKV(seed: Record<string, unknown> = {}) {
  const store = new Map<string, string>();
  for (const [k, v] of Object.entries(seed)) store.set(k, JSON.stringify(v));
  const stats = { gets: 0, puts: 0, getsByKey: new Map<string, number>() };
  let mode: Mode = 'ok';
  const kv = {
    stats,
    setMode(m: Mode) { mode = m; },
    async get(key: string, opts?: { type?: string } | string) {
      stats.gets++;
      stats.getsByKey.set(key, (stats.getsByKey.get(key) ?? 0) + 1);
      if (mode === 'throw') throw new Error('KV GET failed: 429 Too Many Requests');
      const raw = mode === 'corrupt' ? '{not json' : store.get(key);
      if (raw === undefined) return null;
      const type = typeof opts === 'string' ? opts : opts?.type;
      return type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) { stats.puts++; store.set(key, value); },
    async delete(key: string) { store.delete(key); },
  };
  return kv;
}

function seededConfig(): EdgeConfig {
  const cfg = defaultConfig();
  cfg.vlessUUID = '11111111-2222-4333-8444-555555555555';
  cfg.trojanPassword = 'operator-trojan';
  cfg.wsPathSalt = 'salt-xyz';
  cfg.backend = { ...cfg.backend, enabled: true, url: 'wss://be.example/forgeedge', fallbackToEdge: false };
  return cfg;
}

const SECRETS = {
  securePath: 'abcdefghjkmnpqrs23456789', sessionKey: 'sess', feedPushToken: 'push',
  adminSalt: 'salt', adminHash: 'hash', createdAt: 'x', rotatedAt: 'x',
};

afterEach(() => setSystemTime());

describe('loadConfig — read errors are not "missing"', () => {
  test('a KV read error rejects and never writes a fresh config', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig() });
    kv.setMode('throw');
    await expect(loadConfig({ KV: kv } as never)).rejects.toBeInstanceOf(KVReadError);
    expect(kv.stats.puts).toBe(0);
  });

  test('corrupt JSON is an error, not a first boot', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig() });
    kv.setMode('corrupt');
    await expect(loadConfig({ KV: kv } as never)).rejects.toBeInstanceOf(KVReadError);
    expect(kv.stats.puts).toBe(0);
  });

  test('a genuinely missing config still bootstraps exactly once', async () => {
    const kv = makeKV();
    const cfg = await loadConfig({ KV: kv } as never);
    expect(cfg.vlessUUID).toMatch(/^[0-9a-f-]{36}$/);
    expect(kv.stats.puts).toBe(1);
  });
});

describe('loadConfig — isolate cache', () => {
  test('repeated loads within the TTL cost one KV read', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig() });
    const env = { KV: kv } as never;
    for (let i = 0; i < 25; i++) await loadConfig(env);
    expect(kv.stats.getsByKey.get(KV_KEYS.config)).toBe(1);
  });

  test('serves the last good copy when KV fails after the TTL', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig() });
    const env = { KV: kv } as never;
    setSystemTime(new Date('2026-10-01T00:00:00Z'));
    const first = await loadConfig(env);
    setSystemTime(new Date('2026-10-01T00:05:00Z')); // past the TTL
    kv.setMode('throw');
    const again = await loadConfig(env);
    expect(again.vlessUUID).toBe(first.vlessUUID);
    expect(again.backend.enabled).toBe(true);
    expect(kv.stats.puts).toBe(0);
  });

  test('fails closed when KV fails and the last good copy is too old', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig() });
    const env = { KV: kv } as never;
    setSystemTime(new Date('2026-10-01T00:00:00Z'));
    await loadConfig(env);
    setSystemTime(new Date('2026-10-01T06:00:00Z'));
    kv.setMode('throw');
    await expect(loadConfig(env)).rejects.toBeInstanceOf(KVReadError);
    expect(kv.stats.puts).toBe(0);
  });

  test('saveConfig writes through to the cache', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig() });
    const env = { KV: kv } as never;
    const cfg = await loadConfig(env);
    await saveConfig(env, { ...cfg, subTitle: 'changed' });
    const reads = kv.stats.getsByKey.get(KV_KEYS.config);
    expect((await loadConfig(env)).subTitle).toBe('changed');
    expect(kv.stats.getsByKey.get(KV_KEYS.config)).toBe(reads);
  });

  test('separate KV namespaces never share a cache', async () => {
    const a = makeKV({ [KV_KEYS.config]: { ...seededConfig(), subTitle: 'A' } });
    const b = makeKV({ [KV_KEYS.config]: { ...seededConfig(), subTitle: 'B' } });
    expect((await loadConfig({ KV: a } as never)).subTitle).toBe('A');
    expect((await loadConfig({ KV: b } as never)).subTitle).toBe('B');
  });
});

describe('route — the data path does not touch secrets', () => {
  test('a WebSocket upgrade never reads the secrets key', async () => {
    const kv = makeKV({ [KV_KEYS.config]: { ...seededConfig(), backend: { ...seededConfig().backend, enabled: false } }, [KV_KEYS.secrets]: SECRETS });
    const req = new Request('https://w.example/zz/whatever', { headers: { Upgrade: 'websocket' } });
    const res = await route(req, { KV: kv } as never);
    expect(res.status).toBe(404); // unknown kind → the plain decoy
    expect(kv.stats.getsByKey.get(KV_KEYS.secrets) ?? 0).toBe(0);
  });

  test('the control path still loads secrets', async () => {
    const kv = makeKV({ [KV_KEYS.config]: seededConfig(), [KV_KEYS.secrets]: SECRETS });
    const res = await route(new Request(`https://w.example/${SECRETS.securePath}/panel`), { KV: kv } as never);
    expect(res.status).toBe(200);
    expect(kv.stats.getsByKey.get(KV_KEYS.secrets)).toBe(1);
  });
});

describe('loadSecrets — never regenerate on errors or partial records', () => {
  test('a KV read error rejects and never mints new secrets', async () => {
    const kv = makeKV({ [KV_KEYS.secrets]: SECRETS });
    kv.setMode('throw');
    await expect(loadSecrets({ KV: kv } as never)).rejects.toBeInstanceOf(KVReadError);
    expect(kv.stats.puts).toBe(0);
  });

  test('a partial record is repaired field-by-field, keeping path, token and password', async () => {
    const { sessionKey: _drop, ...partial } = SECRETS;
    const kv = makeKV({ [KV_KEYS.secrets]: partial });
    const s = await loadSecrets({ KV: kv } as never);
    expect(s.securePath).toBe(SECRETS.securePath);
    expect(s.feedPushToken).toBe('push');
    expect(s.adminHash).toBe('hash');
    expect(s.sessionKey.length).toBeGreaterThan(10);
  });

  test('a missing record bootstraps from the deploy bindings', async () => {
    const kv = makeKV();
    const s = await loadSecrets({ KV: kv, SECURE_PATH: 'boundpath2345678', FEED_PUSH_TOKEN: 'bound-token' } as never);
    expect(s.securePath).toBe('boundpath2345678');
    expect(s.feedPushToken).toBe('bound-token');
  });
});
