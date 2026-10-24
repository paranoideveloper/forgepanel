/**
 * Config + secret persistence.
 *
 * KV holds everything. D1, when bound, receives a mirror of each write plus an
 * audit row — useful for "who changed what" and for a rollback, but never on the
 * read path, so a missing/broken D1 cannot take the Worker down.
 *
 * The COMPULSORY secure path is minted here on first boot. There is no mode in
 * which ForgeEdge serves a panel or a subscription from an unguessable-free URL:
 * `loadSecrets` cannot return a record without one.
 */

import type { Env } from '../env';
import {
  type EdgeConfig, type EdgeSecrets, KV_KEYS, CONFIG_VERSION, defaultConfig,
} from './schema';
import { b64RawURL } from '../common/encoding';
import { hashPassword } from '../common/password';

/** URL-safe random token of `bytes` entropy. 16 bytes ⇒ 22 chars. */
export function randomToken(bytes = 16): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return b64RawURL(b);
}

/**
 * The secure path. Lowercased alphanumerics only: it is typed by hand on phones,
 * pasted into clients that mangle case, and logged by intermediaries.
 */
export function randomSecurePath(len = 24): string {
  // 32 symbols: a-z minus l and o, digits 2-9. The ambiguous glyphs (l/1, o/0)
  // are gone because this string gets read off a screen and retyped on a phone.
  // 32 is a power of two, so `% length` over random bytes stays unbiased.
  const alphabet = 'abcdefghijkmnpqrstuvwxyz23456789';
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[b[i] % alphabet.length];
  return out;
}

/** A secure path set from outside (the SECURE_PATH pin, a restored backup) must match this. */
export function isValidSecurePath(s: string): boolean {
  return /^[a-z0-9-]{8,64}$/.test(s);
}

async function newSecrets(env: Env): Promise<EdgeSecrets> {
  const now = new Date().toISOString();
  const salt = randomToken(12);
  return {
    securePath: env.SECURE_PATH && isValidSecurePath(env.SECURE_PATH)
      ? env.SECURE_PATH
      : randomSecurePath(),
    sessionKey: randomToken(32),
    feedPushToken: env.FEED_PUSH_TOKEN || randomToken(24),
    adminSalt: salt,
    adminHash: env.ADMIN_PASSWORD ? await hashPassword(salt, env.ADMIN_PASSWORD) : '',
    createdAt: now,
    rotatedAt: now,
  };
}

async function kvGetJSON<T>(env: Env, key: string): Promise<T | null> {
  try {
    return await env.KV.get<T>(key, { type: 'json' });
  } catch {
    return null;
  }
}

/**
 * A read of config or secrets that could not be completed. Distinct from "the
 * key is missing": treating a failed read as a first boot used to overwrite the
 * operator's real config with defaults (new UUID, backend off — every user cut
 * off) and then spend the daily KV write quota re-doing it on every request.
 */
export class KVReadError extends Error {
  constructor(key: string, cause: unknown) {
    super(`KV read of ${key} failed: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = 'KVReadError';
  }
}

/** Strict read: `null` ONLY for a key that does not exist; anything else throws. */
async function kvGetStrict<T>(env: Env, key: string): Promise<T | null> {
  let raw: string | null;
  try {
    raw = await env.KV.get(key);
  } catch (e) {
    throw new KVReadError(key, e);
  }
  if (raw === null || raw === undefined) return null;
  try {
    return JSON.parse(raw) as T;
  } catch (e) {
    throw new KVReadError(key, e);
  }
}

// --- isolate cache ------------------------------------------------------------
//
// Every request used to pay two KV reads (config + secrets) before doing
// anything — on the data path that is one pair per proxied connection, which
// exhausts the free plan's 100k reads/day at ~50k connections and adds a KV
// round trip to every connect. KV itself is eventually consistent for ~60 s, so
// a 30 s in-isolate cache changes staleness by nothing. On a read error the last
// good copy is served for up to an hour; past that the store fails closed rather
// than invent defaults. Keyed by the KV binding so separate namespaces (and
// separate test cases) can never share an entry.

const FRESH_MS = 30_000;
const STALE_MS = 60 * 60_000;

interface Stamped<T> { value: T; at: number }
interface CacheEntry { cfg?: Stamped<EdgeConfig>; secrets?: Stamped<EdgeSecrets> }

const cache = new WeakMap<object, CacheEntry>();

function cacheFor(env: Env): CacheEntry {
  const key = env.KV as unknown as object;
  let entry = cache.get(key);
  if (!entry) {
    entry = {};
    cache.set(key, entry);
  }
  return entry;
}

const REQUIRED_SECRET_FIELDS = ['securePath', 'sessionKey', 'feedPushToken', 'adminSalt'] as const;

export async function loadSecrets(env: Env): Promise<EdgeSecrets> {
  const c = cacheFor(env);
  const now = Date.now();
  // Copies out of the cache: the first-run login mutates its record in place
  // before saving, and an unsaved mutation must never leak to other requests.
  if (c.secrets && now - c.secrets.at < FRESH_MS) return { ...c.secrets.value };

  let found: Partial<EdgeSecrets> | null;
  try {
    found = await kvGetStrict<Partial<EdgeSecrets>>(env, KV_KEYS.secrets);
  } catch (e) {
    if (c.secrets && now - c.secrets.at < STALE_MS) return { ...c.secrets.value };
    throw e;
  }

  if (!found) {
    const fresh = await newSecrets(env);
    await saveSecrets(env, fresh);
    // The operator has no other way to learn the path on a fresh deploy.
    console.log(`[forgeedge] bootstrapped. Panel: /${fresh.securePath}/panel`);
    return { ...fresh };
  }

  // A record missing a field is repaired field by field. Regenerating the whole
  // record would rotate the secure path (every link dead) and wipe the admin
  // password; only what is actually absent is minted.
  const missing = REQUIRED_SECRET_FIELDS.filter((k) => !found![k]);
  if (missing.length) {
    const fresh = await newSecrets(env);
    const repaired = { ...fresh, ...found } as EdgeSecrets;
    for (const k of missing) repaired[k] = fresh[k];
    await saveSecrets(env, repaired);
    return { ...repaired };
  }

  const secrets = found as EdgeSecrets;
  c.secrets = { value: secrets, at: now };
  return { ...secrets };
}

export async function saveSecrets(env: Env, s: EdgeSecrets): Promise<void> {
  await env.KV.put(KV_KEYS.secrets, JSON.stringify(s));
  cacheFor(env).secrets = { value: { ...s }, at: Date.now() };
}

/** Regenerate the secure path (and optionally the session key), invalidating every old URL. */
export async function rotateSecurePath(env: Env, alsoSessions = true): Promise<EdgeSecrets> {
  const s = await loadSecrets(env);
  s.securePath = randomSecurePath();
  if (alsoSessions) s.sessionKey = randomToken(32);
  s.rotatedAt = new Date().toISOString();
  await saveSecrets(env, s);
  return s;
}

/**
 * Fill in anything a stored config predates, so an upgrade never leaves a field
 * `undefined` in the middle of a renderer.
 */
export function migrateConfig(stored: Partial<EdgeConfig> | null): EdgeConfig {
  const base = defaultConfig();
  if (!stored) return base;
  const merged: EdgeConfig = {
    ...base,
    ...stored,
    routing: { ...base.routing, ...(stored.routing ?? {}) },
    warp: { ...base.warp, ...(stored.warp ?? {}) },
    fragment: { ...base.fragment, ...(stored.fragment ?? {}) },
    backend: { ...base.backend, ...(stored.backend ?? {}) },
    // Not for the missing-key case — the spread above already covers that. This
    // is for a PARTIAL object: the panel writes whole top-level keys verbatim
    // (internal/api/edge_config.go) from a JSON textarea, so `{"enabled":false}`
    // would otherwise leave every bound `undefined` in the hot path.
    limits: { ...base.limits, ...(stored.limits ?? {}) },
    accounts: { ...base.accounts, ...(stored.accounts ?? {}) },
    version: CONFIG_VERSION,
  };
  return merged;
}

export async function loadConfig(env: Env): Promise<EdgeConfig> {
  const c = cacheFor(env);
  const now = Date.now();
  if (c.cfg && now - c.cfg.at < FRESH_MS) return c.cfg.value;

  let stored: Partial<EdgeConfig> | null;
  try {
    stored = await kvGetStrict<Partial<EdgeConfig>>(env, KV_KEYS.config);
  } catch (e) {
    // Never bootstrap on a failed read: serve the last good copy, or fail closed.
    if (c.cfg && now - c.cfg.at < STALE_MS) return c.cfg.value;
    throw e;
  }
  const cfg = migrateConfig(stored);

  // Mint the client-facing identity on first boot so a fresh deploy already has
  // a working subscription without the operator touching anything.
  let dirty = !stored || stored.version !== CONFIG_VERSION;
  if (!cfg.vlessUUID) { cfg.vlessUUID = crypto.randomUUID(); dirty = true; }
  if (!cfg.trojanPassword) { cfg.trojanPassword = randomToken(18); dirty = true; }
  if (!cfg.wsPathSalt) { cfg.wsPathSalt = randomToken(12); dirty = true; }

  if (dirty) await saveConfig(env, cfg);
  c.cfg = { value: cfg, at: now };
  return cfg;
}

export async function saveConfig(env: Env, cfg: EdgeConfig, actor = 'system'): Promise<void> {
  cfg.version = CONFIG_VERSION;
  await env.KV.put(KV_KEYS.config, JSON.stringify(cfg));
  cacheFor(env).cfg = { value: cfg, at: Date.now() };
  await mirrorToD1(env, cfg, actor);
}

/** Optional D1 mirror + audit row. Failures are logged, never propagated. */
async function mirrorToD1(env: Env, cfg: EdgeConfig, actor: string): Promise<void> {
  if (!env.DB) return;
  try {
    await env.DB.exec(
      'CREATE TABLE IF NOT EXISTS forgeedge_config (id INTEGER PRIMARY KEY, updated_at TEXT, actor TEXT, payload TEXT)',
    );
    await env.DB.prepare(
      'INSERT INTO forgeedge_config (updated_at, actor, payload) VALUES (?, ?, ?)',
    ).bind(new Date().toISOString(), actor, JSON.stringify(cfg)).run();
  } catch (e) {
    console.log('[forgeedge] D1 mirror skipped:', e instanceof Error ? e.message : String(e));
  }
}

export async function getJSON<T>(env: Env, key: string): Promise<T | null> {
  return kvGetJSON<T>(env, key);
}

/** As getJSON, but a failed read throws instead of looking like a missing key. */
export async function getJSONStrict<T>(env: Env, key: string): Promise<T | null> {
  return kvGetStrict<T>(env, key);
}

export async function putJSON(env: Env, key: string, value: unknown): Promise<void> {
  await env.KV.put(key, JSON.stringify(value));
}
