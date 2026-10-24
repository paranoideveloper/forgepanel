// A fake KV namespace for the accounts tests: get/put/list/delete with
// prefixes and cursors, metadata, expirationTtl against a controllable clock,
// per-operation counters, and injected failures. KV operation budgets are
// asserted from these counters, not estimated.
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { migrateConfig } from '../src/config/store';
import { legacyPasswordHash } from '../src/common/password';

interface Entry {
  value: string;
  metadata?: unknown;
  /** Epoch ms; absent = never expires. */
  expires?: number;
}

export class FakeKV {
  readonly store = new Map<string, Entry>();
  readonly ops = { get: 0, put: 0, list: 0, delete: 0 };
  /** Reads per key, for "this key was never read" assertions. */
  readonly gets = new Map<string, number>();
  readonly puts = new Map<string, number>();
  failGet: (key: string) => boolean = () => false;
  failPut: (key: string) => boolean = () => false;
  /** Keys per list page; KV's real page is 1,000. */
  pageSize = 1000;

  constructor(seed: Record<string, unknown> = {}, public clock: () => number = () => Date.now()) {
    for (const [k, v] of Object.entries(seed)) this.store.set(k, { value: JSON.stringify(v) });
  }

  private alive(key: string): Entry | undefined {
    const e = this.store.get(key);
    if (e?.expires !== undefined && this.clock() >= e.expires) {
      this.store.delete(key);
      return undefined;
    }
    return e;
  }

  async get(key: string, opts?: { type?: string } | string): Promise<unknown> {
    this.ops.get++;
    this.gets.set(key, (this.gets.get(key) ?? 0) + 1);
    if (this.failGet(key)) throw new Error(`KV GET ${key} failed`);
    const e = this.alive(key);
    if (!e) return null;
    const type = typeof opts === 'string' ? opts : opts?.type;
    return type === 'json' ? JSON.parse(e.value) : e.value;
  }

  async put(key: string, value: string, opts?: { expirationTtl?: number; metadata?: unknown }): Promise<void> {
    this.ops.put++;
    if (this.failPut(key)) throw new Error('KV put() limit exceeded for the day.');
    this.puts.set(key, (this.puts.get(key) ?? 0) + 1);
    this.store.set(key, {
      value,
      metadata: opts?.metadata,
      expires: opts?.expirationTtl ? this.clock() + opts.expirationTtl * 1000 : undefined,
    });
  }

  async list(opts: { prefix?: string; cursor?: string; limit?: number } = {}) {
    this.ops.list++;
    const names = [...this.store.keys()].filter((k) => k.startsWith(opts.prefix ?? '') && this.alive(k)).sort();
    const start = opts.cursor ? Number(opts.cursor) : 0;
    const size = Math.min(opts.limit ?? 1000, this.pageSize);
    const page = names.slice(start, start + size);
    const done = start + size >= names.length;
    return {
      keys: page.map((name) => ({ name, metadata: this.store.get(name)?.metadata })),
      list_complete: done,
      cursor: done ? undefined : String(start + size),
    };
  }

  async delete(key: string): Promise<void> {
    this.ops.delete++;
    this.store.delete(key);
  }

  json<T = any>(key: string): T | undefined {
    const e = this.store.get(key);
    return e ? JSON.parse(e.value) : undefined;
  }

  resetOps(): void {
    this.ops.get = this.ops.put = this.ops.list = this.ops.delete = 0;
    this.gets.clear();
    this.puts.clear();
  }

  /** Every stored value and its metadata, as text: for "this never reached KV" greps. */
  dump(): string {
    return [...this.store.entries()].map(([k, e]) => `${k} ${e.value} ${JSON.stringify(e.metadata ?? null)}`).join('\n');
  }
}

export function envOf(kv: FakeKV, extra: Record<string, unknown> = {}): never {
  return { KV: kv, ...extra } as never;
}

export const TEST_PATH = 'abcdefghjkmnpqrs23456789';
export const TEST_TOKEN = 'deploy-push-token-0123456789';
export const SHARED_UUID = '11111111-2222-4333-8444-555555555555';

/** A configured Worker: the default config with a fixed identity, plus anything given. */
export function testConfig(over: Partial<EdgeConfig> = {}): EdgeConfig {
  return migrateConfig({ ...defaultConfig(), vlessUUID: SHARED_UUID, trojanPassword: 'shared-pass', wsPathSalt: 'salt', ...over });
}

/** A Worker's KV: config, secrets (password owner-password-123) and extra keys. */
export function workerKV(cfg: EdgeConfig, extra: Record<string, unknown> = {}): FakeKV {
  return new FakeKV({
    [KV_KEYS.config]: cfg,
    [KV_KEYS.secrets]: {
      securePath: TEST_PATH, sessionKey: 'session-key', feedPushToken: TEST_TOKEN,
      adminSalt: 'salt', adminHash: legacyPasswordHash('salt', 'owner-password-123'), createdAt: 'x', rotatedAt: 'x',
    },
    ...extra,
  });
}
