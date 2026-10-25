/**
 * The directory: every identity the edge can authenticate, in memory, with
 * maps from each credential to its principal.
 *
 * A Worker whose usersRev is '' has never had users. It gets `sharedOnly(cfg)`,
 * built from the config alone and memoised per config object: zero KV
 * operations, which is the guarantee every existing bot-made Worker relies on
 * after an update.
 *
 * Otherwise the users doc and the feed index are loaded once per isolate and
 * kept until usersRev changes (or 10 minutes pass, as a safety net). The value
 * acted on is remembered, so a rev that goes back to an older one costs one
 * read and cannot loop. A KV error keeps the last good copy for up to an hour,
 * then falls back to shared-only. When a reload finds a user deleted, disabled
 * or given new credentials, that user's live sessions in this isolate are
 * closed at once.
 *
 * A feed with users takes precedence: its users are authoritative and the local
 * ones stay stored but dormant.
 */

import type { Env } from '../env';
import { type EdgeConfig, KV_KEYS } from '../config/schema';
import { getJSON, getJSONStrict, putJSON } from '../config/store';
import { sha224Hex, sha256Hex } from '../common/sha';
import { timingSafeEqual } from '../common/http';
import type { CanonicalFeed } from '../edge/feed';
import { wsPath } from '../edge/nodes';
import { registry } from './usage';
import { bumpUsersRev } from './users';
import type {
  FeedIndexDoc, FeedIndexEntry, LocalUser, LocalUsersDoc, Principal,
} from './types';

const RELOAD_MS = 10 * 60_000;
const STALE_MS = 60 * 60_000;
/** At most this many Trojan passwords are hashed per feed push (~24 µs each). */
export const MAX_NEW_HASHES = 150;
/** The feed's used_traffic changes every push; only a move of this much is news to the edge. */
const USED_GRANULE = 64 * 1024 * 1024;

export interface Directory {
  source: 'none' | 'local' | 'feed';
  /** Users in the active source. */
  count: number;
  /** Local users kept but inactive while a feed is connected. */
  dormant: number;
  /** Metering runs only when users exist. */
  hasUsers: boolean;
  /** The shared credential is accepted: by choice, or because there are no users to lock out. */
  sharedOn: boolean;
  shared: Principal;
  /** sha224 of the shared Trojan password, computed once per config. */
  sharedTH: string;
  /** The shared link's WS/XHTTP path segments. */
  sharedPaths: Set<string>;
  byUUID: Map<string, Principal>;
  byTrojan: Map<string, Principal>;
  byToken: Map<string, Principal>;
  byPath: Map<string, Principal>;
  byUid: Map<string, Principal>;
}

export interface DirectoryDocs {
  users: LocalUsersDoc | null;
  feedidx: FeedIndexDoc | null;
}

function sharedPrincipal(cfg: EdgeConfig, th: string): Principal {
  return {
    uid: '_shared', kind: 'shared', name: '', token: '', on: true, exp: 0, hold: 0, rd: 0, created: 0,
    limit: 0, rq: 0, dev: 0, conc: 0, route: 'auto', uuid: cfg.vlessUUID.toLowerCase(), th, pt: '',
  };
}

export function localPrincipal(u: LocalUser): Principal {
  return {
    uid: u.id, kind: 'local', name: u.name, token: u.token, on: u.on, exp: u.exp, hold: u.hold, rd: u.rd,
    created: u.created, limit: u.limit, rq: u.rq, dev: u.dev, conc: u.conc, route: u.route,
    uuid: u.uuid.toLowerCase(), tpw: u.tpw, th: u.th, pt: u.pt, rz: u.rz,
  };
}

function feedPrincipal(e: FeedIndexEntry): Principal {
  return {
    uid: `f:${e.id}`, kind: 'feed', name: '', token: e.token, on: e.on, exp: e.exp, hold: 0, rd: 0, created: 0,
    limit: e.limit, rq: e.rq ?? 0, dev: e.dev ?? 0, conc: 0, route: 'auto', uuid: (e.uuid ?? '').toLowerCase(),
    th: e.th ?? '', pt: '', used: e.used, acked: e.acked, ackedEpoch: e.ackedEpoch,
  };
}

/** Assemble the maps. Pure apart from hashing the shared password. */
export function buildDirectory(cfg: EdgeConfig, docs: DirectoryDocs): Directory {
  const feedUsers = docs.feedidx?.users ?? [];
  const localUsers = docs.users?.users ?? [];
  const source = feedUsers.length ? 'feed' : localUsers.length ? 'local' : 'none';
  const principals = source === 'feed' ? feedUsers.map(feedPrincipal) : localUsers.map(localPrincipal);
  const base = sharedOnly(cfg);
  const dir: Directory = {
    ...base,
    source,
    count: principals.length,
    dormant: source === 'feed' ? localUsers.length : 0,
    hasUsers: principals.length > 0,
    // The lockout guard: with no users, turning shared access off would lock
    // everyone out, so it stays on.
    sharedOn: cfg.accounts?.sharedAccess !== false || principals.length === 0,
    byUUID: new Map(), byTrojan: new Map(), byToken: new Map(), byPath: new Map(), byUid: new Map(),
  };
  for (const p of principals) {
    if (p.uuid) dir.byUUID.set(p.uuid, p);
    if (p.th) dir.byTrojan.set(p.th, p);
    if (p.token) dir.byToken.set(p.token, p);
    if (p.pt) dir.byPath.set(p.pt, p);
    dir.byUid.set(p.uid, p);
  }
  return dir;
}

const sharedMemo = new WeakMap<EdgeConfig, Directory>();

/** The directory of a Worker without users, memoised per config object: no KV. */
export function sharedOnly(cfg: EdgeConfig): Directory {
  let dir = sharedMemo.get(cfg);
  if (!dir) {
    const th = sha224Hex(cfg.trojanPassword);
    dir = {
      source: 'none', count: 0, dormant: 0, hasUsers: false, sharedOn: true,
      shared: sharedPrincipal(cfg, th), sharedTH: th,
      sharedPaths: new Set((['vl', 'tr', 'xv', 'xt'] as const).map((k) => wsPath(k, cfg.wsPathSalt, 'shared').split('/')[2])),
      byUUID: new Map(), byTrojan: new Map(), byToken: new Map(), byPath: new Map(), byUid: new Map(),
    };
    sharedMemo.set(cfg, dir);
  }
  return dir;
}

/**
 * The principal a credential belongs to, or null (the caller then refuses it
 * exactly as it refuses a wrong UUID today). The shared credential with a local
 * user's path token is that user: a backend-routed config the edge terminated
 * on fallback.
 */
export function resolve(dir: Directory, cred: { uuid?: string; th?: string }, pathTok = ''): Principal | null {
  const uuid = cred.uuid?.toLowerCase();
  const hit = uuid ? dir.byUUID.get(uuid) : cred.th ? dir.byTrojan.get(cred.th) : undefined;
  if (hit) return hit;
  // The shared credential is compared in constant time, as the parsers did;
  // the per-user lookups above are map hits (see the accounts design).
  const shared = uuid ? timingSafeEqual(uuid, dir.shared.uuid) : !!cred.th && timingSafeEqual(cred.th, dir.sharedTH);
  if (!shared) return null;
  const byPt = pathTok ? dir.byPath.get(pathTok) : undefined;
  if (byPt && byPt.kind === 'local') return byPt;
  return dir.sharedOn ? dir.shared : null;
}

interface CacheEntry {
  docs: DirectoryDocs;
  /** The usersRev the docs were loaded for. */
  rev: string;
  at: number;
  goodAt: number;
  assembled: WeakMap<EdgeConfig, Directory>;
}

const cache = new WeakMap<object, CacheEntry>();

function principalsOf(docs: DirectoryDocs): Map<string, Principal> {
  const out = new Map<string, Principal>();
  if (docs.feedidx?.users.length) for (const e of docs.feedidx.users) out.set(`f:${e.id}`, feedPrincipal(e));
  else for (const u of docs.users?.users ?? []) out.set(u.id, localPrincipal(u));
  return out;
}

/** Close the live sessions of users a reload removed, disabled or re-credentialed. */
function killChanged(before: DirectoryDocs, after: DirectoryDocs): void {
  const now = principalsOf(after);
  for (const [uid, was] of principalsOf(before)) {
    const is = now.get(uid);
    if (!is || !is.on || is.uuid !== was.uuid || is.th !== was.th || is.pt !== was.pt || is.token !== was.token) {
      registry().killUser(uid);
    }
  }
}

async function readDocs(env: Env): Promise<DirectoryDocs> {
  const feedidx = await getJSONStrict<FeedIndexDoc>(env, KV_KEYS.feedidx);
  // A feed with users wins, so the local doc is not even read.
  if (feedidx?.users?.length) return { users: null, feedidx };
  const users = await getJSONStrict<LocalUsersDoc>(env, KV_KEYS.users);
  return { users: users && Array.isArray(users.users) ? users : null, feedidx };
}

function assemble(entry: CacheEntry, cfg: EdgeConfig): Directory {
  let dir = entry.assembled.get(cfg);
  if (!dir) {
    dir = buildDirectory(cfg, entry.docs);
    entry.assembled.set(cfg, dir);
  }
  return dir;
}

/** The directory for a config with users: cached per isolate, reloaded on a rev change. */
export async function loadDirectory(env: Env, cfg: EdgeConfig, now = Date.now()): Promise<Directory> {
  const key = env.KV as unknown as object;
  const entry = cache.get(key);
  if (entry && entry.rev === cfg.usersRev && now - entry.at < RELOAD_MS) return assemble(entry, cfg);
  // Each request reads for itself. workerd lets a request wait only on its own
  // I/O: a read shared with a request that ended first is cancelled and never
  // settles, and every later load waiting on it would hang. Concurrent cold
  // loads cost a duplicate read, and only at a rev change.
  const target: CacheEntry = entry ?? { docs: { users: null, feedidx: null }, rev: '', at: 0, goodAt: 0, assembled: new WeakMap() };
  cache.set(key, target);
  try {
    const before = target.docs;
    const docs = await readDocs(env);
    if (entry) killChanged(before, docs);
    Object.assign(target, { docs, rev: cfg.usersRev, at: now, goodAt: now, assembled: new WeakMap() });
  } catch (e) {
    // Retry after the reload interval, not on every request. Past an hour the
    // stale copy is dropped: an empty directory accepts the shared credential.
    target.rev = cfg.usersRev;
    target.at = now;
    if (!target.goodAt || now - target.goodAt >= STALE_MS) {
      console.log('[forgeedge] users unreadable, shared credential only:', e instanceof Error ? e.message : String(e));
      target.docs = { users: null, feedidx: null };
      target.assembled = new WeakMap();
    }
  }
  return assemble(target, cfg);
}

/** No users ever: no KV. Otherwise the cached directory. */
export function directoryFor(env: Env, cfg: EdgeConfig, now = Date.now()): Promise<Directory> {
  return cfg.usersRev ? loadDirectory(env, cfg, now) : Promise.resolve(sharedOnly(cfg));
}

/**
 * After this isolate wrote the users doc or the feed index: use the new copy
 * here without reading it back. Other isolates follow the new usersRev.
 */
export function primeDirectory(env: Env, cfg: EdgeConfig, patch: Partial<DirectoryDocs>, now = Date.now()): void {
  const key = env.KV as unknown as object;
  const entry = cache.get(key);
  if (!entry) return; // never loaded here: the next request reads it
  const docs = { ...entry.docs, ...patch };
  killChanged(entry.docs, docs);
  Object.assign(entry, { docs, rev: cfg.usersRev, at: now, goodAt: now, assembled: new WeakMap() });
}

/** Tests only. */
export function resetDirectoryCache(env: Env): void {
  cache.delete(env.KV as unknown as object);
}

/**
 * The compact feed index: identity and policy only, never nodes. A Trojan hash
 * is reused when the password is unchanged, taken from the VPS when it sent
 * one, and otherwise computed for at most MAX_NEW_HASHES users per push; the
 * rest are hashed on later pushes.
 */
export function buildFeedIndex(feed: CanonicalFeed, prev: FeedIndexDoc | null): FeedIndexDoc {
  const prevTH = new Map<string, string>();
  for (const e of prev?.users ?? []) if (e.tp && e.th) prevTH.set(`${e.id}|${e.tp}`, e.th);
  let hashed = 0;
  const users: FeedIndexEntry[] = feed.users.map((u) => {
    const exp = u.expires_at ? Date.parse(u.expires_at) : 0;
    const e: FeedIndexEntry = {
      id: u.id, token: u.sub_token, on: u.enabled, exp: Number.isFinite(exp) ? exp : 0,
      limit: u.data_limit ?? 0, used: u.used_traffic ?? 0,
    };
    if (u.vless_uuid) e.uuid = u.vless_uuid.toLowerCase();
    if (u.trojan_password) {
      e.tp = u.trojan_password;
      const th = u.trojan_sha224 ?? prevTH.get(`${u.id}|${u.trojan_password}`);
      if (th) e.th = th;
      else if (hashed < MAX_NEW_HASHES) {
        e.th = sha224Hex(u.trojan_password);
        hashed++;
      }
    }
    if (u.edge_acked) {
      e.acked = u.edge_acked.bytes;
      e.ackedEpoch = u.edge_acked.epoch;
    }
    if (u.max_devices !== undefined) e.dev = u.max_devices;
    if (u.request_limit !== undefined) e.rq = u.request_limit;
    return e;
  });
  const digest = sha256Hex(JSON.stringify(users.map((e) => [
    e.id, e.token, e.on, e.exp, e.limit, Math.floor(e.used / USED_GRANULE), e.uuid, e.tp, e.th, e.acked, e.ackedEpoch, e.dev, e.rq,
  ]))).slice(0, 16);
  return { v: 1, digest, users };
}

/**
 * Re-index the feed after a push or pull. The index and a new usersRev are
 * written only when an identity or a policy changed, so a push that changes
 * only nodes or a little traffic costs no write beyond the feed itself; a feed
 * that has never had users costs none at all.
 */
export async function updateFeedIndex(env: Env, feed: CanonicalFeed): Promise<boolean> {
  const prev = await getJSON<FeedIndexDoc>(env, KV_KEYS.feedidx);
  const next = buildFeedIndex(feed, prev);
  if (prev ? prev.digest === next.digest : next.users.length === 0) return false;
  await putJSON(env, KV_KEYS.feedidx, next);
  const cfg = await bumpUsersRev(env, `f.${next.digest}`, 'feed');
  primeDirectory(env, cfg, { feedidx: next });
  return true;
}
