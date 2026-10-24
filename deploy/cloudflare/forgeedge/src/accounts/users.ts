/**
 * Local users: validation, minting and the one write path.
 *
 * `forgeedge:users` is the source of truth for users defined in the panel. Every
 * mutation reads it fresh (a strict read: a KV error must not look like "no
 * users"), checks the caller's rev, writes the doc, then sets the config's
 * usersRev to the same new value so every isolate rebuilds its maps. That is two
 * KV writes per mutation, however many users it touches.
 *
 * Secrets (token, uuid, Trojan password and its hash, path token) are minted
 * here, inside a request: a Worker may not draw random values at global scope.
 */

import type { Env } from '../env';
import { type EdgeConfig, KV_KEYS } from '../config/schema';
import {
  getJSONStrict, migrateConfig, putJSON, randomSecurePath, randomToken, saveConfig,
} from '../config/store';
import { sha224Hex, toHex } from '../common/sha';
import { DAY_MS } from './policy';
import type { LocalUser, LocalUsersDoc, Route } from './types';

export const MAX_USERS = 500;
/** Letters and digits of any script, space, dot, underscore, dash. */
export const NAME_RE = /^[\p{L}\p{N} ._-]{1,32}$/u;
const NOTE_MAX = 200;
const GB = 1024 ** 3;
const ROUTES: readonly Route[] = ['auto', 'edge', 'backend'];

/** What an API caller may set; every field optional. */
export interface UserInput {
  name?: string;
  note?: string;
  on?: boolean;
  route?: Route;
  limitGB?: number;
  /** Days of validity; with hold, counted from the first connect. 0 = never expires. */
  days?: number;
  hold?: boolean;
  rd?: number;
  rq?: number;
  dev?: number;
  conc?: number;
}

/** Starting points for a new user; anything the caller sets wins. */
export const PRESETS: Record<string, UserInput> = {
  trial: { limitGB: 1, days: 1, hold: true },
  monthly: { limitGB: 50, days: 30, rd: 30 },
  family: { limitGB: 0, days: 0, dev: 2 },
};

export function emptyUsersDoc(): LocalUsersDoc {
  return { v: 1, rev: '', users: [] };
}

const isInt = (v: unknown, min: number, max: number): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;

/** A user input and its problems; every field may be absent (PATCH sets only what it names). */
export function checkInput(raw: unknown): { input: UserInput; errors: string[] } {
  const errors: string[] = [];
  const input: UserInput = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { input, errors: ['body must be an object'] };
  const r = raw as Record<string, unknown>;
  if (r.name !== undefined) {
    if (typeof r.name !== 'string' || (r.name.trim() !== '' && !NAME_RE.test(r.name.trim()))) {
      errors.push('name must be 1-32 letters, digits, spaces, dots, dashes or underscores');
    } else input.name = r.name.trim();
  }
  if (r.note !== undefined) {
    if (typeof r.note !== 'string' || r.note.length > NOTE_MAX) errors.push(`note must be text of at most ${NOTE_MAX} characters`);
    else input.note = r.note;
  }
  if (r.on !== undefined) {
    if (typeof r.on !== 'boolean') errors.push('on must be true or false');
    else input.on = r.on;
  }
  if (r.route !== undefined) {
    if (!ROUTES.includes(r.route as Route)) errors.push('route must be auto, edge or backend');
    else input.route = r.route as Route;
  }
  if (r.limitGB !== undefined) {
    if (typeof r.limitGB !== 'number' || !Number.isFinite(r.limitGB) || r.limitGB < 0 || r.limitGB > 100_000) {
      errors.push('limitGB must be between 0 (unlimited) and 100000');
    } else input.limitGB = r.limitGB;
  }
  if (r.hold !== undefined) {
    if (typeof r.hold !== 'boolean') errors.push('hold must be true or false');
    else input.hold = r.hold;
  }
  const ints: [keyof UserInput, number, number, string][] = [
    ['days', 0, 3650, 'days must be a whole number from 0 (never expires) to 3650'],
    ['rd', 0, 365, 'rd must be a whole number of days from 0 (never resets) to 365'],
    ['rq', 0, 1_000_000_000, 'rq must be a whole number, 0 for unlimited'],
    ['dev', 0, 100, 'dev must be a whole number from 0 (unlimited) to 100'],
    ['conc', 0, 1000, 'conc must be a whole number from 0 (the Worker default) to 1000'],
  ];
  for (const [key, min, max, msg] of ints) {
    if (r[key] === undefined) continue;
    if (!isInt(r[key], min, max)) errors.push(msg);
    else (input as Record<string, unknown>)[key] = r[key];
  }
  return { input, errors };
}

/** Set a user's fields from an input; validity is recomputed when days or hold change. */
export function applyInput(u: LocalUser, input: UserInput, now: number): void {
  if (input.name !== undefined && input.name !== '') u.name = input.name;
  if (input.note !== undefined) u.note = input.note;
  if (input.on !== undefined) u.on = input.on;
  if (input.route !== undefined) u.route = input.route;
  if (input.limitGB !== undefined) u.limit = Math.round(input.limitGB * GB);
  if (input.days !== undefined || input.hold !== undefined) {
    const hold = input.hold ?? (u.hold > 0 && u.exp === 0);
    const days = input.days ?? (hold ? u.hold : (u.exp ? Math.max(0, Math.ceil((u.exp - now) / DAY_MS)) : 0));
    u.hold = hold ? days : 0;
    u.exp = hold || days === 0 ? 0 : now + days * DAY_MS;
  }
  if (input.rd !== undefined) u.rd = input.rd;
  if (input.rq !== undefined) u.rq = input.rq;
  if (input.dev !== undefined) u.dev = input.dev;
  if (input.conc !== undefined) u.conc = input.conc;
  u.updated = now;
}

function randomHex(bytes: number): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return toHex(b);
}

/** Fresh credentials: old links stop working, and the hash is computed once here. */
export function rotateSecrets(u: LocalUser): void {
  u.token = randomToken(16);
  u.uuid = crypto.randomUUID();
  u.tpw = randomToken(18);
  u.th = sha224Hex(u.tpw);
  u.pt = randomHex(12);
}

export function randomName(): string {
  return `user-${randomSecurePath(4)}`;
}

export function mintUser(id: string, name: string, input: UserInput, now: number): LocalUser {
  const u: LocalUser = {
    id, name, note: '', token: '', uuid: '', tpw: '', th: '', pt: '', on: true, route: 'auto',
    limit: 0, exp: 0, hold: 0, rd: 0, rq: 0, dev: 0, conc: 0, created: now, updated: now,
  };
  rotateSecrets(u);
  applyInput(u, { ...input, name }, now);
  return u;
}

export function newUserId(taken: Set<string>): string {
  for (;;) {
    const id = randomSecurePath(10);
    if (!taken.has(id)) return id;
  }
}

/** A stored user, checked field by field: the same check guards a restored backup. */
export function userProblem(u: unknown): string | null {
  if (!u || typeof u !== 'object') return 'not an object';
  const x = u as Record<string, unknown>;
  for (const k of ['id', 'name', 'note', 'token', 'uuid', 'tpw', 'th', 'pt']) {
    if (typeof x[k] !== 'string') return `${k} must be a string`;
  }
  if (!(x.id as string) || !(x.token as string) || !(x.uuid as string) || !(x.th as string) || !(x.pt as string)) {
    return 'id, token, uuid, th and pt must not be empty';
  }
  if (!NAME_RE.test(x.name as string)) return 'name is not a valid name';
  if (typeof x.on !== 'boolean') return 'on must be a boolean';
  if (!ROUTES.includes(x.route as Route)) return 'route must be auto, edge or backend';
  for (const k of ['limit', 'exp', 'hold', 'rd', 'rq', 'dev', 'conc', 'created', 'updated']) {
    if (typeof x[k] !== 'number' || !Number.isFinite(x[k] as number) || (x[k] as number) < 0) return `${k} must be a number >= 0`;
  }
  return null;
}

/** Problems with a whole users doc, for a restored backup. */
export function checkUsersDoc(raw: unknown): string[] {
  if (!raw || typeof raw !== 'object' || !Array.isArray((raw as LocalUsersDoc).users)) {
    return ['users must be an object with a users list'];
  }
  const users = (raw as LocalUsersDoc).users;
  const errors: string[] = [];
  if (users.length > MAX_USERS) errors.push(`users holds ${users.length}; at most ${MAX_USERS}`);
  const ids = new Set<string>();
  const names = new Set<string>();
  users.forEach((u, i) => {
    const problem = userProblem(u);
    if (problem) { errors.push(`users[${i}]: ${problem}`); return; }
    if (ids.has(u.id)) errors.push(`users[${i}]: duplicate id`);
    if (names.has(u.name.toLowerCase())) errors.push(`users[${i}]: duplicate name`);
    ids.add(u.id);
    names.add(u.name.toLowerCase());
  });
  return errors;
}

/** The stored doc, read strictly. Malformed users (never written by this code) are dropped. */
export async function loadUsersDoc(env: Env): Promise<LocalUsersDoc> {
  const raw = await getJSONStrict<LocalUsersDoc>(env, KV_KEYS.users);
  if (!raw || !Array.isArray(raw.users)) return emptyUsersDoc();
  return { v: 1, rev: typeof raw.rev === 'string' ? raw.rev : '', users: raw.users.filter((u) => !userProblem(u)) };
}

/**
 * Set the config's usersRev from a fresh read, so a cached or stale config
 * can never write an older one back.
 */
export async function bumpUsersRev(env: Env, rev: string, actor: string): Promise<EdgeConfig> {
  const cfg = migrateConfig(await getJSONStrict<Partial<EdgeConfig>>(env, KV_KEYS.config));
  cfg.usersRev = rev;
  await saveConfig(env, cfg, actor);
  return cfg;
}

/** Write the doc under a new rev and publish that rev in the config: two KV writes. */
export async function commitUsers(env: Env, doc: LocalUsersDoc): Promise<{ rev: string; cfg: EdgeConfig }> {
  const rev = `l.${randomToken(6)}`;
  doc.rev = rev;
  await putJSON(env, KV_KEYS.users, doc);
  return { rev, cfg: await bumpUsersRev(env, rev, 'users') };
}
