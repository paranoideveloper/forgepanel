/**
 * The users API: `/api/users…` and `/api/usage`, behind the same session or
 * machine bearer as /config (handler.ts checks it before routing here).
 *
 * Every mutation reads the users doc fresh, refuses a stale `rev` with 409, and
 * commits in two KV writes however many users it touches (accounts/users.ts).
 * Feed users are listed read-only: their server owns them.
 *
 * No response carries a user's UUID, Trojan password, its hash or path token.
 */

import type { PanelContext } from './handler';
import { HttpStatus, respond, safeError } from '../common/http';
import { directoryFor, localPrincipal, primeDirectory } from '../accounts/directory';
import { freshUsage, loadUsageBase } from '../accounts/fold';
import {
  DAY_MS, anchorDay, dayNum, effectiveExp, nextReset, periodIndex, userState,
} from '../accounts/policy';
import { registry } from '../accounts/usage';
import {
  MAX_USERS, PRESETS, applyInput, checkInput, commitUsers, loadUsersDoc, mintUser, newUserId, randomName,
  rotateSecrets, type UserInput,
} from '../accounts/users';
import type { LocalUser, LocalUsersDoc, Principal, UsageDoc, UserState } from '../accounts/types';

const GB = 1024 ** 3;
const ONLINE_MIN_MS = 15 * 60_000;
const PAGE_MAX = 100;

/** What the panel shows for one user. */
export interface UserView {
  id: string;
  kind: Principal['kind'];
  name: string;
  note: string;
  on: boolean;
  route: Principal['route'];
  state: UserState;
  limit: number;
  periodUp: number;
  periodDown: number;
  conns: number;
  rq: number;
  expEffective: number;
  daysLeft: number | null;
  hold: number;
  rd: number;
  nextReset: number;
  devicesApprox: number;
  dev: number;
  conc: number;
  last: number;
  online: boolean;
  created: number;
  links: { sub: string; landing: string };
}

export function userView(p: Principal, note: string, base: UsageDoc | null, baseURL: string, now: number): UserView {
  const reg = registry();
  const f = reg.facts(p, now);
  const exp = effectiveExp(p, f.first);
  const flushMs = base?.flushMs ?? 0;
  return {
    id: p.uid, kind: p.kind, name: p.name || p.uid, note, on: p.on, route: p.route,
    state: userState(p, f, now), limit: p.limit, periodUp: f.periodUp, periodDown: f.periodDown, conns: f.periodConns,
    rq: p.rq, expEffective: exp, daysLeft: exp ? Math.max(0, Math.ceil((exp - now) / DAY_MS)) : null,
    hold: p.hold, rd: p.rd, nextReset: nextReset(p, f.first, now),
    devicesApprox: Math.max(base?.dev[p.uid] ?? 0, reg.liveIPs(p.uid)), dev: p.dev, conc: p.conc,
    last: f.last, online: reg.liveSessions(p.uid) > 0 || (f.last > 0 && now - f.last < Math.max(2 * flushMs, ONLINE_MIN_MS)),
    created: p.created,
    links: { sub: `${baseURL}/sub/${p.token}`, landing: `${baseURL}/import/${p.token}` },
  };
}

export interface UserQuery {
  q?: string;
  status?: string;
  sort?: string;
  dir?: string;
  offset?: number;
  limit?: number;
}

/** Filter, sort and page the views. Pure. */
export function queryUsers(views: UserView[], query: UserQuery): { total: number; users: UserView[] } {
  const q = (query.q ?? '').trim().toLowerCase();
  let out = views.filter((v) => !q || v.name.toLowerCase().includes(q) || v.note.toLowerCase().includes(q));
  const status = query.status ?? 'all';
  if (status === 'online') out = out.filter((v) => v.online);
  else if (status !== 'all') out = out.filter((v) => v.state === status);
  const key: Record<string, (v: UserView) => number | string> = {
    name: (v) => v.name.toLowerCase(),
    usage: (v) => v.periodUp + v.periodDown,
    expiry: (v) => v.expEffective || Number.MAX_SAFE_INTEGER,
    last_seen: (v) => v.last,
    created: (v) => v.created,
  };
  const by = key[query.sort ?? 'name'] ?? key.name;
  const sign = query.dir === 'desc' ? -1 : 1;
  out = [...out].sort((a, b) => {
    const x = by(a);
    const y = by(b);
    return (x < y ? -1 : x > y ? 1 : 0) * sign || a.name.localeCompare(b.name);
  });
  const offset = Math.max(0, Math.floor(query.offset ?? 0));
  const limit = Math.min(PAGE_MAX, Math.max(1, Math.floor(query.limit ?? PAGE_MAX)));
  return { total: out.length, users: out.slice(offset, offset + limit) };
}

const conflict = () => respond(false, HttpStatus.CONFLICT, 'The users changed meanwhile: reload them and try again.');

async function body(request: Request): Promise<Record<string, unknown> | null> {
  const raw = await request.json().catch(() => null);
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : null;
}

function inputOf(raw: Record<string, unknown>): { input: UserInput; errors: string[] } {
  const { rev: _rev, count: _count, preset: _preset, ids: _ids, op: _op, ...rest } = raw;
  return checkInput(rest);
}

/** The current period's raw totals, kept as the reset snapshot. */
function resetSnap(u: LocalUser, now: number): LocalUser['rz'] {
  const p = { ...localPrincipal(u), rz: undefined };
  const f = registry().facts(p, now);
  return { p: periodIndex(dayNum(now), anchorDay(p, f.first), p.rd), up: f.periodUp, down: f.periodDown, conns: f.periodConns };
}

function uniqueName(want: string, taken: Set<string>): string | null {
  return taken.has(want.toLowerCase()) ? null : want;
}

/** Apply a bulk operation to one user; false = unknown op. */
function bulkOp(u: LocalUser, op: string, now: number): boolean {
  const [name, arg] = op.split(':');
  const n = Number(arg);
  if (name === 'enable' || name === 'disable') u.on = name === 'enable';
  else if (name === 'reset') u.rz = resetSnap(u, now);
  else if (name === 'extendDays' && Number.isInteger(n) && n > 0 && n <= 3650) {
    if (u.exp) u.exp = Math.max(u.exp, now) + n * DAY_MS;
    else if (u.hold) u.hold += n;
    else return true; // never expires: nothing to extend
  } else if (name === 'addGB' && Number.isFinite(n) && n > 0 && n <= 100_000) {
    if (u.limit) u.limit += Math.round(n * GB);
  } else return false;
  u.updated = now;
  return true;
}

async function commit(ctx: PanelContext, doc: LocalUsersDoc): Promise<string> {
  const { rev, cfg } = await commitUsers(ctx.env, doc);
  primeDirectory(ctx.env, cfg, { users: doc });
  return rev;
}

export async function handleUsersAPI(request: Request, segments: string[], ctx: PanelContext): Promise<Response> {
  const { env, cfg } = ctx;
  const now = Date.now();
  const base = `${ctx.origin}/${ctx.secrets.securePath}`;
  try {
    if (segments[0] === 'usage') {
      if (request.method !== 'GET') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'GET only');
      const usage = await freshUsage(env, cfg, now);
      const users: Record<string, { up: number; down: number; conns: number; first: number; last: number }> = {};
      for (const uid of new Set([...Object.keys(usage?.life ?? {}), ...Object.keys(usage?.open ?? {})])) {
        let [up, down, conns] = usage!.life[uid] ?? [0, 0, 0];
        for (const t of Object.values(usage!.open[uid] ?? {})) { up += t[0]; down += t[1]; conns += t[2]; }
        users[uid] = { up, down, conns, first: usage!.first[uid] ?? 0, last: usage!.last[uid] ?? 0 };
      }
      return respond(true, HttpStatus.OK, undefined, { epoch: usage?.epoch ?? '', at: usage?.at ?? 0, users });
    }

    const [, id, action] = segments;
    // A reset snapshots the current usage, so every mutation starts from the
    // cached usage base (at most one KV read per 10 minutes).
    if (request.method !== 'GET') await loadUsageBase(env, cfg, now);
    if (!id) {
      if (request.method === 'GET') {
        const url = new URL(request.url);
        const [doc, dir, usage] = await Promise.all([loadUsersDoc(env), directoryFor(env, cfg), freshUsage(env, cfg, now)]);
        const notes = new Map(doc.users.map((u) => [u.id, u.note]));
        const principals = dir.source === 'feed' ? [...dir.byUid.values()] : doc.users.map(localPrincipal);
        const views = principals.map((p) => userView(p, notes.get(p.uid) ?? '', usage, base, now));
        const num = (k: string) => (url.searchParams.has(k) ? Number(url.searchParams.get(k)) : undefined);
        const page = queryUsers(views, {
          q: url.searchParams.get('q') ?? '', status: url.searchParams.get('status') ?? 'all',
          sort: url.searchParams.get('sort') ?? 'name', dir: url.searchParams.get('dir') ?? 'asc',
          offset: num('offset'), limit: num('limit'),
        });
        return respond(true, HttpStatus.OK, undefined, {
          source: dir.source === 'feed' ? 'feed' : 'local', rev: doc.rev, dormant: dir.dormant,
          sharedAccess: cfg.accounts.sharedAccess, sharedOn: dir.sharedOn,
          backend: { enabled: cfg.backend.enabled, strict: cfg.backend.enabled && !cfg.backend.fallbackToEdge },
          accuracy: { foldAt: usage?.at ?? 0, flushMs: usage?.flushMs ?? 0, active: usage?.active ?? 0 },
          shared: userView(dir.shared, '', usage, base, now),
          ...page,
        });
      }
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'GET or POST');
      const raw = await body(request);
      if (!raw) return respond(false, HttpStatus.BAD_REQUEST, 'Body must be an object.');
      const count = raw.count ?? 1;
      if (!Number.isInteger(count) || (count as number) < 1 || (count as number) > 100) {
        return respond(false, HttpStatus.BAD_REQUEST, 'count must be from 1 to 100');
      }
      if (raw.preset !== undefined && !(String(raw.preset) in PRESETS)) {
        return respond(false, HttpStatus.BAD_REQUEST, `preset must be one of ${Object.keys(PRESETS).join(', ')}`);
      }
      const { input, errors } = inputOf(raw);
      if (errors.length) return respond(false, HttpStatus.BAD_REQUEST, errors.join('; '), { errors });
      const doc = await loadUsersDoc(env);
      if (raw.rev !== doc.rev) return conflict();
      if (doc.users.length + (count as number) > MAX_USERS) {
        return respond(false, HttpStatus.BAD_REQUEST, `At most ${MAX_USERS} users.`);
      }
      const merged = { ...(raw.preset ? PRESETS[String(raw.preset)] : {}), ...input };
      const names = new Set(doc.users.map((u) => u.name.toLowerCase()));
      const ids = new Set(doc.users.map((u) => u.id));
      const created: LocalUser[] = [];
      for (let i = 0; i < (count as number); i++) {
        let name: string | null;
        if (merged.name) name = uniqueName((count as number) > 1 ? `${merged.name}-${i + 1}` : merged.name, names);
        else do { name = uniqueName(randomName(), names); } while (!name);
        if (!name) return respond(false, HttpStatus.BAD_REQUEST, 'That name is already taken.');
        const u = mintUser(newUserId(ids), name, merged, now);
        names.add(name.toLowerCase());
        ids.add(u.id);
        created.push(u);
      }
      doc.users.push(...created);
      const rev = await commit(ctx, doc);
      return respond(true, HttpStatus.OK, `Created ${created.length} user(s).`, {
        rev, users: created.map((u) => userView(localPrincipal(u), u.note, null, base, now)),
      });
    }

    if (id === 'bulk') {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
      const raw = await body(request);
      const ids = raw?.ids;
      if (!raw || !Array.isArray(ids) || !ids.every((x) => typeof x === 'string') || typeof raw.op !== 'string') {
        return respond(false, HttpStatus.BAD_REQUEST, 'POST {rev, ids: [...], op}');
      }
      const doc = await loadUsersDoc(env);
      if (raw.rev !== doc.rev) return conflict();
      const pick = new Set(ids as string[]);
      if (raw.op === 'delete') doc.users = doc.users.filter((u) => !pick.has(u.id));
      else {
        for (const u of doc.users) {
          if (pick.has(u.id) && !bulkOp(u, raw.op, now)) {
            return respond(false, HttpStatus.BAD_REQUEST, 'op must be enable, disable, delete, reset, extendDays:N or addGB:N');
          }
        }
      }
      return respond(true, HttpStatus.OK, 'Done.', { rev: await commit(ctx, doc) });
    }

    if (id.startsWith('f:')) {
      return respond(false, HttpStatus.CONFLICT, 'This user comes from your ForgePanel server; change them there.');
    }
    const raw = request.method === 'DELETE' ? { rev: new URL(request.url).searchParams.get('rev') ?? '' } : await body(request);
    if (!raw) return respond(false, HttpStatus.BAD_REQUEST, 'Body must be an object.');
    const doc = await loadUsersDoc(env);
    if (raw.rev !== doc.rev) return conflict();
    const u = doc.users.find((x) => x.id === id);
    if (!u) return respond(false, HttpStatus.NOT_FOUND, 'No such user.');

    if (action === 'reset' || action === 'rotate') {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
      if (action === 'reset') u.rz = resetSnap(u, now);
      else rotateSecrets(u);
      u.updated = now;
    } else if (action) {
      return respond(false, HttpStatus.NOT_FOUND, `unknown users route "${action}"`);
    } else if (request.method === 'DELETE') {
      doc.users = doc.users.filter((x) => x !== u);
    } else if (request.method === 'PATCH') {
      const { input, errors } = inputOf(raw);
      if (errors.length) return respond(false, HttpStatus.BAD_REQUEST, errors.join('; '), { errors });
      if (input.name && input.name.toLowerCase() !== u.name.toLowerCase()
        && doc.users.some((x) => x.name.toLowerCase() === input.name!.toLowerCase())) {
        return respond(false, HttpStatus.BAD_REQUEST, 'That name is already taken.');
      }
      applyInput(u, input, now);
    } else {
      return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'PATCH or DELETE');
    }
    return respond(true, HttpStatus.OK, 'Saved.', { rev: await commit(ctx, doc) });
  } catch (e) {
    return respond(false, HttpStatus.INTERNAL, `Users unavailable: ${safeError(e)}`);
  }
}
