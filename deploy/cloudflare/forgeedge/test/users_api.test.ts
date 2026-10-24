// The users API: authenticated like /config, validated at the boundary, two KV
// writes per mutation whatever its size, 409 on a stale rev, and never a
// credential in a response.
import { beforeEach, describe, expect, test } from 'bun:test';
import { FakeKV, TEST_PATH, TEST_TOKEN, envOf, testConfig, workerKV } from './_kv';
import { route } from '../src/router';
import { KV_KEYS, type EdgeConfig } from '../src/config/schema';
import { sha224Hex } from '../src/common/sha';
import { mintUser } from '../src/accounts/users';
import { resetRegistry } from '../src/accounts/usage';
import { buildFeedIndex } from '../src/accounts/directory';
import { dayKey } from '../src/accounts/policy';
import { emptyUsageDoc } from '../src/accounts/fold';
import { queryUsers, type UserView } from '../src/panel/users_api';
import type { LocalUsersDoc } from '../src/accounts/types';

const GB = 1024 ** 3;

async function call(kv: FakeKV, path: string, init: RequestInit & { auth?: boolean } = {}) {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (init.auth !== false) headers.Authorization = `Bearer ${TEST_TOKEN}`;
  const res = await route(new Request(`https://w.example/${TEST_PATH}/api/${path}`, { ...init, headers }), envOf(kv));
  return { status: res.status, json: (await res.json()) as { success: boolean; message: string; body: any } };
}
const post = (kv: FakeKV, path: string, body: unknown) => call(kv, path, { method: 'POST', body: JSON.stringify(body) });
const list = async (kv: FakeKV, q = '') => (await call(kv, `users${q}`)).json.body;
const doc = (kv: FakeKV) => kv.json<LocalUsersDoc>(KV_KEYS.users)!;
const cfgOf = (kv: FakeKV) => kv.json<EdgeConfig>(KV_KEYS.config)!;

function seeded(names: string[], over: Partial<EdgeConfig> = {}): FakeKV {
  const users = names.map((n, i) => mintUser(`id${String(i).padStart(8, '0')}`, n, { limitGB: 1 }, Date.now()));
  return workerKV(testConfig({ usersRev: 'l.seed', ...over }), { [KV_KEYS.users]: { v: 1, rev: 'l.seed', users } });
}

beforeEach(() => resetRegistry());

describe('access', () => {
  test('needs a session or the deploy token', async () => {
    const kv = workerKV(testConfig());
    expect((await call(kv, 'users', { auth: false })).status).toBe(401);
    expect((await call(kv, 'usage', { auth: false })).status).toBe(401);
    expect((await call(kv, 'users')).status).toBe(200);
  });
});

describe('creating', () => {
  test('one user: two KV writes, and the doc rev is the config usersRev', async () => {
    const kv = workerKV(testConfig());
    kv.resetOps();
    const { status, json } = await post(kv, 'users', { rev: '', name: 'ana', limitGB: 5, days: 30, note: 'cousin' });
    expect(status).toBe(200);
    expect(kv.ops.put).toBe(2);
    expect(doc(kv).rev).toMatch(/^l\./);
    expect(cfgOf(kv).usersRev).toBe(doc(kv).rev);
    const u = doc(kv).users[0];
    expect([u.name, u.note, u.limit, u.th]).toEqual(['ana', 'cousin', 5 * GB, sha224Hex(u.tpw)]);
    expect(json.body.users[0].links.sub).toBe(`https://w.example/${TEST_PATH}/sub/${u.token}`);
  });

  test('a batch numbers a given name, or draws unique random names, still in two writes', async () => {
    const kv = workerKV(testConfig());
    kv.resetOps();
    await post(kv, 'users', { rev: '', name: 'kid', count: 10 });
    expect(doc(kv).users.map((u) => u.name)).toEqual(Array.from({ length: 10 }, (_, i) => `kid-${i + 1}`));
    await post(kv, 'users', { rev: doc(kv).rev, count: 25, preset: 'trial' });
    expect(new Set(doc(kv).users.map((u) => u.name.toLowerCase())).size).toBe(35);
    expect(doc(kv).users[34]).toMatchObject({ limit: GB, hold: 1, exp: 0 });
    expect(kv.ops.put).toBe(4);
    expect((await post(kv, 'users', { rev: doc(kv).rev, count: 101 })).status).toBe(400);
  });

  test('refuses bad input, a taken name and the 501st user', async () => {
    const kv = seeded(['ana']);
    for (const bad of [{ name: 'a<b>' }, { name: 'ANA' }, { limitGB: -1 }, { days: 1.5 }, { rd: 400 }, { route: 'exit' }, { preset: 'nope' }]) {
      expect((await post(kv, 'users', { rev: 'l.seed', ...bad })).status).toBe(400);
    }
    const full = seeded(Array.from({ length: 500 }, (_, i) => `u${i}`));
    expect((await post(full, 'users', { rev: 'l.seed' })).json.message).toContain('At most 500');
  });

  test('a stale rev is a conflict, and nothing is written', async () => {
    const kv = seeded(['ana']);
    kv.resetOps();
    expect((await post(kv, 'users', { rev: 'l.old', name: 'bob' })).status).toBe(409);
    expect((await call(kv, `users/${doc(kv).users[0].id}?rev=l.old`, { method: 'DELETE' })).status).toBe(409);
    expect(kv.ops.put).toBe(0);
  });
});

describe('changing', () => {
  test('PATCH sets what it names; DELETE removes', async () => {
    const kv = seeded(['ana', 'bob']);
    const [ana, bob] = doc(kv).users;
    expect((await call(kv, `users/${ana.id}`, { method: 'PATCH', body: JSON.stringify({ rev: 'l.seed', on: false, limitGB: 2 }) })).status).toBe(200);
    expect(doc(kv).users[0]).toMatchObject({ on: false, limit: 2 * GB, exp: ana.exp });
    const views: UserView[] = (await list(kv)).users;
    expect(views.find((v) => v.id === ana.id)!.state).toBe('disabled');
    const rename = await call(kv, `users/${ana.id}`, { method: 'PATCH', body: JSON.stringify({ rev: doc(kv).rev, name: 'BOB' }) });
    expect(rename.status).toBe(400);
    await call(kv, `users/${bob.id}?rev=${doc(kv).rev}`, { method: 'DELETE' });
    expect(doc(kv).users.map((u) => u.name)).toEqual(['ana']);
  });

  test('reset snapshots the current period; rotate replaces all five secrets', async () => {
    const kv = seeded(['ana']);
    const ana = doc(kv).users[0];
    kv.store.set(KV_KEYS.usage, {
      value: JSON.stringify({ ...emptyUsageDoc('e'), at: Date.now(), open: { [ana.id]: { [dayKey(Date.now())]: [300, 700, 4] } } }),
    });
    await post(kv, `users/${ana.id}/reset`, { rev: 'l.seed' });
    expect(doc(kv).users[0].rz).toMatchObject({ up: 300, down: 700, conns: 4 });
    const after = (await list(kv)).users[0] as UserView;
    expect(after.periodUp + after.periodDown).toBe(0);

    await post(kv, `users/${ana.id}/rotate`, { rev: doc(kv).rev });
    const r = doc(kv).users[0];
    for (const k of ['token', 'uuid', 'tpw', 'th', 'pt'] as const) expect(r[k]).not.toBe(ana[k]);
    expect(r.th).toBe(sha224Hex(r.tpw));
  });

  test('bulk operations change many users in two writes', async () => {
    const kv = seeded(['a', 'b', 'c']);
    const ids = doc(kv).users.map((u) => u.id);
    for (const op of ['disable', 'extendDays:30', 'addGB:10', 'reset']) {
      kv.resetOps();
      expect((await post(kv, 'users/bulk', { rev: doc(kv).rev, ids: ids.slice(0, 2), op })).status).toBe(200);
      expect(kv.ops.put).toBe(2);
    }
    expect(doc(kv).users.map((u) => [u.on, u.limit])).toEqual([[false, 11 * GB], [false, 11 * GB], [true, GB]]);
    expect((await post(kv, 'users/bulk', { rev: doc(kv).rev, ids, op: 'explode' })).status).toBe(400);
    await post(kv, 'users/bulk', { rev: doc(kv).rev, ids: ids.slice(1), op: 'delete' });
    expect(doc(kv).users.map((u) => u.name)).toEqual(['a']);
  });

  test('feed users are read-only here', async () => {
    const feed = { version: 1, generated_at: 'x', users: [{ id: '7', sub_token: 'ft', enabled: true, nodes: [] }] };
    const kv = workerKV(testConfig({ usersRev: 'f.x' }), { [KV_KEYS.feedidx]: buildFeedIndex(feed, null) });
    const got = await list(kv);
    expect([got.source, got.users[0].id]).toEqual(['feed', 'f:7']);
    expect((await call(kv, 'users/f:7', { method: 'PATCH', body: JSON.stringify({ rev: '', on: false }) })).status).toBe(409);
  });

  test('a stale PUT /config cannot move usersRev back', async () => {
    const kv = seeded(['ana']);
    const stale = cfgOf(kv);
    await post(kv, 'users', { rev: 'l.seed', name: 'bob' });
    const rev = cfgOf(kv).usersRev;
    expect(rev).not.toBe('l.seed');
    expect((await call(kv, 'config', { method: 'PUT', body: JSON.stringify({ ...stale, subTitle: 'X' }) })).status).toBe(200);
    expect(cfgOf(kv)).toMatchObject({ usersRev: rev, subTitle: 'X' });
  });
});

describe('reading', () => {
  test('no response carries a UUID, Trojan password, hash or path token', async () => {
    const kv = seeded(['ana', 'bob', 'cy']);
    const text = JSON.stringify(await list(kv)) + JSON.stringify((await call(kv, 'usage')).json)
      + JSON.stringify((await post(kv, 'users', { rev: 'l.seed', count: 3 })).json);
    for (const u of doc(kv).users) {
      for (const secret of [u.uuid, u.tpw, u.th, u.pt]) expect(text).not.toContain(secret);
    }
  });

  test('usage is exported as lifetime totals per user', async () => {
    const kv = seeded(['ana']);
    kv.store.set(KV_KEYS.usage, {
      value: JSON.stringify({ ...emptyUsageDoc('ep'), at: Date.now(), life: { x: [1, 2, 3] }, open: { x: { 20261001: [10, 20, 1] } }, first: { x: 5 }, last: { x: 9 } }),
    });
    const body = (await call(kv, 'usage')).json.body;
    expect(body.epoch).toBe('ep');
    expect(body.users.x).toEqual({ up: 11, down: 22, conns: 4, first: 5, last: 9 });
  });

  test('queryUsers filters, sorts and pages', () => {
    const v = (name: string, used: number, state = 'active', last = 0) =>
      ({ name, note: '', periodUp: used, periodDown: 0, state, online: false, expEffective: 0, last, created: 0 }) as unknown as UserView;
    const all = [v('cy', 5), v('Ana', 9, 'disabled'), v('bob', 1, 'active', 100)];
    expect(queryUsers(all, {}).users.map((x) => x.name)).toEqual(['Ana', 'bob', 'cy']);
    expect(queryUsers(all, { sort: 'usage', dir: 'desc' }).users.map((x) => x.name)).toEqual(['Ana', 'cy', 'bob']);
    expect(queryUsers(all, { status: 'disabled' }).users.map((x) => x.name)).toEqual(['Ana']);
    expect(queryUsers(all, { q: 'b' }).users.map((x) => x.name)).toEqual(['bob']);
    expect(queryUsers(all, { offset: 1, limit: 1 })).toMatchObject({ total: 3, users: [{ name: 'bob' }] });
  });
});
