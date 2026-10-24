// The public status page at /import/<token>. A token that is no user's must
// get exactly the page every token got before (no way to tell which tokens
// exist); a user's token adds an account card that never shows a credential,
// a note, an internal id or an IP, and costs no KV operation once cached.
import { beforeEach, describe, expect, test } from 'bun:test';
import { FakeKV, TEST_PATH, envOf, testConfig, workerKV } from './_kv';
import { route } from '../src/router';
import { KV_KEYS } from '../src/config/schema';
import { mintUser } from '../src/accounts/users';
import { resetRegistry } from '../src/accounts/usage';
import { emptyUsageDoc } from '../src/accounts/fold';
import { DAY_MS, dayKey } from '../src/accounts/policy';
import type { LocalUser } from '../src/accounts/types';

// Rendered by the landing page as it was before accounts existed (commit 991f318).
const GENERIC = (await Bun.file(new URL('../testdata/landing-generic.json', import.meta.url)).json()) as {
  empty: string; unknown: string;
};

async function page(kv: FakeKV, token: string): Promise<string> {
  const res = await route(new Request(`https://w.example/${TEST_PATH}/import/${token}`), envOf(kv));
  expect(res.status).toBe(200);
  expect(res.headers.get('Cache-Control')).toBe('no-store');
  return res.text();
}

function withUsers(users: LocalUser[], usage?: unknown): FakeKV {
  return workerKV(testConfig({ usersRev: 'l.a' }), {
    [KV_KEYS.users]: { v: 1, rev: 'l.a', users },
    ...(usage ? { [KV_KEYS.usage]: usage } : {}),
  });
}

beforeEach(() => resetRegistry());

describe('a token that is no user\'s', () => {
  test('gets today\'s generic page, byte for byte, with or without users on the Worker', async () => {
    for (const kv of [workerKV(testConfig()), withUsers([mintUser('aaaaaaaaaa', 'ana', {}, Date.now())])]) {
      expect(await page(kv, '')).toBe(GENERIC.empty);
      expect(await page(kv, 'not-a-user-token-0123')).toBe(GENERIC.unknown);
    }
  });
});

describe('a user\'s token', () => {
  test('shows the state, usage against the cap and the days left', async () => {
    const now = Date.now();
    const ana = mintUser('aaaaaaaaaa', 'ana', { limitGB: 10, days: 30 }, now);
    const off = { ...mintUser('bbbbbbbbbb', 'bob', {}, now), on: false };
    const old = { ...mintUser('cccccccccc', 'cy', {}, now), exp: now - 1000 };
    const held = mintUser('dddddddddd', 'dee', { days: 7, hold: true }, now);
    const usage = { ...emptyUsageDoc('e'), at: now, open: { aaaaaaaaaa: { [dayKey(now)]: [GBs(1), GBs(1.5), 3] } } };
    const kv = withUsers([ana, off, old, held], usage);

    const a = await page(kv, ana.token);
    expect(a).toContain('وضعیت اشتراک');
    expect(a).toContain('فعال');
    expect(a).toContain('2.5 GB');
    expect(a).toContain('10.0 GB');
    expect(a).toContain('>30</bdi> روز مانده');
    expect(a).toContain(GENERIC.unknown.slice(GENERIC.unknown.indexOf('<div class="card">'), GENERIC.unknown.indexOf('<div class="qr">')));
    expect(await page(kv, off.token)).toContain('غیرفعال');
    expect(await page(kv, old.token)).toContain('منقضی شده');
    expect(await page(kv, held.token)).toContain('از اولین اتصال <bdi dir="ltr">7</bdi> روز');
  });

  test('never shows a credential, the note, the internal id or an IP (random users)', async () => {
    const now = Date.now();
    const users = Array.from({ length: 40 }, (_, i) => {
      const u = mintUser(`id${String(i).padStart(8, '0')}`, `user${i}`, { limitGB: i % 3, days: i % 5, rd: i % 2 ? 30 : 0 }, now - i * DAY_MS);
      u.note = `secret-note-${crypto.randomUUID()}`;
      return u;
    });
    const usage = {
      ...emptyUsageDoc('e'), at: now,
      open: Object.fromEntries(users.map((u, i) => [u.id, { [dayKey(now)]: [i * 1000, i * 7, i] }])),
      last: Object.fromEntries(users.map((u, i) => [u.id, now - i * 3_600_000])),
    };
    const kv = withUsers(users, usage);
    for (const u of users) {
      const html = await page(kv, u.token);
      expect(html).toContain('وضعیت اشتراک');
      for (const secret of [u.uuid, u.tpw, u.th, u.pt, u.note, u.id, u.name, '192.0.2.', '2001:db8']) {
        expect(html).not.toContain(secret);
      }
    }
  });

  test('costs no KV operation per view once cached', async () => {
    const ana = mintUser('aaaaaaaaaa', 'ana', {}, Date.now());
    const kv = withUsers([ana], { ...emptyUsageDoc('e'), at: Date.now() });
    await page(kv, ana.token);
    kv.resetOps();
    for (let i = 0; i < 20; i++) await page(kv, ana.token);
    expect(kv.ops).toEqual({ get: 0, put: 0, list: 0, delete: 0 });
  });
});

function GBs(n: number): number {
  return Math.round(n * 1024 ** 3);
}
