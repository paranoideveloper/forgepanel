// Backup export and restore. A file without secrets must leak none of them and
// must never move a Worker's identity; a full file restored with the secrets
// option must rebuild the source Worker exactly; and any problem in a file must
// refuse the whole restore without a single KV write.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { KV_KEYS, defaultConfig, type EdgeConfig } from '../src/config/schema';
import { legacyPasswordHash } from '../src/common/password';
import { validateTypes } from '../src/config/validate';
import { migrateConfig } from '../src/config/store';
import { resetThrottle } from '../src/panel/throttle';
import { MASK, MAX_BACKUP_BYTES } from '../src/panel/backup';
import { GROUPS } from '../src/panel/fields';
import { panelHTML } from '../src/panel/ui';
import { mintUser } from '../src/accounts/users';
import { statsScript } from '../src/panel/statsui';
import { backupScript } from '../src/panel/backupui';

const HOST = 'w.example';

function makeKV(seed: Record<string, unknown>) {
  const store = new Map<string, string>();
  for (const [k, v] of Object.entries(seed)) store.set(k, JSON.stringify(v));
  const kv = {
    store,
    puts: 0,
    /** Refuse every put after this many, like a spent daily quota. */
    failAfter: Infinity,
    async get(key: string, opts?: { type?: string }) {
      const raw = store.get(key);
      if (raw === undefined) return null;
      return opts?.type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) {
      if (kv.puts >= kv.failAfter) throw new Error('KV put() limit exceeded for the day.');
      kv.puts++;
      store.set(key, value);
    },
    async delete(key: string) { store.delete(key); },
  };
  return kv;
}

interface WorkerSpec {
  path: string;
  token: string;
  password: string;
  cfg: Partial<EdgeConfig>;
  sections?: Record<string, unknown>;
}

const SOURCE: WorkerSpec = {
  path: 'abcdefghjkmnpqrs23456789',
  token: 'deploy-push-token-source-0123',
  password: 'source-password-123',
  cfg: {
    vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 'trojan-pass-source', wsPathSalt: 'salt-source',
    subTitle: 'Family', cleanIPs: ['192.0.2.10'], telegramBotToken: 'bot-token-source',
    externalSubs: ['https://sub.example.com/sub/token-source'],
    backend: { ...defaultConfig().backend, url: 'https://node.example.com/forgeedge', token: 'backend-token-source' },
  },
  sections: {
    [KV_KEYS.cleanIPs]: { updatedAt: '2026-10-01T00:00:00.000Z', entries: ['192.0.2.20', '192.0.2.21'], sources: [] },
    [KV_KEYS.warp]: [{
      privateKey: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
      warpIPv6: '2001:db8::1/128', reserved: 'AQID',
    }],
    [KV_KEYS.external]: {
      updatedAt: '2026-10-01T00:00:00.000Z', sources: ['https://sub.example.com/sub/token-source'],
      nodes: [{ protocol: 'vless', address: '192.0.2.50', port: 443, uuid: '22222222-3333-4444-8555-666666666666', remark: 'ext-1' }],
    },
  },
};

const TARGET: WorkerSpec = {
  path: 'zyxwvutsrqpnmkjhgfedcba9',
  token: 'deploy-push-token-target-0123',
  password: 'target-password-123',
  cfg: {
    vlessUUID: '99999999-8888-4777-8666-555555555555', trojanPassword: 'trojan-pass-target', wsPathSalt: 'salt-target',
    subTitle: 'Target', backend: { ...defaultConfig().backend, url: 'https://other.example.net/forgeedge' },
  },
  sections: {
    [KV_KEYS.cleanIPs]: { updatedAt: '2026-09-01T00:00:00.000Z', entries: ['192.0.2.99'], sources: [] },
  },
};

function worker(spec: WorkerSpec) {
  const cfg = migrateConfig(spec.cfg);
  const secrets = {
    securePath: spec.path, sessionKey: `session-key-${spec.path}`, feedPushToken: spec.token,
    adminSalt: `salt-${spec.path}`, adminHash: legacyPasswordHash(`salt-${spec.path}`, spec.password),
    createdAt: 'created', rotatedAt: 'rotated',
  };
  const kv = makeKV({ [KV_KEYS.config]: cfg, [KV_KEYS.secrets]: secrets, ...spec.sections });
  return { spec, kv, env: { KV: kv } as never };
}
type Worker = ReturnType<typeof worker>;

const stored = (w: Worker, key: string) => {
  const raw = w.kv.store.get(key);
  return raw === undefined ? undefined : JSON.parse(raw);
};

function call(w: Worker, path: string, init: RequestInit = {}, securePath = w.spec.path): Promise<Response> {
  const headers = new Headers(init.headers as Record<string, string> | undefined);
  if (!headers.has('Authorization') && !headers.has('Cookie')) headers.set('Authorization', `Bearer ${w.spec.token}`);
  return route(new Request(`https://${HOST}/${securePath}/api/${path}`, { ...init, headers }), w.env);
}

async function exportFrom(w: Worker, withSecrets = false): Promise<Record<string, any>> {
  const res = await call(w, `backup${withSecrets ? '?includeSecrets=1' : ''}`);
  expect(res.status).toBe(200);
  return ((await res.json()) as { body: Record<string, any> }).body;
}

async function restore(w: Worker, file: unknown, query = '', init: RequestInit = {}) {
  const res = await call(w, `backup/restore${query}`, {
    method: 'POST', body: typeof file === 'string' ? file : JSON.stringify(file), ...init,
  });
  return { res, json: (await res.json()) as { success: boolean; message: string; body: Record<string, any> } };
}

// The SNI's letter case is drawn afresh on every render (edge/nodes.ts), so
// two renders of one Worker are compared with it folded.
async function subLinks(w: Worker, securePath = w.spec.path): Promise<string> {
  const res = await route(new Request(`https://${HOST}/${securePath}/sub/?format=links`), w.env);
  expect(res.status).toBe(200);
  return (await res.text()).replace(/sni=[^&#\s]+/g, (m) => m.toLowerCase());
}

async function signIn(w: Worker, password: string, securePath = w.spec.path): Promise<string> {
  const res = await route(new Request(`https://${HOST}/${securePath}/api/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }),
  }), w.env);
  expect(res.status).toBe(200);
  return (res.headers.get('Set-Cookie') ?? '').split(';')[0];
}

// DoH for the Worker's own host answers one documentation address; nothing
// else in these tests may reach the network.
const realFetch = globalThis.fetch;
beforeEach(() => {
  resetThrottle();
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.includes('type=A') && !url.includes('type=AAAA')) return Response.json({ Answer: [{ type: 1, data: '192.0.2.1' }] });
    if (url.includes('type=AAAA')) return Response.json({ Answer: [] });
    return new Response('not in this test', { status: 503 });
  }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('export', () => {
  test('masks every credential and leaves out secrets and secret sections by default', async () => {
    const b = await exportFrom(worker(SOURCE));
    expect(b.format).toBe('forgeedge-backup');
    expect(b.version).toBe(1);
    expect(b.secretsIncluded).toBe(false);
    for (const k of ['vlessUUID', 'trojanPassword', 'wsPathSalt', 'telegramBotToken', 'externalSubs']) {
      expect(b.config[k]).toBe(MASK);
    }
    expect(b.config.backend.url).toBe(MASK);
    expect(b.config.backend.token).toBe(MASK);
    // Nothing there to hide: an empty value stays readable as "none".
    expect(b.config.chainProxy).toBe('');
    expect(b.config.backend.urls).toEqual([]);
    expect(b.config.subTitle).toBe('Family');
    expect(b.secrets).toBeUndefined();
    expect(b.warp).toBeUndefined();
    expect(b.external).toBeUndefined();
    expect(b.cleanIPs.entries).toEqual(['192.0.2.20', '192.0.2.21']);

    const text = JSON.stringify(b);
    for (const secret of ['trojan-pass-source', 'salt-source', 'backend-token-source', 'token-source', SOURCE.token, SOURCE.path, 'yAnz5TF']) {
      expect(text).not.toContain(secret);
    }
  });

  test('with includeSecrets=1 carries the sign-in secrets and every section, but never the session key', async () => {
    const b = await exportFrom(worker(SOURCE), true);
    expect(b.secretsIncluded).toBe(true);
    expect(b.config.vlessUUID).toBe(SOURCE.cfg.vlessUUID);
    expect(b.config.backend.token).toBe('backend-token-source');
    expect(Object.keys(b.secrets).sort()).toEqual(['adminHash', 'adminSalt', 'feedPushToken', 'securePath']);
    expect(b.secrets.securePath).toBe(SOURCE.path);
    expect(b.warp).toHaveLength(1);
    expect(b.external.nodes).toHaveLength(1);
    expect(JSON.stringify(b)).not.toContain('session-key-');
  });

  test('is not cached, and needs a session or the deploy token', async () => {
    const w = worker(SOURCE);
    expect((await call(w, 'backup')).headers.get('Cache-Control')).toBe('no-store');
    expect((await call(w, 'backup', { headers: { Cookie: 'forgeedge_session=forged.sig' } })).status).toBe(401);
    expect((await call(w, 'backup?includeSecrets=1', { headers: { Authorization: 'Bearer wrong-token-0123456789' } })).status).toBe(401);
    const cookie = await signIn(w, SOURCE.password);
    expect((await call(w, 'backup', { headers: { Cookie: cookie } })).status).toBe(200);
  });

  test('omits a section that is not stored, and fails rather than drop one it cannot read', async () => {
    const w = worker({ ...SOURCE, sections: {} });
    const b = await exportFrom(w, true);
    expect('cleanIPs' in b || 'warp' in b || 'external' in b).toBe(false);

    w.kv.store.set(KV_KEYS.warp, '{not json');
    const res = await call(w, 'backup?includeSecrets=1');
    expect(res.status).toBe(500);
  });
});

describe('restore refuses a bad file whole', () => {
  test('not JSON, not a backup, or a newer format', async () => {
    const w = worker(TARGET);
    expect((await restore(w, '{oops')).res.status).toBe(400);
    expect((await restore(w, { hello: 1 })).json.message).toContain('not a ForgeEdge backup');
    const newer = { ...(await exportFrom(w)), version: 2 };
    expect((await restore(w, newer)).json.message).toContain('update it first');
    expect(w.kv.puts).toBe(0);
  });

  test('past the size cap, declared or streamed', async () => {
    const w = worker(TARGET);
    const big = 'x'.repeat(MAX_BACKUP_BYTES + 1);
    expect((await restore(w, big, '', { headers: { 'Content-Length': String(big.length) } })).res.status).toBe(413);
    const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(big)); c.close(); } });
    const res = await call(w, 'backup/restore', { method: 'POST', body: stream });
    expect(res.status).toBe(413);
    expect(w.kv.puts).toBe(0);
  });

  test('a config that fails validation writes nothing, not even the valid sections', async () => {
    const w = worker(TARGET);
    const file = await exportFrom(worker(SOURCE), true);
    file.config.ports = [];
    const { res, json } = await restore(w, file);
    expect(res.status).toBe(400);
    expect(json.message).toContain('ports must not be empty');
    expect(w.kv.puts).toBe(0);
    expect(stored(w, KV_KEYS.warp)).toBeUndefined();
  });

  test('a type slip a hand edit makes is caught', async () => {
    const w = worker(TARGET);
    const file = await exportFrom(w);
    file.config.ports = ['443'];
    file.config.limits.enabled = 'true';
    file.config.udpNoises = [{ type: 'rand', packet: '50-100', delay: '1-5' }];
    const { json } = await restore(w, file);
    expect(json.body.errors).toEqual(expect.arrayContaining([
      'config: ports[0] must be a number', 'config: limits.enabled must be a boolean',
      'config: udpNoises[0].count must be a number',
    ]));
    expect(w.kv.puts).toBe(0);
  });

  test('a malformed section refuses the restore even when the config is fine', async () => {
    const w = worker(TARGET);
    const file = await exportFrom(worker(SOURCE), true);
    file.cleanIPs.entries.push('not a host!');
    file.external.nodes.push({ protocol: 'vless', address: '192.0.2.51' });
    file.warp[0].privateKey = '';
    const { json } = await restore(w, file);
    expect(json.body.errors).toEqual([
      'cleanIPs.entries[2] is not a host or IP',
      'warp[0] is not a WARP account (privateKey, publicKey, warpIPv6, reserved)',
      'external.nodes[1] is not a node',
    ]);
    expect(w.kv.puts).toBe(0);
  });

  test('secrets cannot be restored from a file that has none, or that masks them', async () => {
    const w = worker(TARGET);
    const redacted = await exportFrom(worker(SOURCE));
    expect((await restore(w, redacted, '?restoreSecrets=1')).json.message).toContain('exported without secrets');

    const full = await exportFrom(worker(SOURCE), true);
    full.config.trojanPassword = MASK;
    full.secrets.adminHash = MASK;
    const { json } = await restore(w, full, '?restoreSecrets=1');
    expect(json.body.errors).toEqual(expect.arrayContaining([
      'config.trojanPassword is masked, but the file says it carries secrets',
      'secrets are masked, but the file says it carries them',
    ]));
    expect(w.kv.puts).toBe(0);
  });

  test('a setting that needs a masked credential the target lacks says which', async () => {
    const w = worker({ ...TARGET, cfg: { ...TARGET.cfg, backend: defaultConfig().backend } });
    const file = await exportFrom(worker(SOURCE));
    file.config.backend.enabled = true;
    const { json } = await restore(w, file);
    expect(json.message).toContain('backend.enabled requires backend.url');
    expect(json.message).toContain('backend.url is masked in the file and this Worker has none');
  });
});

describe('preview', () => {
  test('summarises the change and writes nothing', async () => {
    const w = worker(TARGET);
    const { res, json } = await restore(w, await exportFrom(worker(SOURCE), true), '?preview=1');
    expect(res.status).toBe(200);
    expect(json.body.applied).toBe(false);
    const s = json.body.summary;
    expect(s.secretsIncluded).toBe(true);
    expect(s.identity).toBe('keep');
    expect(s.configChanges).toEqual(expect.arrayContaining(['subTitle', 'cleanIPs', 'backend.url', 'backend.token', 'telegramBotToken']));
    expect(s.configChanges).not.toContain('vlessUUID');
    expect(s.sections).toEqual([
      { name: 'cleanIPs', action: 'replace', incoming: 2, current: 1 },
      { name: 'warp', action: 'replace', incoming: 1, current: null },
      { name: 'external', action: 'replace', incoming: 1, current: null },
      { name: 'users', action: 'keep', incoming: null, current: null },
    ]);
    expect(s.writes).toBe(4);
    expect(w.kv.puts).toBe(0);
  });

  test('with the secrets option, names what breaks', async () => {
    const w = worker(TARGET);
    const s = (await restore(w, await exportFrom(worker(SOURCE), true), '?preview=1&restoreSecrets=1')).json.body.summary;
    expect(s.identity).toBe('replace');
    expect(s.securePathChanges && s.deployTokenChanges && s.passwordChanges && s.clientIdentityChanges).toBe(true);
    expect(s.writes).toBe(5);
    expect(w.kv.puts).toBe(0);
  });
});

describe('apply', () => {
  test('a file without secrets brings back the settings after a bad edit, in one write', async () => {
    const w = worker(SOURCE);
    const file = await exportFrom(w);
    const before = await subLinks(w);
    const broken = { ...stored(w, KV_KEYS.config), subTitle: 'Oops', ports: [443] };
    expect((await call(w, 'config', { method: 'PUT', body: JSON.stringify(broken) })).status).toBe(200);
    expect(await subLinks(w)).not.toBe(before);

    const puts = w.kv.puts;
    const { json } = await restore(w, file);
    expect(json.body.written).toEqual(['config']);
    expect(w.kv.puts - puts).toBe(1);
    expect(stored(w, KV_KEYS.config).subTitle).toBe('Family');
    expect(stored(w, KV_KEYS.config).trojanPassword).toBe('trojan-pass-source');
    expect(await subLinks(w)).toBe(before);
  });

  test('restoring what is already there writes nothing', async () => {
    const w = worker(SOURCE);
    const { json } = await restore(w, await exportFrom(w, true));
    expect(json.message).toContain('Nothing to restore');
    expect(json.body.written).toEqual([]);
    expect(w.kv.puts).toBe(0);
  });

  test('a file without secrets never touches the target\'s identity, credentials or sign-in', async () => {
    const w = worker(TARGET);
    const secretsBefore = stored(w, KV_KEYS.secrets);
    await restore(w, await exportFrom(worker(SOURCE)));
    const cfg = stored(w, KV_KEYS.config);
    expect(cfg.subTitle).toBe('Family');
    expect(cfg.vlessUUID).toBe(TARGET.cfg.vlessUUID);
    expect(cfg.wsPathSalt).toBe('salt-target');
    expect(cfg.backend.url).toBe('https://other.example.net/forgeedge');
    expect(cfg.externalSubs).toEqual([]);
    expect(stored(w, KV_KEYS.secrets)).toEqual(secretsBefore);
    expect(stored(w, KV_KEYS.cleanIPs).entries).toEqual(['192.0.2.20', '192.0.2.21']);
    expect(stored(w, KV_KEYS.warp)).toBeUndefined();
  });

  test('a full file without the secrets option takes credentials and sections but keeps identity', async () => {
    const w = worker(TARGET);
    await restore(w, await exportFrom(worker(SOURCE), true));
    const cfg = stored(w, KV_KEYS.config);
    expect(cfg.backend.token).toBe('backend-token-source');
    expect(cfg.externalSubs).toEqual(['https://sub.example.com/sub/token-source']);
    expect(cfg.vlessUUID).toBe(TARGET.cfg.vlessUUID);
    expect(cfg.trojanPassword).toBe('trojan-pass-target');
    expect(stored(w, KV_KEYS.secrets).securePath).toBe(TARGET.path);
    expect(stored(w, KV_KEYS.warp)).toEqual(SOURCE.sections![KV_KEYS.warp]);
    expect(stored(w, KV_KEYS.external)).toEqual(SOURCE.sections![KV_KEYS.external]);
  });

  test('round trip: a full restore with secrets rebuilds the source Worker', async () => {
    const source = worker(SOURCE);
    const target = worker(TARGET);
    const expected = await subLinks(source);
    const cookie = await signIn(target, TARGET.password);

    const { json, res } = await restore(target, await exportFrom(source, true), '?restoreSecrets=1', {
      headers: { Cookie: cookie },
    });
    expect(json.success).toBe(true);
    expect(json.body.written).toEqual(['cleanIPs', 'warp', 'external', 'config', 'secrets']);
    expect(json.body.panel).toBe(`https://${HOST}/${SOURCE.path}/panel`);

    expect(stored(target, KV_KEYS.config)).toEqual(stored(source, KV_KEYS.config));
    const s = stored(target, KV_KEYS.secrets);
    const was = stored(source, KV_KEYS.secrets);
    expect([s.securePath, s.feedPushToken, s.adminSalt, s.adminHash]).toEqual([was.securePath, was.feedPushToken, was.adminSalt, was.adminHash]);
    // A fresh session key: the target's old sessions end, the caller gets a new cookie.
    expect(s.sessionKey).not.toBe(`session-key-${TARGET.path}`);
    const fresh = (res.headers.get('Set-Cookie') ?? '').split(';')[0];
    expect((await call(target, 'config', { headers: { Cookie: fresh } }, SOURCE.path)).status).toBe(200);
    expect((await call(target, 'config', { headers: { Cookie: cookie } }, SOURCE.path)).status).toBe(401);

    // Same subscription at the source's path, the old path is gone, and the
    // source's password and deploy token now open the target.
    expect(await subLinks(target, SOURCE.path)).toBe(expected);
    expect((await route(new Request(`https://${HOST}/${TARGET.path}/sub/`), target.env)).status).toBe(404);
    await signIn(target, SOURCE.password, SOURCE.path);
    expect((await call(target, 'status', { headers: { Authorization: `Bearer ${SOURCE.token}` } }, SOURCE.path)).status).toBe(200);
  });

  test('a file carrying a section this version does not store is accepted and that section skipped', async () => {
    const w = worker(TARGET);
    const file = { ...(await exportFrom(worker(SOURCE))), health: [{ id: 'h1' }, { id: 'h2' }] };
    const { json } = await restore(w, file);
    expect(json.success).toBe(true);
    expect(json.body.summary.sections).toContainEqual({ name: 'health', action: 'skip', incoming: 2, current: null });
    expect([...w.kv.store.keys()].some((k) => k.includes('health'))).toBe(false);
  });

  test('local users travel in a full file, and the restored doc gets a fresh usersRev', async () => {
    const users = {
      v: 1, rev: 'l.source',
      users: [mintUser('aaaaaaaaaa', 'ana', { limitGB: 5 }, Date.UTC(2026, 9, 1))],
    };
    const source = worker({ ...SOURCE, cfg: { ...SOURCE.cfg, usersRev: 'l.source' }, sections: { ...SOURCE.sections, [KV_KEYS.users]: users } });
    const redacted = await exportFrom(source);
    expect(redacted.users).toBeUndefined();
    const full = await exportFrom(source, true);
    expect(full.users.users[0].name).toBe('ana');

    const w = worker(TARGET);
    const { json } = await restore(w, full);
    expect(json.body.written).toContain('users');
    const rev = stored(w, KV_KEYS.config).usersRev;
    expect(rev).toMatch(/^l\./);
    expect(rev).not.toBe('l.source');
    expect(stored(w, KV_KEYS.users)).toEqual({ ...users, rev });

    const broken = structuredClone(full);
    broken.users.users[0].uuid = '';
    expect((await restore(w, broken)).json.message).toContain('users[0]');
  });

  test('the API envelope a curl download saves is taken as the file', async () => {
    const w = worker(TARGET);
    const envelope = await (await call(worker(SOURCE), 'backup')).json();
    expect((await restore(w, envelope)).json.success).toBe(true);
    expect(stored(w, KV_KEYS.config).subTitle).toBe('Family');
  });

  test('a write that fails part-way says what was written and leaves the sign-in alone', async () => {
    const w = worker(TARGET);
    w.kv.failAfter = 1;
    const { res, json } = await restore(w, await exportFrom(worker(SOURCE), true), '?restoreSecrets=1');
    expect(res.status).toBe(500);
    expect(json.message).toContain('Restore stopped after writing cleanIPs');
    expect(stored(w, KV_KEYS.secrets).securePath).toBe(TARGET.path);
  });
});

describe('validateTypes', () => {
  test('passes the defaults and a Go nil list, flags a scalar where a list belongs', () => {
    expect(validateTypes(defaultConfig())).toEqual([]);
    expect(validateTypes({ ...defaultConfig(), cleanIPs: null as never })).toEqual([]);
    expect(validateTypes({ ...defaultConfig(), proxyIPs: '192.0.2.1' as never })).toEqual(['proxyIPs must be a list']);
  });
});

describe('panel', () => {
  const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
  const fieldsFlat = () => GROUPS.flatMap((g) => g.fields);
  const client = new Function('esc', 'fieldsFlat', statsScript() + backupScript() + '; return { bkSummaryHTML };')(
    esc, fieldsFlat) as { bkSummaryHTML: (s: unknown) => string };

  test('the inline script parses with the backup controls in it', () => {
    const html = panelHTML('secret-path', false);
    const script = html.slice(html.indexOf('<script>') + 8, html.lastIndexOf('</script>'));
    expect(() => new Function(script)).not.toThrow();
    expect(script).toContain('wireBackupPane();');
  });

  test('the preview names what breaks and labels changed settings', () => {
    const html = client.bkSummaryHTML({
      createdAt: '2026-10-24T00:00:00.000Z', appVersion: '0.1.0', secretsIncluded: true,
      configChanges: ['subTitle', 'someFutureKey'], identity: 'replace',
      securePathChanges: true, deployTokenChanges: true, passwordChanges: false, clientIdentityChanges: true,
      sections: [{ name: 'warp', action: 'replace', incoming: 2, current: 1 }, { name: 'users', action: 'skip', incoming: 3, current: null }],
      writes: 4,
    });
    expect(html).toContain('مسیر امن عوض می‌شود');
    expect(html).toContain('توکن استقرار عوض می‌شود');
    expect(html).toContain('<code>someFutureKey</code>');
    expect(html).toContain('حساب‌های WARP: جایگزین می‌شود');
    expect(html).toContain('<li class="warn">کاربران');
    expect(html).not.toContain('رمز پنل همان');
  });
});
