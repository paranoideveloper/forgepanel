// Header utilities: the install manifest and icon (served under the secure path
// and nowhere else — at the root they would fingerprint the Worker), and the
// update badge fed from the cached update check.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { route } from '../src/router';
import { panelHTML } from '../src/panel/ui';
import { KV_KEYS, defaultConfig } from '../src/config/schema';
import { legacyPasswordHash } from '../src/common/password';
import { cachedUpdateView, newerVersion } from '../src/deploy/cloudflare';
import { VERSION } from '../src/version';

const PATH = 'abcdefghjkmnpqrs23456789';
const TOKEN = 'deploy-push-token-0123456789';

function makeKV(seed: Record<string, unknown>) {
  const store = new Map<string, string>();
  for (const [k, v] of Object.entries(seed)) store.set(k, JSON.stringify(v));
  return {
    async get(key: string, opts?: { type?: string }) {
      const raw = store.get(key);
      if (raw === undefined) return null;
      return opts?.type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) { store.set(key, value); },
    async delete(key: string) { store.delete(key); },
  };
}

function freshEnv(extra: Record<string, unknown> = {}) {
  const cfg = { ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't', wsPathSalt: 's' };
  const secrets = {
    securePath: PATH, sessionKey: 'session-key-1', feedPushToken: TOKEN,
    adminSalt: 'salt', adminHash: legacyPasswordHash('salt', 'owner-password-123'), createdAt: 'x', rotatedAt: 'x',
  };
  return { KV: makeKV({ [KV_KEYS.config]: cfg, [KV_KEYS.secrets]: secrets, ...extra }) } as never;
}

const get = (path: string) => new Request(`https://w.example${path}`);

describe('install manifest and icon', () => {
  test('the manifest is served under the secure path and points only there', async () => {
    const res = await route(get(`/${PATH}/manifest.webmanifest`), freshEnv());
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toContain('application/manifest+json');
    const m = (await res.json()) as { start_url: string; scope: string; icons: { src: string }[] };
    expect(m.start_url).toBe(`/${PATH}/panel`);
    expect(m.scope).toBe(`/${PATH}/`);
    expect(m.icons.length).toBeGreaterThan(0);
    for (const icon of m.icons) expect(icon.src.startsWith(`/${PATH}/`)).toBe(true);
    expect(JSON.stringify(m)).not.toMatch(/https?:/); // nothing external
  });

  test('nothing app-like is served at the root: every probe gets the same decoy 404', async () => {
    const env = freshEnv();
    const decoy = await route(get('/definitely-not-a-route'), env);
    const decoyBody = await decoy.text();
    for (const p of ['/manifest.webmanifest', '/icon.svg', '/icon.png', '/favicon.ico',
      '/site.webmanifest', '/manifest.json', '/apple-touch-icon.png', `/${PATH}x/manifest.webmanifest`]) {
      const res = await route(get(p), env);
      expect(res.status, p).toBe(404);
      expect(await res.text(), p).toBe(decoyBody);
    }
  });

  test('the SVG icon is self-contained', async () => {
    const res = await route(get(`/${PATH}/icon.svg`), freshEnv());
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toBe('image/svg+xml');
    const svg = await res.text();
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg).not.toMatch(/href|<image|<script|url\(/i);
  });

  test('the PNG icon is a valid 192x192 image of the same design', async () => {
    const res = await route(get(`/${PATH}/icon.png`), freshEnv());
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toBe('image/png');
    const png = new Uint8Array(await res.arrayBuffer());
    expect(Array.from(png.slice(0, 8))).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

    // Walk the chunks and check every CRC against an independent CRC-32.
    const crc = (b: Uint8Array) => {
      let c = ~0;
      for (const byte of b) { c ^= byte; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); }
      return ~c >>> 0;
    };
    const view = new DataView(png.buffer);
    const chunks: Record<string, Uint8Array> = {};
    let at = 8;
    while (at < png.length) {
      const len = view.getUint32(at);
      const type = String.fromCharCode(...png.slice(at + 4, at + 8));
      expect(view.getUint32(at + 8 + len), type).toBe(crc(png.slice(at + 4, at + 8 + len)));
      chunks[type] = png.slice(at + 8, at + 8 + len);
      at += 12 + len;
    }
    expect(Object.keys(chunks)).toEqual(['IHDR', 'IDAT', 'IEND']);
    const ihdr = new DataView(chunks.IHDR.buffer, chunks.IHDR.byteOffset);
    expect([ihdr.getUint32(0), ihdr.getUint32(4), chunks.IHDR[8], chunks.IHDR[9]]).toEqual([192, 192, 8, 2]);

    const inflated = new Uint8Array(await new Response(
      new Blob([chunks.IDAT]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer());
    const stride = 1 + 192 * 3;
    expect(inflated.length).toBe(192 * stride);
    const px = (x: number, y: number) => Array.from(inflated.slice(y * stride + 1 + x * 3, y * stride + 4 + x * 3));
    expect(px(0, 0)).toEqual([0x1d, 0x68, 0xd8]);     // accent, full bleed
    expect(px(96, 96)).toEqual([255, 255, 255]);      // inside the bolt
    // Anti-aliased: some edge pixels are neither colour.
    let mixed = 0;
    for (let i = 0; i < 192 * 192; i++) {
      const r = inflated[Math.floor(i / 192) * stride + 1 + (i % 192) * 3];
      if (r !== 0x1d && r !== 255) mixed++;
    }
    expect(mixed).toBeGreaterThan(50);
  });

  test('the panel page links the manifest and icons under the secure path only', () => {
    const html = panelHTML(PATH, false);
    expect(html).toContain(`<link rel="manifest" href="/${PATH}/manifest.webmanifest">`);
    expect(html).toContain(`href="/${PATH}/icon.svg"`);
    expect(html).toContain(`<link rel="apple-touch-icon" href="/${PATH}/icon.png">`);
    expect(html).not.toMatch(/href="\/(manifest|favicon|icon|apple)/);
  });
});

describe('update badge', () => {
  // /api/status counts the subscription's entries, which resolves the Worker's
  // own host over DoH; answer that locally instead of over the network.
  const realFetch = globalThis.fetch;
  beforeEach(() => {
    globalThis.fetch = (async () => Response.json({ Answer: [] })) as unknown as typeof fetch;
  });
  afterEach(() => { globalThis.fetch = realFetch; });

  const status = async (update?: unknown) => {
    const env = freshEnv(update === undefined ? {} : { [KV_KEYS.updateCheck]: update });
    const res = await route(new Request(`https://w.example/${PATH}/api/status`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    }), env);
    expect(res.status).toBe(200);
    return ((await res.json()) as { body: { update: Record<string, unknown> | null } }).body.update;
  };

  test('status carries the cached check, judged against the running version', async () => {
    const u = await status({
      current: VERSION, latest: '99.0.0', updateAvailable: true,
      releaseURL: 'https://github.com/example/forge/releases/tag/v99.0.0', checkedAt: '2026-01-01T00:00:00Z',
    });
    expect(u).toEqual({
      updateAvailable: true, latest: '99.0.0',
      releaseURL: 'https://github.com/example/forge/releases/tag/v99.0.0', checkedAt: '2026-01-01T00:00:00Z',
    });
  });

  test('a stored "update available" that is already installed shows no badge', async () => {
    expect((await status({ current: '0.0.1', latest: VERSION, updateAvailable: true, checkedAt: 'x' }))!.updateAvailable).toBe(false);
    expect((await status({ current: '0.0.1', latest: '0.0.2', updateAvailable: true, checkedAt: 'x' }))!.updateAvailable).toBe(false);
  });

  test('no check yet, or a malformed record, means no badge', async () => {
    expect(await status()).toBeNull();
    expect(await status('garbage')).toBeNull();
    expect(await status({ latest: '<b>9</b>', updateAvailable: true })).toBeNull();
  });

  test('a release link that is not an https github.com URL never reaches the page', () => {
    for (const releaseURL of ['javascript:alert(1)', 'http://github.com/x/y', 'https://github.com.example.com/x', 'https://example.com/x']) {
      expect(cachedUpdateView({ latest: '99.0.0', releaseURL }, VERSION)!.releaseURL, releaseURL).toBeUndefined();
    }
  });

  test('versions compare numerically', () => {
    expect(newerVersion('1.10.0', '1.9.3')).toBe(true);
    expect(newerVersion('2', '1.99.99')).toBe(true);
    expect(newerVersion('1.2', '1.2.0')).toBe(false);
    expect(newerVersion('1.2.0', '1.2.1')).toBe(false);
  });

  test('the header has the badge, the copy-link button and logout, hidden until sign-in', () => {
    const html = panelHTML(PATH, false);
    expect(html).toMatch(/id="updPill"[^>]*hidden/);
    expect(html).toMatch(/id="copyUrl" hidden/);
    expect(html).toMatch(/id="logout"[^>]*hidden/);
  });
});
