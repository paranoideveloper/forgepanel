/**
 * Proxy links (G09) and the exit's config (G08): Telegram tg://socks and
 * t.me/socks links, bare host:port, the plain proxy schemes; how `exit` is
 * validated; how proxy credentials are masked when the config is read back,
 * and that a masked value written back keeps the real one.
 */

import { describe, expect, test } from 'bun:test';
import { exitLink, maskProxyLink, MASK, parseChainProxy, parseProxyLink, ChainParseError } from '../src/edge/chain';
import { parseSubBody } from '../src/edge/external';
import { sanitizeFeed } from '../src/edge/feed';
import { validateConfig } from '../src/config/validate';
import { migrateConfig } from '../src/config/store';
import { defaultConfig, KV_KEYS } from '../src/config/schema';
import { route } from '../src/router';
import { b64EncodeUtf8 } from '../src/common/encoding';

describe('proxy links', () => {
  test('tg://socks maps to a SOCKS5 proxy with its credentials', () => {
    expect(parseProxyLink('tg://socks?server=192.0.2.5&port=1080&user=u&pass=p%40ss')).toEqual({
      kind: 'socks5', host: '192.0.2.5', port: 1080, tls: false, username: 'u', password: 'p@ss',
    });
  });

  test('https://t.me/socks is a SOCKS5 proxy, not an HTTPS proxy at t.me:443', () => {
    for (const link of [
      'https://t.me/socks?server=proxy.example.com&port=1080',
      'http://t.me/socks?server=proxy.example.com&port=1080',
      'https://telegram.me/socks/?server=proxy.example.com&port=1080',
    ]) {
      expect(parseProxyLink(link)).toEqual({ kind: 'socks5', host: 'proxy.example.com', port: 1080, tls: false });
    }
    const node = parseChainProxy('https://t.me/socks?server=proxy.example.com&port=1080&user=u&pass=p');
    expect(node.protocol).toBe('socks');
    expect(node.address).toBe('proxy.example.com');
    expect(node.port).toBe(1080);
    expect(node.security.type).toBe('none');
    expect([node.username, node.password]).toEqual(['u', 'p']);
  });

  test('a Telegram link that is not a SOCKS5 proxy is refused with a reason', () => {
    expect(() => parseProxyLink('tg://proxy?server=192.0.2.5&port=443&secret=ee00')).toThrow('MTProto');
    expect(() => parseProxyLink('https://t.me/somechannel')).toThrow('not a proxy link');
    expect(() => parseProxyLink('tg://socks?port=1080')).toThrow('no server');
    expect(() => parseProxyLink('tg://socks?server=192.0.2.5')).toThrow('no valid port');
  });

  test('a bare host:port is SOCKS5, or the kind the caller asks for', () => {
    expect(parseProxyLink('proxy.example.com:1080')).toEqual({ kind: 'socks5', host: 'proxy.example.com', port: 1080, tls: false });
    expect(parseProxyLink('192.0.2.5:3128', 'http')).toEqual({ kind: 'http', host: '192.0.2.5', port: 3128, tls: false });
    expect(parseProxyLink('[2001:db8::5]:1080')).toEqual({ kind: 'socks5', host: '2001:db8::5', port: 1080, tls: false });
    expect(parseProxyLink('u:p@proxy.example.com:1080')).toMatchObject({ username: 'u', password: 'p' });
    expect(parseChainProxy('[2001:db8::5]:1080')).toMatchObject({ protocol: 'socks', address: '[2001:db8::5]', port: 1080 });
  });

  test('things that are not a bare proxy are not taken for one', () => {
    for (const s of ['garbage', 'foo:bar', 'localhost', 'not a host:1080', '2001:db8::5:1080']) {
      expect(parseProxyLink(s)).toBeNull();
    }
    expect(() => parseProxyLink('proxy.example.com:99999')).toThrow(ChainParseError);
    expect(parseProxyLink('vless://11111111-2222-3333-4444-555555555555@a.example.com:443')).toBeNull();
  });

  test('the plain schemes, with scheme default ports and both userinfo styles', () => {
    expect(parseProxyLink('socks5://u:p@proxy.example.com')).toEqual({
      kind: 'socks5', host: 'proxy.example.com', port: 1080, tls: false, username: 'u', password: 'p',
    });
    expect(parseProxyLink(`socks://${b64EncodeUtf8('u:p')}@proxy.example.com:1081`)).toMatchObject({ username: 'u', password: 'p', port: 1081 });
    expect(parseProxyLink('http://proxy.example.com')).toMatchObject({ kind: 'http', port: 80, tls: false });
    expect(parseProxyLink('https://proxy.example.com#Exit')).toMatchObject({ kind: 'http', port: 443, tls: true, remark: 'Exit' });
    expect(parseChainProxy('https://u:p@proxy.example.com:8443').security).toMatchObject({ type: 'tls', server_name: 'proxy.example.com' });
  });

  test('external subscriptions keep bare host:port and Telegram lines', () => {
    const body = ['proxy.example.com:1080', 'tg://socks?server=192.0.2.5&port=1081', '# a comment', 'garbage'].join('\n');
    const nodes = parseSubBody(body, new Set());
    expect(nodes.map((n) => `${n.protocol} ${n.address}:${n.port}`)).toEqual([
      'socks proxy.example.com:1080', 'socks 192.0.2.5:1081',
    ]);
  });

  test('exitLink: only a link of the selected kind, and nothing when off', () => {
    expect(exitLink('socks5', 'socks5://proxy.example.com:1080')?.kind).toBe('socks5');
    expect(exitLink('http', 'proxy.example.com:3128')?.kind).toBe('http');
    expect(exitLink('http', 'socks5://proxy.example.com:1080')).toBeNull();
    expect(exitLink('off', 'socks5://proxy.example.com:1080')).toBeNull();
    expect(exitLink('socks5', 'tg://proxy?server=x&port=1')).toBeNull();
  });
});

describe('masking', () => {
  test('credentials are replaced, everything else is kept', () => {
    expect(maskProxyLink('socks5://u:p@proxy.example.com:1080')).toBe(`socks5://${MASK}@proxy.example.com:1080`);
    expect(maskProxyLink('tg://socks?server=192.0.2.5&port=1080&user=u&pass=p'))
      .toBe(`tg://socks?server=192.0.2.5&port=1080&user=${MASK}&pass=${MASK}`);
    expect(maskProxyLink('vless://11111111-2222-3333-4444-555555555555@a.example.com:443?sni=a.example.com#x'))
      .toBe(`vless://${MASK}@a.example.com:443?sni=a.example.com#x`);
    expect(maskProxyLink('vmess://eyJhZGQiOiJ4In0=')).toBe(`vmess://${MASK}`);
    expect(maskProxyLink('u:p@proxy.example.com:1080')).toBe(`${MASK}@proxy.example.com:1080`);
    for (const plain of ['', 'proxy.example.com:1080', 'http://proxy.example.com:8080/path?q=1']) {
      expect(maskProxyLink(plain)).toBe(plain);
    }
  });
});

describe('exit validation', () => {
  const cfg = (exitMode: string, exit: string, extra: Record<string, unknown> = {}) =>
    ({ ...defaultConfig(), exitMode, exit, ...extra }) as ReturnType<typeof defaultConfig>;
  const exitErrors = (c: ReturnType<typeof defaultConfig>) => validateConfig(c).filter((e) => e.startsWith('exit'));

  test('a usable exit, in each form, passes', () => {
    for (const [mode, exit] of [
      ['socks5', 'socks5://u:p@proxy.example.com:1080'], ['socks5', 'tg://socks?server=192.0.2.5&port=1080'],
      ['socks5', 'proxy.example.com:1080'], ['http', 'https://proxy.example.com'], ['http', '192.0.2.5:3128'],
      ['off', ''], ['off', 'socks5://proxy.example.com:1080'],
    ]) {
      expect(exitErrors(cfg(mode, exit))).toEqual([]);
    }
  });

  for (const [why, mode, exit, msg] of [
    ['an unknown mode', 'wireguard', 'proxy.example.com:1080', 'exitMode must be'],
    ['a mode with no exit', 'socks5', '', 'needs an exit'],
    ['a kind that does not match the mode', 'http', 'socks5://proxy.example.com:1080', 'exitMode is "http"'],
    ['something that is not a proxy link', 'socks5', 'vless://x@a.example.com:443', 'must be a socks5://'],
    ['an MTProto link', 'socks5', 'tg://proxy?server=192.0.2.5&port=443', 'MTProto'],
    ['a private address', 'socks5', '10.0.0.5:1080', 'dial guard'],
    ['loopback by name', 'socks5', 'socks5://localhost:1080', 'dial guard'],
    ['port 25', 'http', 'http://proxy.example.com:25', 'port 25'],
    ['a Cloudflare address', 'socks5', '104.16.0.1:1080', 'Cloudflare'],
    ['a username over 255 bytes', 'socks5', `socks5://${'u'.repeat(256)}:p@proxy.example.com:1080`, 'over 255 bytes'],
    ['credentials still masked', 'socks5', `socks5://${MASK}@proxy.example.com:1080`, 'enter the whole link again'],
  ] as const) {
    test(`refused: ${why}`, () => {
      expect(validateConfig(cfg(mode, exit)).join('\n')).toContain(msg);
    });
  }

  test('exitStrict must be a boolean, and is off by default and for a config stored before it', () => {
    expect(defaultConfig().exitStrict).toBe(false);
    const { exitStrict: _gone, ...older } = { ...defaultConfig(), exitMode: 'socks5', exit: 'proxy.example.com:1080' };
    const migrated = migrateConfig(older as never);
    expect(migrated.exitStrict).toBe(false);
    expect(validateConfig(migrated).filter((e) => e.startsWith('exit'))).toEqual([]);
    expect(validateConfig(cfg('off', '', { exitStrict: 'yes' })).join('\n')).toContain('exitStrict must be a boolean');
  });

  test('a chain proxy that still carries the mask is refused too', () => {
    expect(validateConfig(cfg('off', '', { chainProxy: `socks5://${MASK}@chain.example.com:1080` })).join('\n'))
      .toContain('chainProxy: its credentials were hidden');
  });
});

describe('the per-user exit in the feed', () => {
  test('a valid one is kept, anything else is dropped with a warning', () => {
    const { feed, warnings } = sanitizeFeed({
      version: 1, users: [
        { id: 'a', sub_token: 'ta', nodes: [], exit: 'tg://socks?server=192.0.2.5&port=1080' },
        { id: 'b', sub_token: 'tb', nodes: [], exit: 'not a proxy' },
        { id: 'c', sub_token: 'tc', nodes: [] },
      ],
    });
    expect(feed.users.map((u) => u.exit)).toEqual(['tg://socks?server=192.0.2.5&port=1080', undefined, undefined]);
    expect(warnings.join('\n')).toContain('user b: dropped an exit');
  });
});

describe('GET /api/config masks proxy credentials, and a masked value written back keeps the real one', () => {
  const PATH = 'abcdefghjkmnpqrs23456789';
  const TOKEN = 'deploy-push-token-0123456789';
  const EXIT = 'socks5://exituser:exit-secret@proxy.example.com:1080';
  const CHAIN = 'trojan://chain-secret@chain.example.com:443?security=tls&sni=chain.example.com';

  function env() {
    const store = new Map<string, string>([
      [KV_KEYS.config, JSON.stringify({
        ...defaultConfig(), vlessUUID: '11111111-2222-4333-8444-555555555555', trojanPassword: 't', wsPathSalt: 's',
        exitMode: 'socks5', exit: EXIT, chainProxy: CHAIN,
      })],
      [KV_KEYS.secrets, JSON.stringify({
        securePath: PATH, sessionKey: 'k', feedPushToken: TOKEN, adminSalt: 's', adminHash: 'h', createdAt: 'x', rotatedAt: 'x',
      })],
    ]);
    const kv = {
      async get(k: string, o?: { type?: string }) { const v = store.get(k); return v === undefined ? null : o?.type === 'json' ? JSON.parse(v) : v; },
      async put(k: string, v: string) { store.set(k, v); },
      async delete(k: string) { store.delete(k); },
    };
    return { env: { KV: kv } as never, stored: () => JSON.parse(store.get(KV_KEYS.config)!) };
  }
  const call = (e: never, method: string, body?: unknown) => route(new Request(`https://w.example/${PATH}/api/config`, {
    method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  }), e);

  test('read, change one field, write everything back: the secrets survive and never leave masked', async () => {
    const { env: e, stored } = env();
    const got = (await (await call(e, 'GET')).json()) as { body: Record<string, unknown> };
    expect(got.body.exit).toBe(`socks5://${MASK}@proxy.example.com:1080`);
    expect(got.body.chainProxy).toBe(`trojan://${MASK}@chain.example.com:443?security=tls&sni=chain.example.com`);
    expect(JSON.stringify(got)).not.toContain('secret');

    const res = await call(e, 'PUT', { ...got.body, fingerprint: 'firefox' });
    expect(res.status).toBe(200);
    expect(JSON.stringify(await res.json())).not.toContain('secret');
    expect(stored().exit).toBe(EXIT);
    expect(stored().chainProxy).toBe(CHAIN);
    expect(stored().fingerprint).toBe('firefox');
  });

  test('an edited link that kept the mask is refused; a whole new link is saved', async () => {
    const { env: e, stored } = env();
    const bad = await call(e, 'PUT', { ...defaultConfig(), ...stored(), exit: `socks5://${MASK}@other.example.com:1080` });
    expect(bad.status).toBe(400);
    expect(stored().exit).toBe(EXIT);

    const good = await call(e, 'PUT', { ...stored(), exit: 'socks5://new:pw@other.example.com:1080' });
    expect(good.status).toBe(200);
    expect(stored().exit).toBe('socks5://new:pw@other.example.com:1080');
  });
});
