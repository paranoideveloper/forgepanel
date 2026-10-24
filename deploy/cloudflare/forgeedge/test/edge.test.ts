/**
 * Backend Mode, the WARP scanner, clean-IP handling and config validation.
 *
 * The theme running through this file is the platform constraint: a Worker has
 * outbound TCP and nothing else. The tests assert that the code says so plainly
 * — that the scanner returns `measured: false` rather than a made-up latency,
 * and that the backend forwarder preserves the client's own path so the VPS
 * sees an untouched upgrade.
 */

import { describe, expect, test } from 'bun:test';
import { backendTarget } from '../src/protocols/backend';
import {
  enumerateCandidates, rank, WARP_PREFIXES, type WarpCandidate,
} from '../src/warp/scanner';
import { wireguardConf, warpNode, warpNodes, amneziaTuning } from '../src/warp/config';
import { reservedFromClientID, type WarpAccount } from '../src/warp/account';
import {
  isValidCleanEntry, parseCleanList, BUILTIN_CLEAN_HOSTS,
} from '../src/cleanip/list';
import { validateConfig } from '../src/config/validate';
import { defaultConfig, DEFAULT_WARP, type EdgeConfig } from '../src/config/schema';
import { retryTarget, retryTargets, MAX_RETRY_CANDIDATES } from '../src/protocols/retry';
import { nodeURI } from '../src/export/uri';
import { singboxOutbound } from '../src/export/singbox';

describe('Backend Mode target composition', () => {
  test('a bare backend origin keeps the client path and query', () => {
    const incoming = new URL('https://edge.workers.dev/vl/abc123?ed=2560');
    expect(backendTarget('https://vps.example.com', incoming))
      .toBe('https://vps.example.com/vl/abc123?ed=2560');
  });

  test('a backend URL with a path pins the endpoint', () => {
    const incoming = new URL('https://edge.workers.dev/vl/abc123');
    expect(backendTarget('https://vps.example.com/forgeedge', incoming))
      .toBe('https://vps.example.com/forgeedge');
  });

  test('ws:// and wss:// are rewritten to what fetch() accepts', () => {
    const incoming = new URL('https://edge.workers.dev/tr/x');
    expect(backendTarget('wss://vps.example.com', incoming)).toBe('https://vps.example.com/tr/x');
    expect(backendTarget('ws://vps.example.com:8080', incoming)).toBe('http://vps.example.com:8080/tr/x');
  });

  test('a non-URL backend yields null instead of throwing', () => {
    expect(backendTarget('not a url', new URL('https://e.dev/x'))).toBeNull();
    expect(backendTarget('', new URL('https://e.dev/x'))).toBeNull();
  });
});

describe('outbound retry strategy', () => {
  const base = { proxyIPs: [], nat64Prefixes: ['[2602:fc59:b0:64::]'], dohUpstream: '' };

  test('mode "off" has no retry — the failure is reported, not papered over', async () => {
    expect(await retryTarget('example.com', 443, { ...base, proxyIPMode: 'off' })).toBeNull();
  });

  test('mode "proxyip" targets the configured relay, carrying its port when given', async () => {
    const one = await retryTarget('example.com', 443, {
      ...base, proxyIPMode: 'proxyip', proxyIPs: ['relay.example.com:8443'],
    });
    expect(one).toEqual({ address: 'relay.example.com', port: 8443 });

    const noPort = await retryTarget('example.com', 443, {
      ...base, proxyIPMode: 'proxyip', proxyIPs: ['relay.example.com'],
    });
    expect(noPort).toEqual({ address: 'relay.example.com', port: 443 });
  });

  test('mode "proxyip" with no relays configured yields null', async () => {
    expect(await retryTarget('example.com', 443, { ...base, proxyIPMode: 'proxyip' })).toBeNull();
  });

  test('mode "nat64" maps an IPv4 destination without needing DNS', async () => {
    const t = await retryTarget('93.184.216.34', 443, { ...base, proxyIPMode: 'nat64' });
    expect(t).toEqual({ address: '[2602:fc59:b0:64::5db8:d822]', port: 443 });
  });

  test('mode "nat64" with no prefixes yields null', async () => {
    expect(await retryTarget('1.2.3.4', 443, { ...base, proxyIPMode: 'nat64', nat64Prefixes: [] })).toBeNull();
  });

  test('mode "nat64" uses the FIRST prefix, not a random one (best-first ordering)', async () => {
    const prefixes = ['[2602:fc59:11:64::]', '[2602:fc59:b0:64::]', '[2a02:898:146:64::]'];
    // Deterministic across repeats: always the first prefix's mapping.
    for (let i = 0; i < 5; i++) {
      const t = await retryTarget('1.2.3.4', 443, { ...base, proxyIPMode: 'nat64', nat64Prefixes: prefixes });
      expect(t).toEqual({ address: '[2602:fc59:11:64::0102:0304]', port: 443 });
    }
  });
});

describe('outbound retry — multiple candidates (happy-eyeballs walk)', () => {
  const base = { proxyIPs: [], nat64Prefixes: [] as string[], dohUpstream: '' };

  test('mode "off" yields an empty candidate list', async () => {
    expect(await retryTargets('example.com', 443, { ...base, proxyIPMode: 'off' })).toEqual([]);
  });

  test('mode "proxyip" lists every configured relay in order, carrying ports', async () => {
    const t = await retryTargets('example.com', 443, {
      ...base, proxyIPMode: 'proxyip', proxyIPs: ['a.example.com:8443', 'b.example.com'],
    });
    expect(t).toEqual([
      { address: 'a.example.com', port: 8443 },
      { address: 'b.example.com', port: 443 },
    ]);
  });

  test('mode "nat64" fans an IPv4 destination across EVERY prefix (no DNS needed)', async () => {
    const prefixes = ['[2602:fc59:11:64::]', '[2602:fc59:b0:64::]'];
    const t = await retryTargets('1.2.3.4', 443, { ...base, proxyIPMode: 'nat64', nat64Prefixes: prefixes });
    expect(t).toEqual([
      { address: '[2602:fc59:11:64::0102:0304]', port: 443 },
      { address: '[2602:fc59:b0:64::0102:0304]', port: 443 },
    ]);
  });

  test('candidate list is capped so a long prefix list cannot stall the walk', async () => {
    const prefixes = Array.from({ length: 20 }, (_, i) => `[2602:fc59:${i}:64::]`);
    const t = await retryTargets('1.2.3.4', 443, { ...base, proxyIPMode: 'nat64', nat64Prefixes: prefixes });
    expect(t.length).toBe(MAX_RETRY_CANDIDATES);
  });

  test('nat64 with no prefixes yields an empty list', async () => {
    expect(await retryTargets('1.2.3.4', 443, { ...base, proxyIPMode: 'nat64' })).toEqual([]);
  });
});

describe('WARP endpoint scanner', () => {
  test('candidates are well-formed host:port pairs from the published prefixes', () => {
    const c = enumerateCandidates(28);
    expect(c).toHaveLength(28);
    for (const { endpoint } of c) {
      const [host, port] = endpoint.split(':');
      expect(WARP_PREFIXES.some((p) => host.startsWith(p + '.'))).toBe(true);
      const last = Number(host.split('.')[3]);
      expect(last).toBeGreaterThanOrEqual(1);
      expect(last).toBeLessThanOrEqual(254);
      expect(Number(port)).toBeGreaterThan(0);
    }
  });

  test('candidates are unique and spread across every prefix', () => {
    const c = enumerateCandidates(28);
    expect(new Set(c.map((x) => x.endpoint)).size).toBe(28);
    const prefixes = new Set(c.map((x) => x.endpoint.split('.').slice(0, 3).join('.')));
    // A single blocked /24 must not be able to kill the whole list.
    expect(prefixes.size).toBe(WARP_PREFIXES.length);
  });

  test('enumeration is deterministic per seed and differs across seeds', () => {
    expect(enumerateCandidates(10, 'a')).toEqual(enumerateCandidates(10, 'a'));
    expect(enumerateCandidates(10, 'a')).not.toEqual(enumerateCandidates(10, 'b'));
  });

  test('unmeasured candidates never carry a latency — no invented numbers', () => {
    for (const c of enumerateCandidates(20)) {
      expect(c.measured).toBe(false);
      expect(c.latencyMs).toBeUndefined();
    }
  });

  test('rank puts measured endpoints first, fastest first, then the rest in order', () => {
    const input: WarpCandidate[] = [
      { endpoint: 'a:1', measured: false },
      { endpoint: 'b:2', measured: true, latencyMs: 120 },
      { endpoint: 'c:3', measured: false },
      { endpoint: 'd:4', measured: true, latencyMs: 40 },
    ];
    expect(rank(input).map((c) => c.endpoint)).toEqual(['d:4', 'b:2', 'a:1', 'c:3']);
  });
});

describe('WARP / WireGuard config generation', () => {
  const account: WarpAccount = {
    privateKey: '4NyxMUme2zGv5r3QWI0hJBlNglm1J/thoCE55PK29G8=',
    publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
    warpIPv6: '2606:4700:110:8fd2:11f3:8e67:11d4:3704/128',
    reserved: 'N16D',
  };

  test('the plain conf is a standard wg-quick file with no Amnezia lines', () => {
    const conf = wireguardConf(account, 'engage.cloudflareclient.com:2408', DEFAULT_WARP, false);
    expect(conf).toContain('[Interface]');
    expect(conf).toContain(`PrivateKey = ${account.privateKey}`);
    expect(conf).toContain('Address = 172.16.0.2/32, 2606:4700:110:8fd2:11f3:8e67:11d4:3704/128');
    expect(conf).toContain('MTU = 1280');
    expect(conf).toContain('[Peer]');
    expect(conf).toContain('AllowedIPs = 0.0.0.0/0, ::/0');
    expect(conf).toContain('Endpoint = engage.cloudflareclient.com:2408');
    expect(conf).not.toContain('Jc =');
  });

  test('the pro conf adds junk packets but leaves the header magics standard', () => {
    const conf = wireguardConf(account, '162.159.192.1:2408', DEFAULT_WARP, true);
    expect(conf).toContain(`Jc = ${DEFAULT_WARP.amneziaNoiseCount}`);
    expect(conf).toContain(`Jmin = ${DEFAULT_WARP.amneziaNoiseSizeMin}`);
    expect(conf).toContain(`Jmax = ${DEFAULT_WARP.amneziaNoiseSizeMax}`);
    // Cloudflare's server is not Amnezia-aware: changing S1/S2 or H1..H4 would
    // make it drop the handshake, so only the discardable junk is used.
    expect(conf).toContain('S1 = 0');
    expect(conf).toContain('S2 = 0');
    expect(conf).toContain('H1 = 1');
    expect(conf).toContain('H4 = 4');
  });

  test('amneziaTuning keeps the safe constants regardless of the noise settings', () => {
    const t = amneziaTuning({ ...DEFAULT_WARP, amneziaNoiseCount: 12 });
    expect(t.jc).toBe(12);
    expect([t.s1, t.s2, t.h1, t.h2, t.h3, t.h4]).toEqual([0, 0, 1, 2, 3, 4]);
  });

  test('the WARP node carries the client key where every renderer reads it', () => {
    const n = warpNode(account, '162.159.192.1:2408', DEFAULT_WARP, false, 'WARP 1');
    expect(n.protocol).toBe('wireguard');
    expect(n.address).toBe('162.159.192.1');
    expect(n.port).toBe(2408);
    expect(n.wireguard?.peer_private_key).toBe(account.privateKey);
    expect(n.wireguard?.reserved).toEqual(reservedFromClientID('N16D'));
    // render/singbox.go reads peer_private_key for a client outbound.
    const sb = singboxOutbound(n) as Record<string, unknown>;
    expect(sb.private_key).toBe(account.privateKey);
    expect(sb.peer_public_key).toBe(account.publicKey);
  });

  test('the pro node is amneziawg and keeps its obfuscation parameters', () => {
    const n = warpNode(account, '162.159.192.1:2408', DEFAULT_WARP, true, 'WARP Pro');
    expect(n.protocol).toBe('amneziawg');
    expect(n.amneziawg?.jc).toBe(DEFAULT_WARP.amneziaNoiseCount);
    expect(n.amneziawg?.h1).toBe(1);
  });

  test('reserved bytes can be switched off, yielding [0,0,0]', () => {
    const n = warpNode(account, '162.159.192.1:2408', { ...DEFAULT_WARP, reservedBytes: false }, false, 'x');
    expect(n.wireguard?.reserved).toEqual([0, 0, 0]);
  });

  test('one node per configured endpoint, and each exports as a link', () => {
    const nodes = warpNodes([account], { ...DEFAULT_WARP, endpoints: ['a.example:2408', 'b.example:500'] }, false);
    expect(nodes).toHaveLength(2);
    for (const n of nodes) expect(nodeURI(n)).toStartWith('wireguard://');
  });

  test('no accounts means no nodes — never a placeholder tunnel', () => {
    expect(warpNodes([], DEFAULT_WARP, false)).toHaveLength(0);
  });

  test('reservedFromClientID decodes to exactly three bytes', () => {
    const r = reservedFromClientID('N16D');
    expect(r).toHaveLength(3);
    for (const b of r) expect(b).toBeGreaterThanOrEqual(0);
  });
});

describe('clean IP list', () => {
  test('accepts hostnames and IP literals, with or without a port', () => {
    for (const good of ['speed.cloudflare.com', '104.16.0.1', '104.16.0.1:8443',
      '[2606:4700::1]', '[2606:4700::1]:2053', 'cf.090227.xyz']) {
      expect(isValidCleanEntry(good), good).toBe(true);
    }
  });

  test('rejects anything that is not an address', () => {
    for (const bad of ['', '   ', 'not a host', 'http://example.com/', '<script>',
      'a'.repeat(300), '999.999.999.999']) {
      expect(isValidCleanEntry(bad), JSON.stringify(bad)).toBe(false);
    }
  });

  test('parses a list, skipping comments and taking the first CSV column', () => {
    const text = [
      '# comment', '// also a comment', '', '  ',
      '104.16.0.1', '104.16.0.2,120ms,fast', 'cf.example.com  ',
      'garbage entry with spaces', 'http://nope',
    ].join('\n');
    expect(parseCleanList(text)).toEqual(['104.16.0.1', '104.16.0.2', 'cf.example.com']);
  });

  test('respects the entry limit so a huge source cannot blow up KV', () => {
    const text = Array.from({ length: 5000 }, (_, i) => `104.16.${i % 256}.${(i * 7) % 256}`).join('\n');
    expect(parseCleanList(text, 500)).toHaveLength(500);
  });

  test('the built-in seeds are all valid entries', () => {
    for (const h of BUILTIN_CLEAN_HOSTS) expect(isValidCleanEntry(h), h).toBe(true);
  });
});

describe('config validation', () => {
  const base = (): EdgeConfig => ({
    ...defaultConfig(),
    vlessUUID: 'b831381d-6324-4d53-ad4f-8cda48b30811',
    trojanPassword: 'pw',
  });

  test('the default config is valid', () => {
    expect(validateConfig(base())).toEqual([]);
  });

  test('rejects a protocol the edge cannot terminate', () => {
    const errs = validateConfig({ ...base(), protocols: ['hysteria2' as never] });
    expect(errs.join(' ')).toContain('vless');
  });

  test('rejects an empty protocol or port list', () => {
    expect(validateConfig({ ...base(), protocols: [] }).length).toBeGreaterThan(0);
    expect(validateConfig({ ...base(), ports: [] }).length).toBeGreaterThan(0);
  });

  test('rejects a port Cloudflare does not front', () => {
    const errs = validateConfig({ ...base(), ports: [1234] });
    expect(errs.join(' ')).toContain('1234');
  });

  test('rejects a malformed UUID and a missing Trojan password', () => {
    expect(validateConfig({ ...base(), vlessUUID: 'nope' }).join(' ')).toContain('UUID');
    expect(validateConfig({ ...base(), trojanPassword: '' }).join(' ')).toContain('trojanPassword');
  });

  test('rejects junk in the clean-IP and CDN lists', () => {
    expect(validateConfig({ ...base(), cleanIPs: ['<script>'] }).length).toBe(1);
    expect(validateConfig({ ...base(), customCdnAddrs: ['not a host'] }).length).toBe(1);
  });

  test('rejects an unparseable chain proxy', () => {
    expect(validateConfig({ ...base(), chainProxy: 'garbage' }).join(' ')).toContain('chainProxy');
    expect(validateConfig({ ...base(), chainProxy: 'trojan://pw@c.example:443' })).toEqual([]);
  });

  test('backend mode requires a usable URL', () => {
    expect(validateConfig({
      ...base(), backend: { ...base().backend, enabled: true, url: '' },
    }).join(' ')).toContain('backend.url');
    expect(validateConfig({
      ...base(), backend: { ...base().backend, enabled: true, url: 'ftp://x' },
    }).join(' ')).toContain('backend.url');
    expect(validateConfig({
      ...base(), backend: { ...base().backend, enabled: true, url: 'wss://vps.example/ws' },
    })).toEqual([]);
  });

  test('a backend pool is validated server by server', () => {
    const pool = ['wss://be3.example/fe', 'wss://be4.example/fe'];
    expect(validateConfig({ ...base(), backend: { ...base().backend, enabled: true, urls: pool } })).toEqual([]);
    expect(validateConfig({
      ...base(), backend: { ...base().backend, enabled: true, urls: [...pool, 'nonsense'] },
    }).join(' ')).toContain('nonsense');
    expect(validateConfig({
      ...base(), backend: { ...base().backend, enabled: true, urls: pool, timeoutMs: 50 },
    }).join(' ')).toContain('timeoutMs');
    expect(validateConfig({
      ...base(), backend: { ...base().backend, enabled: true, urls: pool, strategy: 'random' as never },
    }).join(' ')).toContain('strategy');
  });

  test('a retry mode with nothing configured is rejected, not silently inert', () => {
    expect(validateConfig({ ...base(), proxyIPMode: 'proxyip', proxyIPs: [] }).length).toBe(1);
    expect(validateConfig({ ...base(), proxyIPMode: 'nat64', nat64Prefixes: [] }).length).toBe(1);
  });

  test('rejects a NAT64 prefix that is not a bracketed IPv6 prefix', () => {
    expect(validateConfig({
      ...base(), proxyIPMode: 'nat64', nat64Prefixes: ['2602:fc59:b0:64::'],
    }).join(' ')).toContain('bracketed');
  });

  test('reports every problem at once rather than stopping at the first', () => {
    const errs = validateConfig({
      ...base(), vlessUUID: 'bad', ports: [1234], cleanIPs: ['<x>'], chainProxy: 'junk',
    });
    expect(errs.length).toBeGreaterThanOrEqual(4);
  });
});

describe('decoy hygiene', () => {
  test('the decoy never forwards the panel session or bearer to the fallback site', async () => {
    const { route } = await import('../src/router');
    const seen: Headers[] = [];
    const orig = globalThis.fetch;
    globalThis.fetch = (async (req: Request) => { seen.push(new Headers(req.headers)); return new Response('site'); }) as typeof fetch;
    try {
      const kv = new Map<string, string>();
      const env = { KV: { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => { kv.set(k, v); } } } as any;
      const { loadConfig, saveConfig } = await import('../src/config/store');
      const cfg = await loadConfig(env);
      cfg.fallbackHost = 'example.org';
      await saveConfig(env, cfg);
      await route(new Request('https://w.example/some/unknown/path', {
        headers: { Cookie: 'fe_session=SECRET', Authorization: 'Bearer SECRET2', 'CF-Connecting-IP': '203.0.113.5', Accept: 'text/html' },
      }), env);
    } finally {
      globalThis.fetch = orig;
    }
    expect(seen.length).toBe(1);
    expect(seen[0].get('Cookie')).toBeNull();
    expect(seen[0].get('Authorization')).toBeNull();
    expect(seen[0].get('CF-Connecting-IP')).toBeNull();
    expect(seen[0].get('Accept')).toBe('text/html');
  });
});

describe('dialHost', () => {
  test('brackets bare IPv6 literals only', async () => {
    const { dialHost } = await import('../src/common/net');
    expect(dialHost('2001:db8::1')).toBe('[2001:db8::1]');
    expect(dialHost('[2001:db8::1]')).toBe('[2001:db8::1]');
    expect(dialHost('1.2.3.4')).toBe('1.2.3.4');
    expect(dialHost('example.com')).toBe('example.com');
  });
});

describe('Cloudflare destination classification', () => {
  test('the Worker host, *.workers.dev and *.pages.dev are Cloudflare, in any case', async () => {
    const { classifyCF } = await import('../src/cleanip/cfcidr');
    expect(classifyCF('edge.example.com', ['edge.example.com'])).toBe('the worker itself');
    expect(classifyCF('EDGE.example.com.', ['edge.example.com'])).toBe('the worker itself');
    expect(classifyCF('a.b.workers.dev')).toBe('workers.dev');
    expect(classifyCF('Site.Pages.Dev')).toBe('pages.dev');
    expect(classifyCF('workers.dev.example.com')).toBeNull();
    expect(classifyCF('example.com', ['edge.example.com', ''])).toBeNull();
  });

  test('literals inside the published ranges are Cloudflare, mapped IPv6 too', async () => {
    const { classifyCF, isCloudflareIP, CLOUDFLARE_CIDRS } = await import('../src/cleanip/cfcidr');
    for (const ip of ['104.16.0.1', '172.67.1.1', '162.159.200.1', '188.114.97.7', '198.41.200.1',
      '2606:4700::1111', '[2a06:98c0:3600::103]', '::ffff:104.16.0.1']) {
      expect([ip, classifyCF(ip)]).toEqual([ip, 'a cloudflare range']);
    }
    // The edge-IP minting list is a subset of the membership list.
    for (const cidr of CLOUDFLARE_CIDRS) expect(isCloudflareIP(cidr.split('/')[0])).toBe(true);
  });

  test('an address outside the ranges is not', async () => {
    const { classifyCF } = await import('../src/cleanip/cfcidr');
    for (const ip of ['192.0.2.1', '198.51.100.7', '104.15.255.255', '104.28.0.0', '2001:db8::1', '::ffff:192.0.2.1', 'example.com']) {
      expect([ip, classifyCF(ip)]).toEqual([ip, null]);
    }
  });
});
