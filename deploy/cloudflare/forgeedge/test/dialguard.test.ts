/**
 * The outbound-target guard. An over-broad range would silently break a real
 * site, so every refused range is pinned here together with the addresses just
 * outside it.
 */

import { describe, expect, test } from 'bun:test';
import { dialGuard } from '../src/protocols/dialguard';
import { retryTargets, hasRelay } from '../src/protocols/retry';
import { toNAT64, ipv6ToGroups } from '../src/common/net';
import { validateConfig } from '../src/config/validate';
import { migrateConfig } from '../src/config/store';
import { defaultConfig } from '../src/config/schema';

const refused = (address: string, port = 443, opts = {}) => !dialGuard(address, port, opts).ok;

describe('dial guard: ports', () => {
  test('port 25 is refused always, whatever the host', () => {
    expect(dialGuard('mail.example.com', 25)).toEqual({ ok: false, reason: 'port 25 (SMTP)' });
    expect(refused('192.0.2.1', 25)).toBe(true);
    expect(refused('mail.example.com', 25, { blockMailSubmission: false })).toBe(true);
  });

  test('465 and 587 are refused only when mail submission is blocked', () => {
    for (const port of [465, 587]) {
      expect(refused('mail.example.com', port)).toBe(false);
      expect(refused('mail.example.com', port, { blockMailSubmission: true })).toBe(true);
    }
  });

  test('ordinary ports pass, and a port no socket can have is refused', () => {
    for (const port of [80, 443, 2053, 8443, 993, 24, 26]) expect(refused('example.com', port)).toBe(false);
    expect(refused('example.com', 0)).toBe(true);
    expect(refused('example.com', 65536)).toBe(true);
  });
});

describe('dial guard: IPv4 literals', () => {
  test('every non-public range is refused, edges included', () => {
    for (const ip of [
      '0.0.0.0', '0.255.255.255',
      '10.0.0.1', '10.255.255.255',
      '100.64.0.0', '100.127.255.255',
      '127.0.0.1', '127.255.255.254',
      '169.254.0.1', '169.254.169.254',
      '172.16.0.1', '172.31.255.255',
      '192.168.0.1', '192.168.255.255',
      '224.0.0.1', '239.255.255.250',
      '240.0.0.1', '255.255.255.255',
    ]) expect([ip, refused(ip)]).toEqual([ip, true]);
  });

  test('the neighbours of each range pass', () => {
    for (const ip of [
      '1.0.0.0', '9.255.255.255', '11.0.0.0',
      '100.63.255.255', '100.128.0.0',
      '126.255.255.255', '128.0.0.0',
      '169.253.255.255', '169.255.0.0',
      '172.15.255.255', '172.32.0.0',
      '192.167.255.255', '192.169.0.0',
      '223.255.255.255',
      '192.0.2.1', '198.51.100.1', '203.0.113.1',
    ]) expect([ip, refused(ip)]).toEqual([ip, false]);
  });

  test('numeric spellings of an internal address are refused', () => {
    for (const host of ['2130706433', '0x7f000001', '0x7f.1', '0177.0.0.1', '127.1', '010.0.0.1', '127.0.0.1.']) {
      expect([host, refused(host)]).toEqual([host, true]);
    }
    // The same spellings of a public address pass: 3221225985 is 192.0.2.1.
    expect(refused('3221225985')).toBe(false);
  });

  test('names that only look numeric are left to DNS', () => {
    for (const host of ['example.com', '1.example.com', '0x.example.com', '10.0.0.1.example.com', 'a-127.example.com']) {
      expect([host, refused(host)]).toEqual([host, false]);
    }
  });
});

describe('dial guard: IPv6 literals', () => {
  test('unspecified, loopback, unique-local, link-local and multicast are refused', () => {
    for (const ip of [
      '::', '[::]', '::1', '[::1]', '0:0:0:0:0:0:0:1',
      'fc00::1', 'fdff:ffff::1', 'fe80::1', 'fe80::1%eth0', 'febf::1', 'ff02::1',
    ]) expect([ip, refused(ip)]).toEqual([ip, true]);
  });

  test('an IPv4 carried inside IPv6 is judged as that IPv4', () => {
    for (const ip of [
      '::ffff:127.0.0.1', '::ffff:7f00:1', '[::ffff:10.0.0.1]', '0:0:0:0:0:ffff:c0a8:101',
      '64:ff9b::a00:1', '::10.0.0.1',
    ]) expect([ip, refused(ip)]).toEqual([ip, true]);
    for (const ip of ['::ffff:192.0.2.1', '64:ff9b::c000:201']) expect([ip, refused(ip)]).toEqual([ip, false]);
  });

  test('a public IPv6 passes, as do the neighbours of the refused ranges', () => {
    for (const ip of ['2001:db8::1', '[2001:db8::1]', '2001:db8:0:0:0:0:0:1', 'fbff::1', 'fec0::1', 'fe00::1']) {
      expect([ip, refused(ip)]).toEqual([ip, false]);
    }
  });

  test('a NAT64 literal for a public IPv4 passes; one carrying a private IPv4 is refused', () => {
    const prefix = '[2001:db8:64::]';
    const ok = toNAT64('192.0.2.1', prefix)!;
    const bad = toNAT64('10.0.0.1', prefix)!;
    expect(refused(ok, 443, { nat64Prefixes: [prefix] })).toBe(false);
    expect(refused(bad, 443, { nat64Prefixes: [prefix] })).toBe(true);
    // Without the prefix configured it is just another 2001:db8:: address.
    expect(refused(bad)).toBe(false);
  });

  test('the parser rejects malformed literals instead of guessing', () => {
    for (const s of [':1', '1:2:3:4:5:6:7:8:9', '1::2::3', 'g::1', '::ffff:999.0.0.1', '12345::']) {
      expect([s, ipv6ToGroups(s)]).toEqual([s, null]);
    }
  });
});

describe('dial guard: names', () => {
  test('localhost and its subdomains are refused, in any case', () => {
    for (const host of ['localhost', 'LOCALHOST', 'localhost.', 'app.localhost']) {
      expect([host, refused(host)]).toEqual([host, true]);
    }
    for (const host of ['localhost.example.com', 'notlocalhost', 'mylocalhost.example.com']) {
      expect([host, refused(host)]).toEqual([host, false]);
    }
  });
});

describe('dial guard on the relay candidates', () => {
  const base = { proxyIPs: [] as string[], nat64Prefixes: [] as string[], dohUpstream: '' };

  test('a relay on port 25 or a private literal is dropped; the rest are kept in order', async () => {
    const t = await retryTargets('example.com', 443, {
      ...base, proxyIPMode: 'proxyip',
      proxyIPs: ['10.0.0.5:443', 'relay.example.com:25', 'relay.example.com:8443', '[::1]:443', '192.0.2.9'],
    });
    expect(t).toEqual([
      { address: 'relay.example.com', port: 8443 },
      { address: '192.0.2.9', port: 443 },
    ]);
  });

  test('a resolved IPv4 that is not public never becomes a NAT64 target', async () => {
    const orig = globalThis.fetch;
    globalThis.fetch = (async () => new Response(JSON.stringify({
      Answer: [{ type: 1, data: '10.0.0.1' }, { type: 1, data: '192.0.2.7' }, { type: 1, data: '127.0.0.1' }],
    }))) as unknown as typeof fetch;
    try {
      const t = await retryTargets('example.com', 443, { ...base, proxyIPMode: 'nat64', nat64Prefixes: ['[2001:db8:64::]'] });
      expect(t).toEqual([{ address: '[2001:db8:64::c000:0207]', port: 443 }]);
    } finally {
      globalThis.fetch = orig;
    }
  });

  test('hasRelay is true only for a mode with something to race', () => {
    expect(hasRelay({ ...base, proxyIPMode: 'off' })).toBe(false);
    expect(hasRelay({ ...base, proxyIPMode: 'proxyip' })).toBe(false);
    expect(hasRelay({ ...base, proxyIPMode: 'proxyip', proxyIPs: ['relay.example.com'] })).toBe(true);
    expect(hasRelay({ ...base, proxyIPMode: 'nat64' })).toBe(false);
    expect(hasRelay({ ...base, proxyIPMode: 'nat64', nat64Prefixes: ['[2001:db8:64::]'] })).toBe(true);
  });
});

describe('blockMailSubmission config', () => {
  const valid = () => ({ ...defaultConfig(), vlessUUID: '11111111-1111-4111-8111-111111111111', trojanPassword: 'x' });

  test('defaults off, and a stored config from before the key gets the default', () => {
    expect(defaultConfig().blockMailSubmission).toBe(false);
    const old = valid() as Partial<ReturnType<typeof valid>>;
    delete old.blockMailSubmission;
    expect(migrateConfig(old).blockMailSubmission).toBe(false);
  });

  test('must be a boolean', () => {
    expect(validateConfig(valid())).toEqual([]);
    expect(validateConfig({ ...valid(), blockMailSubmission: true })).toEqual([]);
    expect(validateConfig({ ...valid(), blockMailSubmission: 'yes' as unknown as boolean }))
      .toContain('blockMailSubmission must be true or false');
  });
});
