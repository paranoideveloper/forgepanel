import { describe, expect, test } from 'bun:test';
import { renderXray, xrayPatterned } from '../src/export/subscription';
import { PATTERN_CS } from '../src/export/uri';
import { parsePattern } from '../src/sub';
import { defaultConfig } from '../src/config/schema';
import { validateConfig } from '../src/config/validate';

const tlsNode = {
  remark: 'edge-a', protocol: 'vless', address: 'a.example.com', port: 443,
  uuid: '11111111-1111-4111-8111-111111111111',
  transport: { type: 'ws', path: '/x', host: 'a.example.com' },
  security: { type: 'tls', sni: 'a.example.com', fingerprint: 'chrome' },
} as any;
const plainNode = { ...tlsNode, remark: 'edge-80', port: 80, security: { type: 'none' } } as any;

function outbounds(pattern: 'off' | 'only' | 'both') {
  const doc = JSON.parse(renderXray({
    cfg: defaultConfig(), title: 't', pattern,
    nodes: [{ node: tlsNode, origin: 'edge' }, { node: plainNode, origin: 'edge' }],
  }));
  return (doc.outbounds as any[]).filter((o) => o.protocol === 'vless');
}

describe('patterniha', () => {
  test('?patt= parsing: explicit values win, absent/unknown fall back to the default', () => {
    expect(parsePattern(null, 'only')).toBe('only');
    expect(parsePattern('', 'both')).toBe('both');
    expect(parsePattern('0', 'only')).toBe('off');
    expect(parsePattern('off', 'both')).toBe('off');
    expect(parsePattern('1', 'off')).toBe('only');
    expect(parsePattern('both', 'off')).toBe('both');
    expect(parsePattern('weird', 'off')).toBe('off');
  });

  test('a patterned TLS outbound carries unsafe fp, the cipher list and the two-stage finalmask', () => {
    const [o] = outbounds('only');
    const tls = o.streamSettings.tlsSettings;
    expect(tls.fingerprint).toBe('unsafe');
    expect(tls.cipherSuites).toBe(PATTERN_CS);
    const tcp = o.streamSettings.finalmask.tcp;
    expect(tcp.length).toBe(2);
    expect(tcp[0].settings.packets).toBe('tlshello');
    expect(tcp[1].settings.maxSplit).toBe('355');
  });

  test('off leaves configs untouched; only replaces TLS ones; both adds tagged copies', () => {
    const off = outbounds('off');
    expect(off.length).toBe(2);
    expect(off.some((o) => o.streamSettings?.tlsSettings?.fingerprint === 'unsafe')).toBe(false);

    const only = outbounds('only');
    expect(only.length).toBe(2); // the non-TLS one is kept as-is
    expect(only.filter((o) => o.streamSettings?.tlsSettings?.fingerprint === 'unsafe').length).toBe(1);

    const both = outbounds('both');
    expect(both.length).toBe(3);
    const tags = both.map((o) => o.tag);
    expect(new Set(tags).size).toBe(3);
    expect(tags.some((t: string) => t.endsWith(' · Patt'))).toBe(true);
  });

  test('non-TLS outbounds have no patterned form', () => {
    expect(xrayPatterned({ protocol: 'vless', streamSettings: { security: 'none' } })).toBeNull();
    expect(xrayPatterned({ protocol: 'vless', streamSettings: { security: 'reality' } })).toBeNull();
  });

  test('subPattern is validated', () => {
    const base = { ...defaultConfig(), vlessUUID: '11111111-1111-4111-8111-111111111111', trojanPassword: 'x' };
    expect(validateConfig({ ...base, subPattern: 'both' })).toEqual([]);
    expect(validateConfig({ ...base, subPattern: 'yes' as any })).toContain('subPattern must be off, only or both');
  });
});
