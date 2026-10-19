// Same table as Go's internal/protocol/model/earlydata_test.go — the two
// implementations must agree case for case.
import { describe, expect, test } from 'bun:test';
import { linkPath } from '../src/model/earlydata';
import type { Transport } from '../src/model/node';
import { nodeURI } from '../src/export/uri';
import { xrayOutbound } from '../src/export/xray';

const cases: [string, Transport, string][] = [
  ['ws with early data appends ed', { network: 'ws', path: '/vl/abc', early_data: 2560 }, '/vl/abc?ed=2560'],
  ['explicit standard header still appends', { network: 'ws', path: '/x', early_data: 2048, ed_header: 'Sec-WebSocket-Protocol' }, '/x?ed=2048'],
  ['header match is case-insensitive', { network: 'ws', path: '/x', early_data: 2048, ed_header: 'sec-websocket-protocol' }, '/x?ed=2048'],
  ['existing query gets &ed', { network: 'ws', path: '/x?a=1', early_data: 2048 }, '/x?a=1&ed=2048'],
  ['never appended twice', { network: 'ws', path: '/x?ed=999', early_data: 2048 }, '/x?ed=999'],
  ['empty path becomes / with ed', { network: 'ws', early_data: 2048 }, '/?ed=2048'],
  ['no early data leaves path alone', { network: 'ws', path: '/x' }, '/x'],
  ['a custom header cannot be expressed as ed', { network: 'ws', path: '/x', early_data: 2048, ed_header: 'X-Early' }, '/x'],
  ['httpupgrade is untouched', { network: 'httpupgrade', path: '/x', early_data: 2048 }, '/x'],
  ['empty path without early data stays empty', { network: 'ws' }, ''],
];

describe('linkPath mirrors Go LinkPath', () => {
  for (const [name, t, want] of cases) test(name, () => expect(linkPath(t)).toBe(want));
});

describe('exports carry ws early data', () => {
  const node = {
    tag: 'n', remark: 'n', protocol: 'vless', address: 'w.example', port: 443,
    uuid: '11111111-2222-4333-8444-555555555555',
    transport: { network: 'ws', path: '/vl/abc', host: 'w.example', early_data: 2560, ed_header: 'Sec-WebSocket-Protocol' },
    security: { type: 'tls', server_name: 'w.example', alpn: ['http/1.1'], fingerprint: 'chrome' },
  } as never;

  test('vless:// link path includes ed=2560', () => {
    const uri = nodeURI(node);
    const path = new URL(uri.replace(/^vless:/, 'http:')).searchParams.get('path');
    expect(path).toBe('/vl/abc?ed=2560');
  });

  test('xray outbound: ed in the path, no ignored v2fly fields, host set', () => {
    const out = xrayOutbound(node) as { streamSettings: { wsSettings: Record<string, unknown> } };
    const ws = out.streamSettings.wsSettings;
    expect(ws.path).toBe('/vl/abc?ed=2560');
    expect(ws.maxEarlyData).toBeUndefined();
    expect(ws.earlyDataHeaderName).toBeUndefined();
    expect(ws.host).toBe('w.example');
  });
});
