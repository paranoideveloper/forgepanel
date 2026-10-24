// The panel's operator fragment presets are the bot's, number for number. The
// Go table is the one users already apply from Telegram; a panel button for the
// same operator that set different values would undo it.
import { describe, expect, test } from 'bun:test';
import { FRAGMENT_PRESETS, fragmentPresetScript } from '../src/panel/fragmentpresets';
import { panelHTML } from '../src/panel/ui';

const GO_SOURCE = new URL('../../../../internal/edgebot/router_menu.go', import.meta.url);

/** The `fragmentPresets` map literal from the bot, parsed into the TS table's shape. */
async function goPresets() {
  const src = await Bun.file(GO_SOURCE).text();
  const start = src.indexOf('var fragmentPresets = map[string]fragmentPreset{');
  expect(start).toBeGreaterThan(-1);
  const body = src.slice(start, src.indexOf('\n}', start));
  const row = /"(\w+)":\s*\{"([^"]+)",\s*"(\d+)-(\d+)",\s*"(\d+)-(\d+)"\}/g;
  return [...body.matchAll(row)].map((m) => ({
    id: m[1], label: m[2],
    lengthMin: Number(m[3]), lengthMax: Number(m[4]), delayMin: Number(m[5]), delayMax: Number(m[6]),
  }));
}

describe('fragment presets', () => {
  test('match the bot table in internal/edgebot/router_menu.go', async () => {
    const go = await goPresets();
    expect(go).toHaveLength(5);
    const byId = (list: readonly { id: string }[]) => [...list].sort((a, b) => a.id.localeCompare(b.id));
    expect(byId(FRAGMENT_PRESETS)).toEqual(byId(go));
  });

  test('are the five operators the bot offers', () => {
    expect(FRAGMENT_PRESETS.map((p) => p.id)).toEqual(['mci', 'irancell', 'rightel', 'tci', 'gaming']);
  });

  const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
  const client = new Function('esc', 'FRAG_PRESETS', fragmentPresetScript() +
    '; return { fragmentPresetsHTML, presetMatches };')(esc, FRAGMENT_PRESETS) as {
    fragmentPresetsHTML: () => string;
    presetMatches: (p: unknown, f: unknown) => boolean;
  };

  test('render one button per preset', () => {
    const html = client.fragmentPresetsHTML();
    for (const p of FRAGMENT_PRESETS) expect(html).toContain(`data-preset="${p.id}">${esc(p.label)}</button>`);
  });

  test('a preset is lit only while the fragment settings are exactly its own and on', () => {
    const mci = FRAGMENT_PRESETS[0];
    const f = { enabled: true, packets: 'tlshello', lengthMin: 10, lengthMax: 30, delayMin: 2, delayMax: 5 };
    expect(client.presetMatches(mci, f)).toBe(true);
    expect(client.presetMatches(mci, { ...f, enabled: false })).toBe(false);
    expect(client.presetMatches(mci, { ...f, lengthMax: 31 })).toBe(false);
  });

  test('the table is in the served panel', () => {
    const html = panelHTML('secret-path', false);
    expect(html).toContain('const FRAG_PRESETS = ');
    expect(html).toContain('wireFragmentPresets();');
  });
});
