/**
 * TLS-fragment presets per Iranian operator: the length and delay that get
 * through each operator's DPI. A user knows which SIM or line they are on, not
 * a length range.
 *
 * THE SAME TABLE as `fragmentPresets` in internal/edgebot/router_menu.go, which
 * the bot applies from its fragment menu and its Iran mode. Change the two
 * together: test/fragment_presets.test.ts reads the Go file and fails on any
 * difference.
 */

export interface FragmentPreset {
  /** The bot's key for the preset. */
  id: string;
  label: string;
  lengthMin: number;
  lengthMax: number;
  delayMin: number;
  delayMax: number;
}

export const FRAGMENT_PRESETS: readonly FragmentPreset[] = [
  { id: 'mci', label: 'همراه اول', lengthMin: 10, lengthMax: 30, delayMin: 2, delayMax: 5 },
  { id: 'irancell', label: 'ایرانسل', lengthMin: 100, lengthMax: 200, delayMin: 5, delayMax: 10 },
  { id: 'rightel', label: 'رایتل', lengthMin: 50, lengthMax: 100, delayMin: 2, delayMax: 5 },
  { id: 'tci', label: 'مخابرات / ADSL', lengthMin: 50, lengthMax: 200, delayMin: 1, delayMax: 3 },
  { id: 'gaming', label: 'گیم (کم‌تأخیر)', lengthMin: 200, lengthMax: 3000, delayMin: 1, delayMax: 2 },
];

/**
 * Client script for the preset buttons, shown above the Obfuscation fields and
 * in Simple mode's settings page.
 *
 * Inlined by `ui.ts` into the same <script> as `script.ts`, with the table above
 * serialised as FRAG_PRESETS. A preset sets what the bot's preset sets — the
 * switch, the lengths and the delays — and leaves packets and max split alone.
 * Like any other edit it waits in the draft for Save.
 */
export function fragmentPresetScript(): string {
  return String.raw`
/* ---------- fragment presets ---------- */
function fragmentPresetsHTML() {
  return '<div class="f wide presets"><label>تنظیم آماده‌ی فرگمنت برای اپراتور</label><div class="chips">' +
    FRAG_PRESETS.map((p) =>
      '<button type="button" class="chip" data-preset="' + esc(p.id) + '">' + esc(p.label) + '</button>').join('') +
    '</div><div class="help">فرگمنت را روشن می‌کند و طول و تأخیرِ مناسب همان اپراتور را می‌گذارد؛ بعد «ذخیره» را بزن. ' +
    'اپراتور را نمی‌دانی؟ لینک «اسمارت‌فرگمنت» در نمای کلی خودش بهترین طول را پیدا می‌کند.</div></div>';
}
function presetMatches(p, f) {
  return !!f && f.enabled === true && f.lengthMin === p.lengthMin && f.lengthMax === p.lengthMax &&
    f.delayMin === p.delayMin && f.delayMax === p.delayMax;
}
// The button of the preset the draft currently matches is lit, so a preset
// applied earlier (here or from the bot) is recognisable.
function markPresets() {
  document.querySelectorAll('[data-preset]').forEach((b) => {
    const p = FRAG_PRESETS.find((x) => x.id === b.dataset.preset);
    b.classList.toggle('on', !!p && presetMatches(p, DRAFT.fragment));
  });
}
function applyFragmentPreset(id) {
  const p = FRAG_PRESETS.find((x) => x.id === id);
  if (!p) return;
  DRAFT.fragment = Object.assign({}, DRAFT.fragment, {
    enabled: true, lengthMin: p.lengthMin, lengthMax: p.lengthMax, delayMin: p.delayMin, delayMax: p.delayMax,
  });
  fillForm();
  refreshSaveBar();
  renderStats();
  toast('فرگمنت ' + p.label + ' گذاشته شد؛ برای اعمال «ذخیره» را بزن');
}
function wireFragmentPresets() {
  document.querySelectorAll('[data-preset]').forEach((b) => { b.onclick = () => applyFragmentPreset(b.dataset.preset); });
  markPresets();
}
`;
}
