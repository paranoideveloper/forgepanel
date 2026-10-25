/**
 * The panel's client script, returned as a string and inlined by `ui.ts`.
 *
 * It is a string rather than a bundled module because a Worker serves no static
 * assets: the whole panel is one document.
 *
 * The form is GENERATED from the `GROUPS` table serialised into the page. Two
 * views share that table: Simple shows only the fields marked `simple` on one
 * page, Advanced shows every group. Switching re-renders the panes and rebinds,
 * so a field exists once at a time and there is no duplicate-id binding.
 */
export function panelScript(): string {
  return String.raw`
const BASE = '/' + SECURE_PATH;
const $ = (id) => document.getElementById(id);
let CFG = {};        // last loaded config
let DRAFT = {};      // edits not yet saved
let STATUS = {};
let SIMPLE = true;   // start a beginner in the short view

/* ---------- helpers ---------- */
let toastTimer;
function toast(msg, bad) {
  const t = $('toast');
  t.textContent = msg;
  t.style.borderLeftColor = bad ? 'var(--bad)' : 'var(--acc)';
  t.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.style.display = 'none'; }, 4500);
}
async function api(path, opts) {
  const res = await fetch(BASE + '/api' + path, { credentials: 'same-origin', ...opts });
  const data = await res.json().catch(() => ({ success: false, message: 'پاسخ نامعتبر' }));
  if (!data.success) throw new Error(data.message || ('HTTP ' + res.status));
  return data.body;
}
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}
function dget(obj, path) {
  return path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}
function dset(obj, path, val) {
  const parts = path.split('.');
  const last = parts.pop();
  let cur = obj;
  for (const p of parts) { if (cur[p] == null || typeof cur[p] !== 'object') cur[p] = {}; cur = cur[p]; }
  cur[last] = val;
}
function fieldsFlat() { return GROUPS.flatMap((g) => g.fields); }
function simpleFields() { return fieldsFlat().filter((f) => f.simple); }

/* ---------- rendering ---------- */
function controlHTML(f) {
  const id = 'f_' + f.path.replace(/\./g, '_');
  const help = f.help ? '<div class="help">' + esc(f.help) + '</div>' : '';
  const wide = (f.kind === 'lines' || f.kind === 'csv') ? ' wide' : '';
  const caution = f.caution ? ' caution' : '';
  const smp = f.simple ? ' simple' : '';

  if (f.kind === 'bool') {
    return '<div class="f' + caution + smp + '" data-path="' + f.path + '" data-label="' + esc(f.label) + '">' +
      '<label class="sw"><input type="checkbox" id="' + id + '"><span class="track"></span>' +
      '<span class="txt">' + esc(f.label) + '</span></label>' + help + '</div>';
  }
  let ctl;
  if (f.kind === 'select') {
    ctl = '<select id="' + id + '">' +
      (f.options || []).map((o) => '<option value="' + esc(o) + '">' + esc(o) + '</option>').join('') +
      '</select>';
  } else if (f.kind === 'lines') {
    ctl = '<textarea id="' + id + '" spellcheck="false" placeholder="' + esc(f.placeholder || '') + '"></textarea>';
  } else if (f.kind === 'number') {
    ctl = '<input type="number" id="' + id + '"' +
      (f.min != null ? ' min="' + f.min + '"' : '') + (f.max != null ? ' max="' + f.max + '"' : '') + '>';
  } else {
    const t = f.kind === 'password' ? 'password' : 'text';
    ctl = '<input type="' + t + '" id="' + id + '" placeholder="' + esc(f.placeholder || '') + '"' +
      (f.kind === 'password' ? ' autocomplete="off"' : '') + '>';
  }
  return '<div class="f' + wide + caution + smp + '" data-path="' + f.path + '" data-label="' + esc(f.label) + '">' +
    '<label for="' + id + '">' + esc(f.label) + '</label>' + ctl + help + '</div>';
}

function renderNav() {
  const items = [{ id: 'overview', t: 'نمای کلی' }, { id: 'users', t: 'کاربران' }];
  if (SIMPLE) {
    items.push({ id: 'essentials', t: 'تنظیمات' });
  } else {
    for (const g of GROUPS) items.push({ id: g.id, t: g.title });
    items.push({ id: 'tools', t: 'ابزارها' });
    items.push({ id: 'expert', t: 'حرفه‌ای' });
  }
  $('nav').innerHTML = items
    .map((it, i) => '<button class="navitem' + (i === 0 ? ' on' : '') + '" data-go="' + it.id + '">' + esc(it.t) + '</button>')
    .join('');
  document.querySelectorAll('#nav .navitem').forEach((b) => { b.onclick = () => showPane(b.dataset.go); });
}

function overviewPane() {
  return '<section data-pane="overview"><h2>نمای کلی</h2>' +
    '<p class="blurb">چیزی که این Worker همین حالا سرو می‌کند.</p>' +
    '<div class="grid">' +
      '<div class="f wide"><label>لینک اشتراک — برای خانواده بفرست</label>' +
        '<input type="text" id="shareSub" readonly onclick="this.select()"></div>' +
      '<div class="f wide"><label>صفحه نصب با QR</label>' +
        '<input type="text" id="shareLanding" readonly onclick="this.select()"></div>' +
    '</div>' +
    '<p class="blurb" style="margin-top:.7rem">اگر فیلترینگ خیلی شدید بود: ' +
      '<a id="shareServerless" target="_blank">سرورلس</a> · ' +
      '<a id="shareSmart" target="_blank">اسمارت‌فرگمنت</a></p>' +
    '<div class="stats" id="stats"></div>' +
    '<p class="blurb adv-only" id="usageHint" style="margin-top:.6rem" hidden>مصرف روزانه‌ی Cloudflare این‌جا دیده نمی‌شود، ' +
      'چون توکنی به Worker وصل نیست. برای دیدنش CF_API_TOKEN (با دسترسی Account Analytics: Read) و CF_ACCOUNT_ID را ' +
      'به Worker بده. ربات همین عدد را در «وضعیت» نشان می‌دهد.</p>' +
    '<div class="actions"><button class="btn ghost" id="refreshStatus">تازه‌سازی وضعیت</button>' +
      '<button class="btn ghost" id="doRefreshClean">تازه‌سازی آی‌پی تمیز</button>' +
      (SIMPLE ? '' :
        '<button class="btn danger" id="rotate">ساخت دوباره‌ی مسیر امن</button>') +
    '</div>' +
    (SIMPLE ? '' :
      '<details style="margin-top:.9rem"><summary class="blurb" style="cursor:pointer">وضعیت خام</summary>' +
        '<pre id="endpoints" style="margin-top:.5rem">در حال بارگذاری…</pre></details>') +
    '</section>';
}

function essentialsPane() {
  return '<section data-pane="essentials"><h2>تنظیمات ضروری</h2>' +
    '<p class="blurb">مهم‌ترین تنظیمات — برای شروع همین‌ها کافی است. برای همه‌چیز «پیشرفته» را بزن.</p>' +
    '<div class="grid">' + simpleFields().map(controlHTML).join('') + '</div>' + fragmentPresetsHTML() + '</section>';
}

function toolsPane() {
  return '<section data-pane="tools"><h2>ابزارها</h2>' +
    '<p class="blurb">کارهایی که روی لبه اجرا می‌شوند، نه تغییر تنظیمات.</p>' +
    '<div class="f"><label for="probe">تست یک آی‌پی تمیز (host یا host:port)</label>' +
      '<input type="text" id="probe" placeholder="cf.090227.xyz"></div>' +
    '<div class="actions"><button class="btn" id="doProbe">تست</button>' +
      '<button class="btn ghost" id="doRefreshClean2">تازه‌سازی آی‌پی تمیز</button>' +
      '<button class="btn ghost" id="doRefreshExt">تازه‌سازی ساب خارجی</button>' +
      '<button class="btn ghost" id="doScan">اسکن اندپوینت WARP</button>' +
      '<button class="btn ghost" id="doOutbound">تست خروجی</button>' +
      '<button class="btn ghost" id="checkUpdate">بررسی به‌روزرسانی</button></div>' +
    '<pre id="toolOut" hidden></pre>' +
    '<h2 style="margin-top:1.4rem">حساب‌های WARP</h2>' +
    '<p class="blurb">یک Worker <b>نمی‌تواند خودش WARP ثبت کند</b> — لبه درخواست خودش به WARP را رد می‌کند — پس ثبت بیرون از لبه انجام می‌شود. ' +
      'ربات ForgeEdge این کار را برایت می‌کند (دکمه 🛡 WARP)؛ به‌صورت دستی با <code>wgcf</code> ثبت کن و اینجا بچسبان.</p>' +
    '<div class="f wide"><label for="warpAccts">JSON حساب‌ها — [{privateKey, publicKey, warpIPv6, reserved}]</label>' +
      '<textarea id="warpAccts" spellcheck="false"></textarea></div>' +
    '<div class="actions"><button class="btn" id="storeWarp">ذخیره حساب‌ها</button></div>' +
    '<pre id="deployOut" style="margin-top:1rem">در حال بارگذاری…</pre></section>';
}

function expertPane() {
  return '<section data-pane="expert"><h2>حرفه‌ای</h2>' +
    '<p class="blurb">تنظیمات خام. همه‌ی کنترل‌های بالا همین شیء را ویرایش می‌کنند؛ ذخیره از این تب کل کانفیگ را جایگزین می‌کند.</p>' +
    '<div class="f wide"><textarea id="cfg" spellcheck="false" style="min-height:24rem;direction:ltr;text-align:left"></textarea></div>' +
    '<div class="actions"><button class="btn" id="saveRaw">ذخیره JSON خام</button>' +
      '<button class="btn ghost" id="reloadCfg">بارگذاری مجدد</button></div>' + backupPaneHTML() + '</section>';
}

function renderPanes() {
  const parts = [overviewPane(), usersPaneHTML()];
  if (SIMPLE) {
    parts.push(essentialsPane());
  } else {
    for (const g of GROUPS) {
      parts.push('<section data-pane="' + g.id + '"><h2>' + esc(g.title) + '</h2>' +
        (g.blurb ? '<p class="blurb">' + esc(g.blurb) + '</p>' : '') +
        (g.id === 'obfuscation' ? fragmentPresetsHTML() : '') +
        '<div class="grid">' + g.fields.map(controlHTML).join('') + '</div>' +
        (g.id === 'panel' ? accountPaneHTML() : '') + '</section>');
    }
    parts.push(toolsPane());
    parts.push(expertPane());
  }
  $('panes').innerHTML = parts.join('');
}

/* ---------- binding ---------- */
function fillForm() {
  for (const f of fieldsFlat()) {
    const el = $('f_' + f.path.replace(/\./g, '_'));
    if (!el) continue;
    const v = dget(DRAFT, f.path);
    if (f.kind === 'bool') el.checked = !!v;
    else if (f.kind === 'lines') el.value = Array.isArray(v) ? v.join('\n') : (v == null ? '' : String(v));
    else if (f.kind === 'csv') el.value = Array.isArray(v) ? v.join(',') : (v == null ? '' : String(v));
    else el.value = v == null ? '' : String(v);
  }
  const raw = $('cfg');
  if (raw) raw.value = JSON.stringify(DRAFT, null, 2);
  markPresets();
}

function readControl(f, el) {
  if (f.kind === 'bool') return el.checked;
  if (f.kind === 'number') { const n = Number(el.value); return Number.isFinite(n) ? n : 0; }
  if (f.kind === 'lines' || f.kind === 'csv') {
    const sep = f.kind === 'csv' ? ',' : '\n';
    const parts = el.value.split(sep).map((s) => s.trim()).filter(Boolean);
    const orig = dget(CFG, f.path);
    if (Array.isArray(orig) && orig.length && typeof orig[0] === 'number') {
      return parts.map(Number).filter((n) => Number.isFinite(n));
    }
    return parts;
  }
  return el.value;
}

function bindInputs() {
  for (const f of fieldsFlat()) {
    const el = $('f_' + f.path.replace(/\./g, '_'));
    if (!el) continue;
    const ev = (f.kind === 'bool' || f.kind === 'select') ? 'change' : 'input';
    el.addEventListener(ev, () => {
      dset(DRAFT, f.path, readControl(f, el));
      refreshSaveBar();
      renderStats();
      markPresets();
    });
  }
}

function changedPaths() {
  return fieldsFlat()
    .map((f) => f.path)
    .filter((p) => JSON.stringify(dget(DRAFT, p)) !== JSON.stringify(dget(CFG, p)));
}
function refreshSaveBar() {
  const n = changedPaths().length;
  $('savecount').textContent = n === 1 ? '۱ تغییر ذخیره‌نشده' : n + ' تغییر ذخیره‌نشده';
  $('savebar').classList.toggle('show', n > 0);
}

/* ---------- navigation, search, theme, mode ---------- */
function showPane(id) {
  document.querySelectorAll('[data-pane]').forEach((s) => { s.hidden = s.dataset.pane !== id; });
  document.querySelectorAll('#nav .navitem').forEach((b) => b.classList.toggle('on', b.dataset.go === id));
  window.scrollTo({ top: 0 });
  if (id === 'users') usersShown();
}
// Open the pane holding a field and point at it; a field Simple mode does not
// show switches to Advanced first.
function jumpToField(path) {
  const f = fieldsFlat().find((x) => x.path === path);
  if (!f) return;
  if (SIMPLE && !f.simple) setMode(false);
  showPane(SIMPLE ? 'essentials' : GROUPS.find((g) => g.fields.some((x) => x.path === path)).id);
  const el = document.querySelector('[data-path="' + path + '"]');
  if (!el) return;
  el.scrollIntoView({ block: 'center' });
  el.classList.add('hit');
  setTimeout(() => el.classList.remove('hit'), 2000);
  const input = $('f_' + path.replace(/\./g, '_'));
  if (input) input.focus({ preventScroll: true });
}
function wireSearch() {
  const box = $('search');
  box.hidden = SIMPLE; // search only helps in the long view
  box.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    const q = box.value.trim().toLowerCase();
    if (!q) return;
    const f = fieldsFlat().find((x) => x.label.toLowerCase().includes(q) || x.path.toLowerCase().includes(q));
    if (f) { jumpToField(f.path); return; }
    toast('تنظیمی با «' + q + '» پیدا نشد', true);
  });
}
function wireTheme() {
  const KEY = 'forgeedge.theme';
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (_) {}
  if (saved) document.documentElement.dataset.theme = saved;
  $('theme').onclick = () => {
    const dark = matchMedia('(prefers-color-scheme: dark)').matches;
    const cur = document.documentElement.dataset.theme || (dark ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem(KEY, next); } catch (_) {}
  };
}
function setMode(simple) {
  SIMPLE = simple;
  document.body.classList.toggle('simple', simple);
  $('mSimple').classList.toggle('on', simple);
  $('mAdv').classList.toggle('on', !simple);
  $('search').hidden = simple;
  renderNav();
  renderPanes();
  bindInputs();
  wirePane();
  fillForm();
  renderStats();
  applyStatusToDOM();
  refreshSaveBar();
  showPane('overview');
  try { localStorage.setItem('forgeedge.mode', simple ? 'simple' : 'advanced'); } catch (_) {}
}
function wireMode() {
  $('modebar').hidden = false;
  $('mSimple').onclick = () => setMode(true);
  $('mAdv').onclick = () => setMode(false);
}

/* ---------- status / stats ---------- */
function tile(label, value, tone) {
  return '<div class="stat' + (tone ? ' ' + tone : '') + '">' +
    '<div class="k">' + esc(label) + '</div><div class="v">' + esc(value) + '</div></div>';
}
function renderStats() {
  const box = $('stats'); if (!box) return;
  const on = (b) => (b ? 'روشن' : 'خاموش');
  const protos = Array.isArray(DRAFT.protocols) ? DRAFT.protocols.join(' + ') : '—';
  const ports = Array.isArray(DRAFT.ports) ? DRAFT.ports.length : 0;
  const ext = STATUS.externalSubs || {};
  renderUsage(STATUS);
  box.innerHTML = [
    tile('پروتکل‌ها', protos || '—', protos ? 'ok' : 'bad'),
    tile('پورت‌های فعال', String(ports), ports ? 'ok' : 'bad'),
    cleanIPTile(DRAFT, STATUS),
    tile('خروجی', DRAFT.proxyIPMode === 'off' ? 'مستقیم' : String(DRAFT.proxyIPMode || '—'),
      DRAFT.proxyIPMode === 'off' ? 'warn' : 'ok'),
    tile('حالت بک‌اند', on(DRAFT.backend && DRAFT.backend.enabled)),
    tile('فرگمنت', on(DRAFT.fragment && DRAFT.fragment.enabled)),
    tile('کانفیگ خارجی', ext.count == null ? '—' : ext.count + ' از ' + ext.sources),
    tile('محدودیت‌ها', on(DRAFT.limits && DRAFT.limits.enabled)),
    ...statusTiles(STATUS),
  ].join('');
}
// Push STATUS into whatever overview controls exist right now (re-render safe).
function applyStatusToDOM() {
  const set = (id, v) => { const el = $(id); if (el && v != null) el.value = v; };
  set('shareLanding', STATUS.landingShared);
  set('shareSub', STATUS.subShared);
  const sl = $('shareServerless'); if (sl && STATUS.serverless) sl.href = STATUS.serverless;
  const sm = $('shareSmart'); if (sm && STATUS.smartFragment) sm.href = STATUS.smartFragment;
  const ep = $('endpoints'); if (ep) ep.textContent = JSON.stringify(STATUS, null, 2);
  const dp = $('deployOut');
  if (dp) dp.textContent = JSON.stringify(
    STATUS.deployment || { note: 'هیچ توکن Cloudflare متصل نیست؛ خودمدیریتی غیرفعال است' }, null, 2);
}

/* ---------- load and save ---------- */
async function loadAll() {
  STATUS = await api('/status');
  if (STATUS.version) $('verPill').textContent = 'v' + STATUS.version;
  renderUpdateBadge(STATUS.update);
  CFG = await api('/config');
  DRAFT = JSON.parse(JSON.stringify(CFG));
  fillForm();
  renderStats();
  applyStatusToDOM();
  refreshSaveBar();
}
async function saveConfig(obj) {
  await api('/config', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj),
  });
  CFG = JSON.parse(JSON.stringify(obj));
  DRAFT = JSON.parse(JSON.stringify(obj));
  fillForm();
  refreshSaveBar();
  refreshStats();
}

// Global controls live outside the panes, so they are wired once.
function wireGlobal() {
  $('save').onclick = async () => {
    try { await saveConfig(DRAFT); toast('ذخیره شد'); } catch (e) { toast(e.message, true); }
  };
  $('discard').onclick = () => {
    DRAFT = JSON.parse(JSON.stringify(CFG));
    fillForm(); refreshSaveBar(); toast('تغییرات لغو شد');
  };
  wireSearch(); wireTheme(); wireMode();
}

// Pane controls are re-created on every render, so they are re-wired each time.
function wirePane() {
  const bind = (id, fn) => { const el = $(id); if (el) el.onclick = fn; };
  bind('refreshStatus', () => loadAll().then(() => toast('تازه شد')).catch((e) => toast(e.message, true)));
  bind('reloadCfg', () => loadAll().then(() => toast('بارگذاری شد')).catch((e) => toast(e.message, true)));
  bind('saveRaw', async () => {
    try { await saveConfig(JSON.parse($('cfg').value)); toast('ذخیره شد'); }
    catch (e) { toast(e.message, true); }
  });
  bind('rotate', async () => {
    if (!confirm('همه‌ی لینک‌های پنل و اشتراک فعلی از کار می‌افتند. ادامه؟')) return;
    try {
      const body = await api('/rotate-path', { method: 'POST' });
      alert('آدرس جدید پنل:\n' + location.origin + '/' + body.securePath + '/panel');
      location.href = '/' + body.securePath + '/panel';
    } catch (e) { toast(e.message, true); }
  });
  const out = (v) => { const p = $('toolOut'); if (p) { p.hidden = false; p.textContent = JSON.stringify(v, null, 2); } };
  const tool = (id, fn, msg) => bind(id, async () => {
    try { out(await fn()); toast(msg); } catch (e) { toast(e.message, true); }
  });
  const refreshClean = () => api('/clean-ip/refresh', { method: 'POST' });
  tool('doRefreshClean', refreshClean, 'آی‌پی تمیز تازه شد');
  tool('doRefreshClean2', refreshClean, 'آی‌پی تمیز تازه شد');
  tool('doProbe', () => api('/clean-ip/probe?target=' + encodeURIComponent($('probe').value)), 'تست شد');
  tool('doRefreshExt', () => api('/external/refresh', { method: 'POST' }), 'ساب خارجی تازه شد');
  tool('doScan', () => api('/warp/scan'), 'اسکن شد');
  tool('doOutbound', () => api('/outbound/probe', { method: 'POST' }), 'مسیر خروجی تست شد');
  tool('checkUpdate', () => api('/update-check').then((u) => { renderUpdateBadge(u); return u; }), 'بررسی شد');
  wireAccountPane();
  wireBackupPane();
  wireFragmentPresets();
  wireUsersPane();
  bind('storeWarp', async () => {
    try {
      await api('/warp/accounts', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: $('warpAccts').value,
      });
      toast('حساب‌های WARP ذخیره شد');
    } catch (e) { toast(e.message, true); }
  });
}

/* ---------- login ---------- */
// After any sign-in that set a session: the password, first run, or recovery.
async function enterApp() {
  $('login').hidden = true;
  $('app').hidden = false;
  try { SIMPLE = localStorage.getItem('forgeedge.mode') !== 'advanced'; } catch (_) {}
  document.body.classList.toggle('simple', SIMPLE);
  wireGlobal();
  $('mSimple').classList.toggle('on', SIMPLE);
  $('mAdv').classList.toggle('on', !SIMPLE);
  showHeaderTools();
  renderNav(); renderPanes(); bindInputs(); wirePane();
  await loadAll();
  showPane('overview');
}
$('doLogin').onclick = async () => {
  try {
    const headers = { 'Content-Type': 'application/json' };
    // First run only: the deploy token proves the right to set the first password.
    const tok = $('tok');
    if (tok && tok.value) headers.Authorization = 'Bearer ' + tok.value.trim();
    await api('/login', {
      method: 'POST', headers,
      body: JSON.stringify({ password: $('pw').value }),
    });
    await enterApp();
    toast('خوش آمدی');
  } catch (e) { toast(e.message, true); }
};
$('pw').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('doLogin').click(); });
wireTheme();

addEventListener('beforeunload', (e) => {
  if (changedPaths().length) { e.preventDefault(); e.returnValue = ''; }
});
`;
}
