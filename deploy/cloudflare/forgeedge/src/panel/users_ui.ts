/**
 * Client script for the Users pane, in both Simple and Advanced mode: the list
 * with search, status filter and sort, a create/edit form with presets, row
 * actions, and bulk actions.
 *
 * Inlined by `ui.ts` into the same <script> as `script.ts` and shares the
 * globals of it, authui.ts and statsui.ts ($, api, esc, toast, showPane,
 * jumpToField, copyText, fmtBytes, fmtNum, ltrHTML). renderPanes includes
 * usersPaneHTML(), wirePane calls wireUsersPane(), and showPane('users') calls
 * usersShown().
 *
 * Mutations run one at a time: the server writes the users doc and the config
 * on each, and KV takes one write a second per key. Every value shown is
 * escaped; the API never returns a credential, only the links a user is meant
 * to receive.
 */
export function usersScript(): string {
  return String.raw`
/* ---------- users ---------- */
const U = { q: '', status: 'all', sort: 'name', dir: 'asc', offset: 0, data: null, sel: new Set(), busy: false, timer: 0 };
const U_PAGE = 50;
const U_GB = 1024 * 1024 * 1024;
const U_STATE = {
  active: ['فعال', 'ok'], not_started: ['شروع‌نشده', 'ok'], disabled: ['غیرفعال', 'warn'],
  expired: ['منقضی', 'bad'], limited: ['حجم تمام', 'bad'], requests: ['سقف اتصال', 'bad'],
};
const U_PRESETS = {
  trial: ['آزمایشی', { limitGB: 1, days: 1, hold: true, rd: 0 }],
  monthly: ['ماهانه', { limitGB: 50, days: 30, hold: false, rd: 30 }],
  family: ['خانواده', { limitGB: 0, days: 0, hold: false, rd: 0, dev: 2 }],
};

function usersPaneHTML() {
  const opt = (pairs, cur) => pairs.map(([v, t]) =>
    '<option value="' + v + '"' + (v === cur ? ' selected' : '') + '>' + t + '</option>').join('');
  return '<section data-pane="users"><h2>کاربران</h2>' +
    '<p class="blurb">هر کاربر لینک اشتراک، UUID و رمز Trojan خودش را دارد و می‌شود حجم، مدت، تعداد اتصال و دستگاهش را محدود کرد.</p>' +
    '<div id="uBanners"></div>' +
    '<div class="utools"><input type="text" id="uQ" placeholder="جستجوی نام یا یادداشت">' +
      '<select id="uStatus">' + opt([['all', 'همه'], ['active', 'فعال'], ['online', 'آنلاین'], ['not_started', 'شروع‌نشده'],
        ['disabled', 'غیرفعال'], ['expired', 'منقضی'], ['limited', 'حجم تمام'], ['requests', 'سقف اتصال']], U.status) + '</select>' +
      '<select id="uSort">' + opt([['name:asc', 'نام'], ['usage:desc', 'بیشترین مصرف'], ['expiry:asc', 'نزدیک‌ترین انقضا'],
        ['last_seen:desc', 'آخرین اتصال'], ['created:desc', 'تازه‌ترین']], U.sort + ':' + U.dir) + '</select>' +
      '<button class="btn" id="uNew">+ کاربر تازه</button></div>' +
    '<div id="uForm" class="uform" hidden></div>' +
    '<div id="uBulk" class="ubulk" hidden></div>' +
    '<div class="uwrap"><table class="utable"><thead><tr><th><input type="checkbox" id="uAll" title="انتخاب همه"></th>' +
      '<th>نام</th><th>وضعیت</th><th>مصرف این دوره</th><th>اتصال</th><th>اعتبار</th><th>دستگاه</th><th>آخرین اتصال</th><th></th></tr></thead>' +
      '<tbody id="uRows"><tr><td colspan="9" class="blurb">در حال بارگذاری…</td></tr></tbody></table></div>' +
    '<div class="actions" id="uPager"></div><p class="blurb" id="uAcc"></p></section>';
}

function uAgo(ms) {
  if (!ms) return '—';
  const m = Math.floor((Date.now() - ms) / 60000);
  if (m < 2) return 'همین حالا';
  if (m < 60) return ltrHTML(String(m)) + ' دقیقه پیش';
  if (m < 1440) return ltrHTML(String(Math.floor(m / 60))) + ' ساعت پیش';
  return ltrHTML(String(Math.floor(m / 1440))) + ' روز پیش';
}
function uDate(ms) {
  try { return new Intl.DateTimeFormat('fa-IR', { dateStyle: 'medium' }).format(ms); }
  catch (_) { return new Date(ms).toISOString().slice(0, 10); }
}
function uPill(state) {
  const s = U_STATE[state] || [state, ''];
  return '<span class="pill ' + s[1] + '">' + esc(s[0]) + '</span>';
}
function uRow(v, pinned) {
  const used = v.periodUp + v.periodDown;
  const pct = v.limit ? Math.min(100, Math.floor(used * 100 / v.limit)) : 0;
  const usage = ltrHTML(fmtBytes(used)) + ' از ' + (v.limit ? ltrHTML(fmtBytes(v.limit)) : 'نامحدود') +
    (v.limit ? '<div class="ubar" title="' + esc('↑ ' + fmtBytes(v.periodUp) + '  ↓ ' + fmtBytes(v.periodDown)) + '">' +
      '<i class="' + (pct >= 90 ? 'hot' : '') + '" style="width:' + pct + '%"></i></div>' : '');
  const reqs = ltrHTML(fmtNum(v.conns) + (v.rq ? ' / ' + fmtNum(v.rq) : ''));
  const days = v.state === 'not_started' ? 'از اولین اتصال ' + ltrHTML(String(v.hold)) + ' روز'
    : v.daysLeft == null ? 'نامحدود' : ltrHTML(String(v.daysLeft)) + ' روز' + (v.expEffective ? '<div class="unote">' + esc(uDate(v.expEffective)) + '</div>' : '');
  const dev = '≈' + ltrHTML(String(v.devicesApprox)) + (v.dev ? ' از ' + ltrHTML(String(v.dev)) : '');
  const last = (v.online ? '<span class="udot" title="آنلاین"></span>' : '') + uAgo(v.last);
  const local = v.kind === 'local';
  const sel = local ? '<input type="checkbox" data-sel="' + esc(v.id) + '"' + (U.sel.has(v.id) ? ' checked' : '') + '>' : '';
  const b = (act, t) => '<button class="linkbtn" data-ua="' + act + '" data-id="' + esc(v.id) + '">' + t + '</button>';
  const acts = pinned ? b('shared', 'تنظیم')
    : b('copy', 'کپی لینک') + '<a class="linkbtn" target="_blank" rel="noopener" href="' + esc(v.links.landing) + '">صفحه</a>' +
      (local ? b('edit', 'ویرایش') + b('reset', 'صفر مصرف') + b('rotate', 'لینک تازه') + b('delete', 'حذف') : '');
  const name = pinned ? 'مالک (لینک مشترک)' : v.name;
  const pill = pinned ? '<span class="pill ' + (U.data.sharedOn ? 'ok' : 'warn') + '">' + (U.data.sharedOn ? 'باز' : 'بسته') + '</span>' : uPill(v.state);
  return '<tr class="' + (v.on ? '' : 'off') + (pinned ? ' pinned' : '') + (U.data.source === 'feed' && local ? ' dormant' : '') + '">' +
    '<td>' + sel + '</td><td><b>' + esc(name) + '</b>' + (v.note ? '<div class="unote">' + esc(v.note) + '</div>' : '') + '</td>' +
    '<td>' + pill + '</td><td>' + usage + '</td><td>' + reqs + '</td><td>' + days + '</td><td>' + dev + '</td><td>' + last + '</td>' +
    '<td class="uact">' + acts + '</td></tr>';
}

function uBanners(d) {
  const out = [];
  if (d.source === 'feed') {
    out.push('<div class="ubanner">کاربرها از سرور ForgePanel تو می‌آیند و این‌جا فقط دیده می‌شوند.' +
      (d.dormant ? ' ' + ltrHTML(String(d.dormant)) + ' کاربرِ ساخته‌شده در این پنل تا وقتی فید وصل است کار نمی‌کنند.' : '') + '</div>');
  }
  if (d.sharedAccess && d.total > 0) {
    out.push('<div class="ubanner bad">لینک مشترک هنوز کار می‌کند: هرکس لینک‌های ربات یا UUID خود Worker را دارد وصل می‌شود، و غیرفعال کردن ' +
      'یک کاربر جلوی او را با آن لینک نمی‌گیرد. وقتی همه کاربر خودشان را دارند، لینک مشترک را ببند. ' +
      '<button class="linkbtn" data-ua="shared">بستن لینک مشترک</button></div>');
    if (d.backend.enabled) {
      out.push('<div class="ubanner bad">حالت بک‌اند روشن است: کاربرهایی که از سرور تو می‌روند با رمز مشترک وصل می‌شوند، ' +
        'پس غیرفعال کردنشان فقط وقتی قطعی است که لینک مشترک بسته باشد.</div>');
    }
  }
  return out.join('');
}

function renderUsers() {
  const d = U.data;
  if (!d || !$('uRows')) return;
  $('uBanners').innerHTML = uBanners(d);
  $('uRows').innerHTML = uRow(d.shared, true) + (d.users.length ? d.users.map((v) => uRow(v, false)).join('')
    : '<tr><td colspan="9" class="blurb">' + (d.total ? 'کاربری با این فیلتر نیست.' : 'هنوز کاربری نساخته‌ای. «+ کاربر تازه» را بزن.') + '</td></tr>');
  const pager = [];
  if (U.offset > 0) pager.push('<button class="btn ghost" data-pg="-1">قبلی</button>');
  if (U.offset + d.users.length < d.total) pager.push('<button class="btn ghost" data-pg="1">بعدی</button>');
  $('uPager').innerHTML = pager.join('');
  const mins = Math.round((d.accuracy.flushMs || 0) / 60000);
  $('uAcc').innerHTML = 'مصرف و آخرین اتصال تقریبی‌اند: هر نمونه‌ی Worker حدود هر ' + ltrHTML(String(mins || 30)) +
    ' دقیقه می‌نویسد و تا حدود یک ساعت بعد جمع می‌شود. ' + (d.accuracy.foldAt ? 'آخرین جمع‌بندی: ' + uAgo(d.accuracy.foldAt) + '.' : 'هنوز جمع‌بندی نشده.') +
    ' «اتصال» یعنی هر بار که برنامه وصل می‌شود. سقف دستگاه و اتصال هم‌زمان در هر نمونه جدا شمرده می‌شود.';
  $('uNew').hidden = d.source === 'feed';
  renderBulk();
}
function renderBulk() {
  const box = $('uBulk');
  if (!box) return;
  box.hidden = U.sel.size === 0;
  const b = (op, t, cls) => '<button class="btn ' + (cls || 'ghost') + '" data-bulk="' + op + '">' + t + '</button>';
  box.innerHTML = '<span>' + ltrHTML(String(U.sel.size)) + ' انتخاب شده</span>' + b('enable', 'فعال') + b('disable', 'غیرفعال') +
    b('reset', 'صفر مصرف') + b('extendDays:30', '+۳۰ روز') + b('addGB:10', '+۱۰ گیگ') + b('delete', 'حذف', 'danger');
}

async function loadUsers() {
  const p = new URLSearchParams({ q: U.q, status: U.status, sort: U.sort, dir: U.dir, offset: String(U.offset), limit: String(U_PAGE) });
  try {
    U.data = await api('/users?' + p.toString());
    renderUsers();
  } catch (e) { toast(e.message, true); }
}
function usersShown() { loadUsers(); }

const uJSON = (method, path, body) =>
  api(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
async function uMutate(fn, done) {
  if (U.busy) { toast('تغییر قبلی هنوز ذخیره می‌شود', true); return; }
  U.busy = true;
  try { await fn(); if (done) toast(done); }
  catch (e) { toast(e.message, true); }
  finally { U.busy = false; await loadUsers(); }
}

/* The create/edit form. On edit only changed fields are sent, so an untouched expiry stays exact. */
function uFormHTML(v) {
  const be = (U.data && U.data.backend) || {};
  // A start-on-first-connect user counts days from that connect; anyone else from today.
  const val = v ? {
    name: v.name, note: v.note, limitGB: v.limit ? +(v.limit / U_GB).toFixed(2) : 0,
    days: v.hold > 0 ? v.hold : (v.daysLeft == null ? 0 : v.daysLeft),
    hold: v.hold > 0, rd: v.rd, rq: v.rq, dev: v.dev, conc: v.conc, route: v.route,
  } : { name: '', note: '', limitGB: 0, days: 30, hold: false, rd: 0, rq: 0, dev: 0, conc: 0, route: 'auto' };
  const numInput = (id, label, value) => '<label for="' + id + '">' + label + '</label>' +
    '<input type="number" min="0" id="' + id + '" value="' + esc(String(value)) + '" data-init="' + esc(String(value)) + '">';
  const num = (id, label, value, help) => '<div class="f">' + numInput(id, label, value) +
    (help ? '<div class="help">' + help + '</div>' : '') + '</div>';
  const chips = (target, list) => '<div class="chips">' + list.map(([n, t]) =>
    '<button type="button" class="chip" data-fill="' + target + '" data-v="' + n + '">' + t + '</button>').join('') + '</div>';
  const routeOpt = (r, t, off) => '<option value="' + r + '"' + (val.route === r ? ' selected' : '') + (off ? ' disabled' : '') + '>' + t + '</option>';
  return '<h3>' + (v ? 'ویرایش ' + esc(v.name) : 'کاربر تازه') + '</h3>' +
    (v ? '' : '<div class="chips">' + Object.keys(U_PRESETS).map((k) =>
      '<button type="button" class="chip" data-preset-user="' + k + '">' + U_PRESETS[k][0] + '</button>').join('') + '</div>') +
    '<div class="grid">' +
    '<div class="f"><label for="uName">نام</label><div class="urow"><input type="text" id="uName" maxlength="32" value="' + esc(val.name) +
      '" data-init="' + esc(val.name) + '" placeholder="خالی = تصادفی">' + (v ? '' : '<button type="button" class="btn ghost" id="uDice" title="نام تصادفی">🎲</button>') + '</div></div>' +
    '<div class="f"><label for="uNote">یادداشت (فقط تو می‌بینی)</label><input type="text" id="uNote" maxlength="200" value="' + esc(val.note) + '" data-init="' + esc(val.note) + '"></div>' +
    '<div class="f">' + numInput('uLimit', 'حجم (گیگابایت، ۰ = نامحدود)', val.limitGB) + chips('uLimit', [[10, '۱۰'], [50, '۵۰'], [100, '۱۰۰'], [0, 'نامحدود']]) + '</div>' +
    '<div class="f">' + numInput('uDays', 'مدت (روز، ۰ = همیشه)', val.days) + chips('uDays', [[30, '۳۰'], [60, '۶۰'], [90, '۹۰'], [0, 'همیشه']]) + '</div>' +
    '<div class="f"><label class="sw"><input type="checkbox" id="uHold"' + (val.hold ? ' checked' : '') + ' data-init="' + val.hold + '"><span class="track"></span>' +
      '<span class="txt">مدت از اولین اتصال شروع شود</span></label></div>' +
    '<div class="f"><label for="uRd">صفر شدن خودکار مصرف</label><select id="uRd" data-init="' + val.rd + '">' +
      [[0, 'هرگز'], [1, 'روزانه'], [7, 'هفتگی'], [30, 'ماهانه']].map(([n, t]) => '<option value="' + n + '"' + (n === val.rd ? ' selected' : '') + '>' + t + '</option>').join('') +
      '</select><div class="help">در ساعت ۳:۳۰ بامداد به وقت ایران.</div></div>' +
    num('uRq', 'سقف اتصال در هر دوره (۰ = نامحدود)', val.rq, 'هر بار وصل شدن برنامه یک اتصال است.') +
    num('uDev', 'سقف دستگاه هم‌زمان (۰ = نامحدود)', val.dev, 'تقریبی؛ در هر نمونه‌ی Worker جدا شمرده می‌شود.') +
    num('uConc', 'سقف اتصال هم‌زمان (۰ = پیش‌فرض Worker)', val.conc, 'تقریبی؛ در هر نمونه جدا.') +
    '<div class="f"><label for="uRoute">مسیر</label><select id="uRoute" data-init="' + val.route + '">' +
      routeOpt('auto', 'خودکار', false) + routeOpt('edge', 'مستقیم از لبه', be.strict) + routeOpt('backend', 'از سرور خودت', !be.enabled) +
      '<option disabled>از خروجی (به‌زودی)</option></select></div>' +
    (v ? '' : '<div class="f"><label for="uCount">تعداد</label><select id="uCount">' +
      [1, 5, 10, 25, 50, 100].map((n) => '<option value="' + n + '">' + n + '</option>').join('') + '</select></div>') +
    '</div><div class="actions"><button class="btn" id="uSave" data-id="' + (v ? esc(v.id) : '') + '">' + (v ? 'ذخیره' : 'ساختن') + '</button>' +
    '<button class="btn ghost" id="uCancel">انصراف</button></div>';
}
function uOpenForm(v) {
  const box = $('uForm');
  box.innerHTML = uFormHTML(v);
  box.hidden = false;
  box.scrollIntoView({ block: 'nearest' });
}
function uReadForm(isEdit) {
  const out = {};
  const put = (key, id, conv) => {
    const el = $(id);
    if (!el) return;
    const raw = el.type === 'checkbox' ? String(el.checked) : el.value;
    if (isEdit && raw === el.dataset.init) return;
    out[key] = conv ? conv(el.type === 'checkbox' ? el.checked : raw) : raw;
  };
  put('name', 'uName');
  put('note', 'uNote');
  put('limitGB', 'uLimit', Number);
  put('days', 'uDays', (x) => Math.max(0, Math.round(Number(x))));
  put('hold', 'uHold', Boolean);
  put('rd', 'uRd', Number);
  put('rq', 'uRq', Number);
  put('dev', 'uDev', Number);
  put('conc', 'uConc', Number);
  put('route', 'uRoute');
  // Changing whether validity waits for the first connect needs the day count with it.
  if (isEdit && ('hold' in out) && !('days' in out)) out.days = Math.max(0, Math.round(Number($('uDays').value)));
  if (!isEdit) out.count = Number($('uCount').value);
  return out;
}

function wireUsersPane() {
  if (!$('uRows')) return;
  $('uQ').oninput = () => {
    clearTimeout(U.timer);
    U.timer = setTimeout(() => { U.q = $('uQ').value; U.offset = 0; loadUsers(); }, 300);
  };
  $('uStatus').onchange = () => { U.status = $('uStatus').value; U.offset = 0; loadUsers(); };
  $('uSort').onchange = () => { [U.sort, U.dir] = $('uSort').value.split(':'); loadUsers(); };
  $('uNew').onclick = () => uOpenForm(null);
  $('uAll').onchange = () => {
    for (const v of (U.data ? U.data.users : [])) if (v.kind === 'local') { if ($('uAll').checked) U.sel.add(v.id); else U.sel.delete(v.id); }
    renderUsers();
  };
  $('uPager').onclick = (e) => {
    const b = e.target.closest('[data-pg]');
    if (b) { U.offset = Math.max(0, U.offset + Number(b.dataset.pg) * U_PAGE); loadUsers(); }
  };
  $('uRows').onchange = (e) => {
    const c = e.target.closest('[data-sel]');
    if (c) { if (c.checked) U.sel.add(c.dataset.sel); else U.sel.delete(c.dataset.sel); renderBulk(); }
  };
  $('uBulk').onclick = (e) => {
    const b = e.target.closest('[data-bulk]');
    if (!b) return;
    const op = b.dataset.bulk;
    if (op === 'delete' && !confirm(U.sel.size + ' کاربر حذف شوند؟ لینک‌هایشان دیگر کار نمی‌کند.')) return;
    uMutate(async () => { await uJSON('POST', '/users/bulk', { rev: U.data.rev, ids: [...U.sel], op }); U.sel.clear(); }, 'انجام شد');
  };
  $('uBanners').onclick = (e) => { if (e.target.closest('[data-ua="shared"]')) jumpToField('accounts.sharedAccess'); };
  $('uRows').onclick = async (e) => {
    const b = e.target.closest('[data-ua]');
    if (!b) return;
    const id = b.dataset.id;
    const v = (U.data.users || []).find((x) => x.id === id);
    const act = b.dataset.ua;
    if (act === 'shared') { jumpToField('accounts.sharedAccess'); return; }
    if (!v) return;
    if (act === 'copy') { const ok = await copyText(v.links.sub); toast(ok ? 'لینک اشتراک کپی شد' : 'کپی نشد', !ok); return; }
    if (act === 'edit') { uOpenForm(v); return; }
    const path = '/users/' + encodeURIComponent(id);
    if (act === 'reset') uMutate(() => uJSON('POST', path + '/reset', { rev: U.data.rev }), 'مصرف این دوره صفر شد');
    if (act === 'rotate' && confirm('لینک، UUID و رمز تازه ساخته شود؟ لینک فعلی ' + v.name + ' دیگر کار نمی‌کند.')) {
      uMutate(() => uJSON('POST', path + '/rotate', { rev: U.data.rev }), 'لینک تازه ساخته شد');
    }
    if (act === 'delete' && confirm(v.name + ' حذف شود؟ لینکش دیگر کار نمی‌کند.')) {
      uMutate(() => api(path + '?rev=' + encodeURIComponent(U.data.rev), { method: 'DELETE' }), 'حذف شد');
    }
  };
  $('uForm').onclick = (e) => {
    const t = e.target;
    if (t.id === 'uCancel') { $('uForm').hidden = true; return; }
    if (t.id === 'uDice') { $('uName').value = 'user-' + Math.random().toString(36).slice(2, 6); return; }
    if (t.dataset.fill) { $(t.dataset.fill).value = t.dataset.v; return; }
    if (t.dataset.presetUser) {
      const p = U_PRESETS[t.dataset.presetUser][1];
      $('uLimit').value = p.limitGB; $('uDays').value = p.days; $('uHold').checked = p.hold; $('uRd').value = p.rd;
      $('uDev').value = p.dev || 0;
      return;
    }
    if (t.id === 'uSave') {
      const id = t.dataset.id;
      const body = uReadForm(!!id);
      body.rev = U.data.rev;
      uMutate(async () => {
        if (id) await uJSON('PATCH', '/users/' + encodeURIComponent(id), body);
        else await uJSON('POST', '/users', body);
        $('uForm').hidden = true;
      }, id ? 'ذخیره شد' : 'ساخته شد');
    }
  };
}
`;
}
