/**
 * Client script for the Overview's live figures: the subscription's entry
 * count, sockets, traffic, Cloudflare usage with its 90% banner, and the clean-IP
 * tile counting both lists.
 *
 * Inlined by `ui.ts` into the same <script> as `script.ts` and shares its
 * globals ($, api, esc, STATUS, renderStats, applyStatusToDOM); renderStats
 * calls statusTiles, cleanIPTile and renderUsage from here. The tile builders
 * take the draft and the status as arguments so they can be tested on their own.
 */
export function statsScript(): string {
  return String.raw`
/* ---------- live figures ---------- */
function fmtNum(n) { return Number(n || 0).toLocaleString('en-US'); }
function fmtBytes(b) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = Number(b) || 0, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i === 0 ? String(v) : v.toFixed(1)) + ' ' + units[i];
}
// Numbers are wrapped LTR: in an RTL tile "12,345 / 100,000" would otherwise
// render with its two halves swapped.
function ltrHTML(s) { return '<bdi dir="ltr">' + esc(s) + '</bdi>'; }
function noteTile(label, valueHTML, tone, note, actionHTML) {
  return '<div class="stat' + (tone ? ' ' + tone : '') + '">' +
    '<div class="k">' + esc(label) + '</div><div class="v">' + valueHTML + '</div>' +
    (note ? '<div class="h">' + esc(note) + '</div>' : '') + (actionHTML || '') + '</div>';
}
// 100000 → "100k": the limit is a round figure, and a tile is narrow.
function fmtCompact(n) { return n >= 1000 && n % 1000 === 0 ? (n / 1000) + 'k' : fmtNum(n); }
function meterTile(label, used, limit, note) {
  const pct = limit > 0 ? Math.min(100, Math.floor(used * 100 / limit)) : 0;
  const tone = pct >= 90 ? 'bad' : pct >= 75 ? 'warn' : 'ok';
  return '<div class="stat ' + tone + '"><div class="k">' + esc(label) + '</div>' +
    '<div class="v">' + ltrHTML(fmtNum(used) + ' / ' + fmtCompact(limit)) + '</div>' +
    '<div class="meter"><i style="width:' + pct + '%"></i></div>' +
    (note ? '<div class="h">' + esc(note) + '</div>' : '') + '</div>';
}
// Both lists are served: the manual one in the config and the auto-refreshed
// store. Counting only the first made a working auto list look empty.
function cleanIPTile(draft, status) {
  const manual = Array.isArray(draft.cleanIPs) ? draft.cleanIPs.length : 0;
  const auto = (status.cleanIPs && status.cleanIPs.count) || 0;
  return noteTile('آی‌پی تمیز', ltrHTML(fmtNum(manual + auto)), manual + auto ? 'ok' : '',
    'دستی ' + manual + ' · خودکار ' + auto);
}
function statusTiles(status) {
  const out = [];
  const e = status.entries;
  if (e) {
    const many = e.links > e.warnAbove;
    // Too many: the fix is fewer clean IPs per fetch, one tap away.
    out.push(noteTile(e.scope === 'shared' ? 'کانفیگ در اشتراک' : 'کانفیگ بزرگ‌ترین اشتراک',
      ltrHTML(fmtNum(e.links)), many ? 'warn' : 'ok',
      many ? 'بالای ' + e.warnAbove + ' کانفیگ، برنامه‌ی موبایل کند یا هنگ می‌کند'
           : 'آی‌پی‌ها × پورت‌ها × پروتکل‌ها، به‌علاوه‌ی بقیه',
      many ? '<button type="button" class="linkbtn tilefix" onclick="jumpToField(\'cleanIPPerSub\')">' +
        'محدود کردن آی‌پی در هر به‌روزرسانی</button>' : ''));
  }
  if (status.live) {
    out.push(noteTile('اتصال زنده', ltrHTML(fmtNum(status.live.sockets)), '', 'فقط همین نمونه‌ی Worker؛ تقریبی'));
  }
  const t = status.traffic;
  if (t && t.users > 0) out.push(noteTile('ترافیک کاربران', ltrHTML(fmtBytes(t.usedBytes)), '', 'از فید پنل'));
  if (t && t.edgeBytes != null) out.push(noteTile('ترافیک لبه', ltrHTML(fmtBytes(t.edgeBytes)), '', ''));
  const u = status.usage;
  if (u) {
    if (u.today != null) out.push(meterTile('درخواست امروز', u.today, u.dailyLimit, 'صفر می‌شود ساعت ۳:۳۰ به وقت ایران'));
    if (u.month != null) out.push(noteTile('درخواست ۳۰ روز', ltrHTML(fmtNum(u.month)), '', ''));
    if (u.kv) out.push(meterTile('نوشتن KV امروز', u.kv.writes, u.kvLimits.writes, 'خواندن: ' + fmtNum(u.kv.reads)));
    if (u.error && u.today == null) out.push(noteTile('مصرف Cloudflare', '—', 'warn', u.error));
  }
  return out;
}
// The banner sits above every pane: past the daily cap every config stops, so
// it must not hide behind a tab.
function usageBannerText(status) {
  const u = status.usage;
  if (!u || !u.nearLimit || u.today == null) return '';
  const pct = Math.floor(u.today * 100 / u.dailyLimit);
  return '⚠️ ' + pct + '٪ از سقف روزانه‌ی رایگان Cloudflare مصرف شده (' + fmtNum(u.today) + ' از ' +
    fmtNum(u.dailyLimit) + ' درخواست). با رسیدن به سقف همه‌ی کانفیگ‌ها تا ساعت ۳:۳۰ بامداد به وقت ایران ' +
    '(۰۰:۰۰ UTC) قطع می‌شوند.';
}
function renderUsage(status) {
  const banner = $('usageBanner');
  const text = usageBannerText(status);
  banner.textContent = text;
  banner.hidden = !text;
  const hint = $('usageHint');
  if (hint) hint.hidden = !!status.usage;
}
// Saving changes what the subscription holds; re-read the status for the new
// count instead of re-deriving the subscription in the browser.
function refreshStats() {
  api('/status').then((s) => { STATUS = s; renderStats(); applyStatusToDOM(); }).catch(() => {});
}
`;
}
