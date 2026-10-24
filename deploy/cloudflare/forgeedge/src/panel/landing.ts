/**
 * The end-user landing page: `/<securePath>/import/<sub_token>`.
 *
 * Unlike the admin panel, this holds no secret an ordinary subscriber shouldn't
 * see — it is built FROM their own subscription token, which already lives in
 * their config. It gives them one-tap import into the common clients plus a QR
 * to scan from a phone, so onboarding a family member is "open link, tap your
 * app" instead of "copy this URL into the right box".
 */

import { qrSvg } from './qr';
import type { StatusView, UserState } from '../accounts/types';

interface ImportTarget {
  label: string;
  /** Builds the client's deep-link from the subscription URL. */
  link: (subUrl: string) => string;
}

// The deep-link schemes the mainstream clients register. Where a client wants
// the raw URL after a prefix (Streisand/Hiddify) we pass it verbatim; the rest
// take it url-encoded as a query param.
const TARGETS: ImportTarget[] = [
  { label: 'v2rayNG', link: (u) => `v2rayng://install-sub?url=${encodeURIComponent(u)}` },
  { label: 'Streisand', link: (u) => `streisand://import/${u}` },
  { label: 'Hiddify', link: (u) => `hiddify://import/${u}` },
  { label: 'sing-box', link: (u) => `sing-box://import-remote-profile?url=${encodeURIComponent(u)}` },
  { label: 'Clash Meta', link: (u) => `clash://install-config?url=${encodeURIComponent(u)}` },
  { label: 'Mihomo Party', link: (u) => `clashmeta://install-config?url=${encodeURIComponent(u)}` },
  { label: 'Shadowrocket', link: (u) => `shadowrocket://add/sub://${btoa(u)}` },
];

// Direct per-format links, for pasting into anything the buttons miss.
const FORMATS = ['v2ray', 'clash', 'sing-box', 'xray'];

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string
  ));
}

const STATE: Record<UserState, [string, string]> = {
  active: ['فعال', '#27D17C'],
  not_started: ['هنوز شروع نشده', '#27D17C'],
  disabled: ['غیرفعال', '#F5A524'],
  expired: ['منقضی شده', '#F31260'],
  limited: ['حجم تمام شده', '#F31260'],
  requests: ['سقف اتصال پر شده', '#F31260'],
};

function fmtBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

const ltr = (s: string) => `<bdi dir="ltr">${esc(s)}</bdi>`;

function ago(ms: number, now: number): string {
  if (!ms) return 'هنوز وصل نشده';
  const h = Math.floor((now - ms) / 3_600_000);
  if (h < 1) return 'کمتر از یک ساعت پیش';
  if (h < 24) return `${ltr(String(h))} ساعت پیش`;
  return `${ltr(String(Math.floor(h / 24)))} روز پیش`;
}

/**
 * The account card: state, usage against the cap, days left, next reset and a
 * coarse last-seen. Only the fields of StatusView, which holds nothing secret.
 * Styled inline so a page without it keeps today's bytes exactly.
 */
function statusHTML(s: StatusView, now: number): string {
  const [label, color] = STATE[s.state];
  const pct = s.limit > 0 ? Math.min(100, Math.floor((s.used * 100) / s.limit)) : 0;
  const days = s.daysLeft !== null
    ? `${ltr(String(s.daysLeft))} روز مانده`
    : s.holdDays ? `از اولین اتصال ${ltr(String(s.holdDays))} روز` : 'بدون تاریخ انقضا';
  const row = (k: string, v: string) =>
    `<div style="display:flex;justify-content:space-between;gap:12px;margin-top:8px"><span style="color:var(--mut)">${k}</span><span>${v}</span></div>`;
  return `<div class="card" dir="rtl" lang="fa">` +
    `<div style="display:flex;justify-content:space-between;align-items:center"><strong>وضعیت اشتراک</strong>` +
    `<span style="color:${color};font-weight:600">${label}</span></div>` +
    row('مصرف', `${ltr(fmtBytes(s.used))} از ${s.limit > 0 ? ltr(fmtBytes(s.limit)) : 'نامحدود'}`) +
    (s.limit > 0 ? `<div style="height:6px;background:var(--line);border-radius:6px;margin-top:6px;overflow:hidden">` +
      `<div style="height:100%;width:${pct}%;background:${pct >= 90 ? '#F31260' : 'var(--acc)'}"></div></div>` : '') +
    row('اعتبار', days) +
    (s.nextReset ? row('صفر شدن مصرف', ltr(new Date(s.nextReset).toISOString().slice(0, 10))) : '') +
    row('آخرین اتصال', ago(s.lastSeen, now)) +
    `<p class="hint">تقریبی است و با کمی تأخیر به‌روز می‌شود.</p></div>\n  `;
}

export function landingHTML(
  host: string, securePath: string, subToken: string, title: string, status?: StatusView, now = Date.now(),
): string {
  const subUrl = `https://${host}/${securePath}/sub/${subToken}`;
  const buttons = TARGETS.map((t) =>
    `<a class="app" href="${esc(t.link(subUrl))}">${esc(t.label)}</a>`).join('');
  const formats = FORMATS.map((f) =>
    `<a class="fmt" href="${esc(`${subUrl}/${f}`)}">${esc(f)}</a>`).join('');

  return `<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>${esc(title)}</title>
<style>
  :root { color-scheme: light dark; --bg:#0F1420; --card:#141A24; --line:rgba(255,255,255,.10); --fg:#E7ECF3; --mut:rgba(231,236,243,.6); --acc:#27D17C; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; padding:24px 16px; }
  .wrap { max-width:520px; margin:0 auto; }
  h1 { font-size:20px; margin:0 0 4px; }
  .sub { color:var(--mut); margin:0 0 20px; font-size:13px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:20px; margin-bottom:16px; }
  .qr { display:flex; justify-content:center; margin-bottom:8px; }
  .qr svg { border-radius:10px; }
  .urlrow { display:flex; gap:8px; margin-top:8px; }
  .urlrow input { flex:1; background:var(--bg); border:1px solid var(--line); color:var(--fg); border-radius:10px; padding:10px; font-size:12px; }
  button, .app, .fmt { font:inherit; cursor:pointer; }
  #copy { background:var(--acc); border:none; color:#04110A; font-weight:600; border-radius:10px; padding:0 16px; }
  h2 { font-size:13px; text-transform:uppercase; letter-spacing:.05em; color:var(--mut); margin:0 0 10px; }
  .apps { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
  .app { display:block; text-align:center; text-decoration:none; background:var(--bg); border:1px solid var(--line); color:var(--fg); border-radius:12px; padding:14px; font-weight:600; }
  .app:hover { border-color:var(--acc); }
  .fmts { display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }
  .fmt { text-decoration:none; color:var(--mut); border:1px solid var(--line); border-radius:20px; padding:6px 12px; font-size:12px; }
  .hint { color:var(--mut); font-size:12px; margin:12px 0 0; }
</style></head><body><div class="wrap">
  <h1>${esc(title)}</h1>
  <p class="sub">Add this subscription to your app — tap a button, or scan the code.</p>
  ${status ? statusHTML(status, now) : ''}<div class="card">
    <div class="qr">${qrSvg(subUrl)}</div>
    <div class="urlrow">
      <input id="url" value="${esc(subUrl)}" readonly onclick="this.select()">
      <button id="copy">Copy</button>
    </div>
  </div>
  <div class="card">
    <h2>One-tap import</h2>
    <div class="apps">${buttons}</div>
    <div class="fmts"><span class="hint" style="margin:0">Direct:</span>${formats}</div>
    <p class="hint">If a button does nothing, your app isn't installed — copy the URL above and paste it into the app's "Add subscription".</p>
  </div>
</div><script>
  document.getElementById('copy').addEventListener('click', async () => {
    const el = document.getElementById('url'); el.select();
    try { await navigator.clipboard.writeText(el.value); } catch (e) { document.execCommand('copy'); }
    const b = document.getElementById('copy'); b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1500);
  });
</script></body></html>`;
}
