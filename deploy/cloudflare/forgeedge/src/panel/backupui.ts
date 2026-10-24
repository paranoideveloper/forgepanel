/**
 * Client script for the backup controls at the end of the Expert pane:
 * download a backup, then preview and apply a restore.
 *
 * Inlined by `ui.ts` into the same <script> as `script.ts` and shares the
 * globals of it and of statsui.ts ($, api, esc, toast, loadAll, fieldsFlat,
 * ltrHTML, fmtNum); expertPane() includes backupPaneHTML() and wirePane()
 * calls wireBackupPane(). A restore is always previewed first: Apply stays
 * disabled until a preview of exactly the text and option now on screen has
 * succeeded, so what is applied is what the operator read.
 */
export function backupScript(): string {
  return String.raw`
/* ---------- backup ---------- */
function backupPaneHTML() {
  return '<h2 style="margin-top:1.4rem">پشتیبان</h2>' +
    '<p class="blurb">یک فایل از تنظیمات، آی‌پی‌های تمیز، حساب‌های WARP و کانفیگ‌های ساب خارجی؛ برای برگرداندن یک ویرایش خراب ' +
      'یا بردن Worker به یک حساب Cloudflare دیگر. فید کاربران در فایل نیست، پنل دوباره آن را می‌فرستد.</p>' +
    '<div class="f caution"><label class="sw"><input type="checkbox" id="bkWithSecrets"><span class="track"></span>' +
      '<span class="txt">رمزها و کلیدها هم در فایل باشند</span></label>' +
      '<div class="help">چنین فایلی یعنی دسترسی کامل به این Worker: مسیر امن، توکن استقرار، هش رمز پنل، UUID و رمز Trojan، ' +
        'کلیدهای WARP و توکن‌ها. آن را برای کسی نفرست و جای امن نگه دار. بدون این گزینه این‌ها در فایل پوشانده یا حذف می‌شوند.</div></div>' +
    '<div class="actions"><button class="btn" id="bkDownload">دانلود فایل پشتیبان</button></div>' +
    '<h2 style="margin-top:1.4rem">بازگردانی</h2>' +
    '<p class="blurb">اول پیش‌نمایش بگیر: می‌بینی چه چیزی عوض می‌شود و تا «اعمال» را نزنی چیزی نوشته نمی‌شود. ' +
      'چیزی که در فایل پوشانده شده یا نیست، همان که این Worker دارد می‌ماند.</p>' +
    '<div class="f"><label for="bkFile">فایل پشتیبان</label><input type="file" id="bkFile" accept=".json,application/json"></div>' +
    '<div class="f wide" style="margin-top:.6rem"><label for="bkText">یا متن فایل را این‌جا بچسبان</label>' +
      '<textarea id="bkText" spellcheck="false"></textarea></div>' +
    '<div class="f caution" style="margin-top:.6rem"><label class="sw"><input type="checkbox" id="bkRestoreSecrets"><span class="track"></span>' +
      '<span class="txt">رمزها و هویت را هم بازگردان</span></label>' +
      '<div class="help">مسیر امن، توکن استقرار، رمز پنل، UUID، رمز Trojan و نمک مسیر از فایل گذاشته می‌شوند و لینک‌ها و کانفیگ‌هایی ' +
        'که الان دست کاربران است از کار می‌افتند. فقط برای فایلی که با رمزها گرفته شده؛ بدون این گزینه این‌ها دست نمی‌خورند.</div></div>' +
    '<div class="actions"><button class="btn ghost" id="bkPreview">پیش‌نمایش</button>' +
      '<button class="btn danger" id="bkApply" disabled>اعمال بازگردانی</button></div>' +
    '<div id="bkOut" class="bk" hidden></div>';
}

const BK_SECTIONS = {
  cleanIPs: 'آی‌پی‌های تمیز خودکار', warp: 'حساب‌های WARP', external: 'کانفیگ‌های ساب خارجی', users: 'کاربران',
};
function bkLine(html, tone) { return '<li' + (tone ? ' class="' + tone + '"' : '') + '>' + html + '</li>'; }
function bkCount(n) { return n == null ? '—' : ltrHTML(fmtNum(n)); }
function bkSectionLine(s) {
  const name = BK_SECTIONS[s.name] ? esc(BK_SECTIONS[s.name]) : ltrHTML(s.name);
  if (s.action === 'replace') {
    return bkLine(name + ': جایگزین می‌شود (الان ' + bkCount(s.current) + '، در فایل ' + bkCount(s.incoming) + ')');
  }
  if (s.action === 'same') return bkLine(name + ': با فایل یکی است');
  if (s.action === 'keep') return bkLine(name + ': در فایل نیست، دست نمی‌خورد');
  return bkLine(name + ': این نسخه‌ی Worker آن را نمی‌شناسد و نادیده گرفته می‌شود', 'warn');
}
// A changed path shows its form label when it has one; the raw path otherwise.
function bkPathLabel(p) {
  const f = fieldsFlat().find((x) => x.path === p);
  return f ? esc(f.label) : '<code>' + esc(p) + '</code>';
}
function bkSummaryHTML(s) {
  const items = [];
  const made = s.createdAt ? String(s.createdAt).slice(0, 16).replace('T', ' ') + ' UTC' : '—';
  items.push(bkLine('فایل ' + ltrHTML(made) + ' · نسخه‌ی ' + ltrHTML(s.appVersion || '—') + ' · ' +
    (s.secretsIncluded ? 'با رمزها' : 'بدون رمزها')));
  items.push(bkLine(s.configChanges.length
    ? 'تنظیمات: ' + bkCount(s.configChanges.length) + ' مورد عوض می‌شود: ' + s.configChanges.map(bkPathLabel).join('، ')
    : 'تنظیمات: با فایل یکی است'));
  const identity = { keep: 'هویت و ورود: دست نمی‌خورد', same: 'هویت و ورود: با فایل یکی است', replace: 'هویت و ورود: از فایل گذاشته می‌شود' };
  items.push(bkLine(identity[s.identity] || '', s.identity === 'replace' ? 'bad' : ''));
  if (s.securePathChanges) {
    items.push(bkLine('مسیر امن عوض می‌شود: همه‌ی لینک‌های پنل و اشتراکِ فعلی از کار می‌افتند و پنل به آدرس تازه می‌رود.', 'bad'));
  }
  if (s.clientIdentityChanges) {
    items.push(bkLine('UUID، رمز Trojan یا نمک مسیر عوض می‌شود: کانفیگ‌هایی که الان دست کاربران است از کار می‌افتند.', 'bad'));
  }
  if (s.deployTokenChanges) {
    items.push(bkLine('توکن استقرار عوض می‌شود: ربات یا پنلی که با توکن فعلی به این Worker وصل است تا توکن تازه را نگیرد دسترسی ندارد.', 'bad'));
  }
  if (s.passwordChanges) items.push(bkLine('رمز پنل همان رمزِ Worker فایل می‌شود و نشست‌های دیگر بسته می‌شوند.', 'warn'));
  for (const sec of s.sections) items.push(bkSectionLine(sec));
  items.push(bkLine('نوشتن در KV: ' + bkCount(s.writes) + ' (سقف رایگان ' + ltrHTML('1,000') + ' در روز)'));
  return '<ul>' + items.join('') + '</ul>';
}

let BK_PREVIEWED = null; // { key, summary } of the last preview that succeeded
function bkKey() { return ($('bkRestoreSecrets').checked ? '1:' : '0:') + $('bkText').value; }
function bkInvalidate() { BK_PREVIEWED = null; $('bkApply').disabled = true; }
function bkShow(html, bad) {
  const out = $('bkOut');
  out.hidden = false;
  out.innerHTML = html;
  out.classList.toggle('bad', !!bad);
}
function bkPost(preview) {
  const q = '?restoreSecrets=' + ($('bkRestoreSecrets').checked ? '1' : '0') + (preview ? '&preview=1' : '');
  return api('/backup/restore' + q, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: $('bkText').value,
  });
}
function bkDownload(bundle, full) {
  const name = 'forgeedge-backup-' + String(bundle.createdAt || '').slice(0, 10) + (full ? '-full' : '') + '.json';
  const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function wireBackupPane() {
  const dl = $('bkDownload');
  if (!dl) return;
  dl.onclick = async () => {
    const full = $('bkWithSecrets').checked;
    if (full && !confirm('این فایل دسترسی کامل به Worker می‌دهد: مسیر امن، توکن استقرار و همه‌ی رمزها. آن را جای امن نگه دار. ادامه؟')) return;
    try {
      bkDownload(await api('/backup' + (full ? '?includeSecrets=1' : '')), full);
      toast('فایل پشتیبان دانلود شد');
    } catch (e) { toast(e.message, true); }
  };
  $('bkFile').onchange = () => {
    const file = $('bkFile').files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => { $('bkText').value = String(reader.result); bkInvalidate(); };
    reader.onerror = () => toast('فایل خوانده نشد', true);
    reader.readAsText(file);
  };
  $('bkText').oninput = bkInvalidate;
  $('bkRestoreSecrets').onchange = bkInvalidate;
  $('bkPreview').onclick = async () => {
    const key = bkKey();
    try {
      const body = await bkPost(true);
      BK_PREVIEWED = { key, summary: body.summary };
      bkShow(bkSummaryHTML(body.summary));
      $('bkApply').disabled = body.summary.writes === 0;
    } catch (e) {
      bkInvalidate();
      bkShow(esc(e.message), true);
    }
  };
  $('bkApply').onclick = async () => {
    if (!BK_PREVIEWED || BK_PREVIEWED.key !== bkKey()) { bkInvalidate(); toast('اول دوباره پیش‌نمایش بگیر', true); return; }
    const risky = BK_PREVIEWED.summary.identity === 'replace';
    if (!confirm(risky
      ? 'هویت و رمزها هم از فایل گذاشته می‌شوند و لینک‌های فعلی از کار می‌افتند. اعمال شود؟'
      : 'بازگردانی اعمال شود؟')) return;
    try {
      const body = await bkPost(false);
      bkInvalidate();
      if (body.panel) {
        alert('آدرس تازه‌ی پنل:\n' + body.panel);
        location.href = body.panel;
        return;
      }
      await loadAll();
      toast('بازگردانی شد');
    } catch (e) { toast(e.message, true); }
  };
}
`;
}
