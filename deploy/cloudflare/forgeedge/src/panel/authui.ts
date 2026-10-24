/**
 * Client script for the account controls: forgot-password on the login page,
 * logout, the change-password form, and the header's update badge and
 * copy-panel-link button.
 *
 * Inlined by `ui.ts` into the same <script> as `script.ts`, after it, so it
 * shares that script's globals ($, api, toast, STATUS, BASE) and the functions
 * here are visible to it in turn (enterApp calls showHeaderTools, wirePane
 * calls wireAccountPane). Its own module only to keep script.ts under the size
 * limit.
 */
export function authScript(): string {
  return String.raw`
/* ---------- account ---------- */
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (_) {}
  // No async clipboard (an old WebView, a denied permission): a hidden
  // selection is the fallback every browser still honours.
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (_) {}
  ta.remove();
  return ok;
}
function newPasswordProblem(pw, pw2) {
  if (pw.length < 10) return 'رمز باید دست‌کم ۱۰ نویسه باشد';
  if (pw !== pw2) return 'دو رمز یکی نیستند';
  return '';
}
// The server answers with a fresh session cookie, so the browser that set the
// password stays signed in while every other session is closed.
function putPassword(pw, headers) {
  return api('/password', {
    method: 'PUT',
    headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {}),
    body: JSON.stringify({ password: pw }),
  });
}

/* Forgot password: the deploy token as a bearer, the same route the bot uses. */
function wireRecovery() {
  const forgot = $('forgot');
  if (!forgot) return; // first run: the login form already takes the token
  forgot.onclick = () => {
    const box = $('recover');
    box.hidden = !box.hidden;
    if (!box.hidden) $('rtok').focus();
  };
  $('doRecover').onclick = async () => {
    const tok = $('rtok').value.trim();
    const pw = $('rpw').value;
    if (!tok) { toast('توکن استقرار را وارد کن', true); return; }
    const problem = newPasswordProblem(pw, $('rpw2').value);
    if (problem) { toast(problem, true); return; }
    try {
      await putPassword(pw, { Authorization: 'Bearer ' + tok });
      $('rtok').value = ''; $('rpw').value = ''; $('rpw2').value = '';
      await enterApp();
      toast('رمز تازه ثبت شد؛ نشست‌های دیگر بسته شدند');
    } catch (e) { toast(e.message, true); }
  };
}

/* Header: shown only once signed in. */
function renderUpdateBadge(u) {
  const pill = $('updPill');
  if (!u || !u.updateAvailable || !u.latest) { pill.hidden = true; return; }
  pill.innerHTML = 'نسخه‌ی تازه <bdi dir="ltr">v' + esc(String(u.latest).replace(/^v/, '')) + '</bdi>';
  // Only a github.com https link goes into the href; anything else stays text.
  const url = typeof u.releaseURL === 'string' && /^https:\/\/github\.com\//.test(u.releaseURL) ? u.releaseURL : '';
  if (url) pill.href = url; else pill.removeAttribute('href');
  pill.hidden = false;
}
function showHeaderTools() {
  $('copyUrl').hidden = false;
  $('logout').hidden = false;
  $('copyUrl').onclick = async () => {
    const ok = await copyText(STATUS.panel || (location.origin + BASE + '/panel'));
    toast(ok ? 'لینک پنل کپی شد' : 'کپی نشد — لینک را از نوار آدرس بردار', !ok);
  };
  // Logout rotates the session key on the server, so a copied cookie dies too.
  $('logout').onclick = async () => {
    try { await api('/logout', { method: 'POST' }); } catch (e) { toast(e.message, true); return; }
    location.reload();
  };
}

/* The change-password form, inside the Panel group (re-rendered with it). */
function accountPaneHTML() {
  return '<h2 style="margin-top:1.4rem">رمز مدیریت</h2>' +
    '<p class="blurb">با تغییر رمز همه‌ی نشست‌های دیگر بسته می‌شوند؛ همین مرورگر وارد می‌ماند.</p>' +
    '<div class="grid">' +
      '<div class="f"><label for="newPw">رمز تازه (حداقل ۱۰ نویسه)</label>' +
        '<input type="password" id="newPw" autocomplete="new-password"></div>' +
      '<div class="f"><label for="newPw2">تکرار رمز تازه</label>' +
        '<input type="password" id="newPw2" autocomplete="new-password"></div>' +
    '</div>' +
    '<div class="actions"><button class="btn" id="doChangePw">تغییر رمز</button>' +
      '<button class="btn ghost" id="copyToken">کپی توکن استقرار</button></div>' +
    '<p class="blurb" style="margin-top:.6rem">توکن استقرار را جایی امن نگه دار: اگر رمز یادت رفت، ' +
      'در صفحه‌ی ورود با «رمز را فراموش کرده‌ای؟» و همین توکن رمز تازه می‌گذاری.</p>';
}
function wireAccountPane() {
  const change = $('doChangePw');
  if (change) change.onclick = async () => {
    const pw = $('newPw').value;
    const problem = newPasswordProblem(pw, $('newPw2').value);
    if (problem) { toast(problem, true); return; }
    try {
      await putPassword(pw);
      $('newPw').value = ''; $('newPw2').value = '';
      toast('رمز عوض شد؛ نشست‌های دیگر بسته شدند');
    } catch (e) { toast(e.message, true); }
  };
  const copy = $('copyToken');
  if (copy) copy.onclick = async () => {
    const ok = !!STATUS.feedPushToken && await copyText(STATUS.feedPushToken);
    toast(ok ? 'توکن استقرار کپی شد' : 'کپی نشد', !ok);
  };
}

wireRecovery();
`;
}
