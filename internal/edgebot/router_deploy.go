package edgebot

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/forgepanel/forgepanel/internal/edge"
	"regexp"
	"sort"
	"strings"
)

// router_deploy.go — the Worker lifecycle commands and the ones that read a
// deployed Worker back (status, subscription links, WARP).

// validWorkerName is what a Worker script name may be: Cloudflare's own rule,
// tightened to lowercase so the name is also safe inside callback data and URLs.
var validWorkerName = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func (r *Router) handleDeploy(ctx context.Context, in Incoming, args []string) Result {
	token, account, errMsg := r.requireCreds(in.UserID)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	name, domain := "", ""
	if len(args) >= 1 {
		name = args[0]
	}
	if len(args) >= 2 {
		domain = args[1]
	}
	if name != "" && !validWorkerName.MatchString(name) {
		return r.reply(in, "اسم کانفیگ فقط می‌تونه حروف کوچک انگلیسی، عدد و خط تیره باشه (حداکثر ۴۰ حرف)، مثلاً "+ltr("my-edge")+".")
	}
	d, err := r.ops.Deploy(ctx, token, account, name, domain)
	if err != nil {
		// A Worker that uploaded but does not serve is its own failure, and it
		// used to be reported as a success with a dead panel link — the person
		// on the other end had no way to tell that from one still propagating.
		if edge.IsUnhealthy(err) {
			return r.reply(in, "❌ کانفیگ آپلود شد ولی سرویس نمی‌ده، برای همین لینک ندادم.\n\n"+
				errText(err)+"\n\nمعمولاً یعنی اسکریپت روی Cloudflare گیر کرده. دوباره دکمه 🚀 ساخت رو بزن؛ "+
				"اگه بازم شد، مطمئن شو حساب Workers فعاله و از محدودیت پلن رد نشده.")
		}
		return r.reply(in, "❌ ساخت ناموفق بود:\n"+errText(err))
	}
	if err := r.store.AddDeployment(in.UserID, d); err != nil {
		return r.reply(in, "ساخته شد، ولی نتونستم محلی ذخیره‌ش کنم: "+err.Error()+"\nکانفیگ: "+d.Origin)
	}
	var b strings.Builder
	// "live" is now a checked claim, not an assumption: Deploy probed the panel
	// and only returns without error once it answered.
	fmt.Fprintf(&b, "%s✅ کانفیگت ساخته و تست شد: %s\n\n", rlm, ltr(d.DisplayName()))
	if d.Recreated {
		b.WriteString(rlm + "ℹ️ بار اول ارور داد، دوباره ساختمش. KV، مسیر امن و UUID تغییری نکرده.\n\n")
	}
	fmt.Fprintf(&b, "%s🌐 آدرس:\n%s\n\n", rlm, d.Origin)
	fmt.Fprintf(&b, "%s🔗 اشتراک:\n%s\n\n", rlm, d.SubTemplate())
	fmt.Fprintf(&b, "%s📥 کانفیگ رایگان:\n%s\n", rlm, d.SharedSub())
	if d.Domain != "" {
		fmt.Fprintf(&b, "\n%s🏷 دامنه:\nhttps://%s\n", rlm, d.Domain)
	}
	b.WriteString("\n" + rlm + "💡 برای اینکه از ایران خوب کار کنه، یه آی‌پی تمیز Cloudflare اضافه کن — دکمه 🧹 پایین.")
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: b.String(), Buttons: [][]Button{
		{{Text: "🧹 آی‌پی تمیز", Data: "w:addip:" + d.Name}, {Text: "🔗 لینک‌ها", Data: "w:sub:" + d.Name}},
		{{Text: "⚙️ " + d.DisplayName(), Data: "w:menu:" + d.Name}, {Text: "🏠 منو", Data: "home"}},
	}}}}
}

func (r *Router) handleList(in Incoming) Result {
	deps := r.store.Deployments(in.UserID)
	if len(deps) == 0 {
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: "هنوز کانفیگی نداری. با دکمه زیر بساز 👇",
			Buttons: [][]Button{{{Text: "🚀 ساخت کانفیگ جدید", Data: "m:deploy"}, {Text: "🏠 منو", Data: "home"}}}}}}
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Name < deps[j].Name })
	var b strings.Builder
	b.WriteString("📋 کانفیگ‌های تو — برای مدیریت روی هرکدوم بزن:\n")
	var rows [][]Button
	for _, d := range deps {
		line := d.Origin
		if d.Domain != "" {
			line += " (+" + d.Domain + ")"
		}
		fmt.Fprintf(&b, "\n• %s\n  %s\n", d.Name, line)
		rows = append(rows, []Button{{Text: "⚙️ " + d.DisplayName(), Data: "w:menu:" + d.Name}})
	}
	rows = append(rows, []Button{{Text: "🚀 ساخت کانفیگ جدید", Data: "m:deploy"}, {Text: "🏠 منو", Data: "home"}})
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: b.String(), Buttons: rows}}}
}

func (r *Router) handleStatus(ctx context.Context, in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	st, err := r.ops.Status(ctx, d)
	if err != nil {
		// A Worker that throws (1101) or stopped answering is repaired by an
		// update, which detects it and rebuilds without changing any link.
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "⚠️ " + ltr(d.DisplayName()) + " الان جواب نمی‌ده.\n" + rlm + errText(err) +
				"\n\n" + rlm + "🚑 دکمه‌ی تعمیر رو بزن — کانفیگ رو از نو می‌سازه، لینک‌ها و تنظیماتت عوض نمی‌شن.",
			Buttons: [][]Button{{{Text: "🚑 تعمیر", Data: "w:update:" + d.Name, Style: "success"}}, r.backToWorker(in.UserID, d.Name)}}}}
	}
	// Manual clean IPs live in the config, separate from the auto-refreshed store;
	// show them too so IPs the user added are visibly counted (both are served).
	manualIPs := 0
	if cfg, err := r.ops.GetConfig(ctx, d); err == nil {
		manualIPs = len(asStringSlice(cfg["cleanIPs"]))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s📊 %s\n\n", rlm, ltr(d.DisplayName()))
	fmt.Fprintf(&b, "%s• نسخه: %s\n", rlm, ltr(st.Version))
	fmt.Fprintf(&b, "%s• کاربرها: %s\n", rlm, ltr(itoa(st.Users)))
	fmt.Fprintf(&b, "%s• آی‌پی تمیز (دستی): %s\n", rlm, ltr(itoa(manualIPs)))
	fmt.Fprintf(&b, "%s• آی‌پی تمیز (خودکار): %s (بروزرسانی %s)\n", rlm, ltr(itoa(st.CleanIPs.Count)), ltr(orNever(st.CleanIPs.UpdatedAt)))
	// Never the backend's address: it is the operator's infrastructure.
	fmt.Fprintf(&b, "%s• بک‌اند: %s\n", rlm, backendSummary(st.BackendMode, r.ops.BackendManaged()))
	fmt.Fprintf(&b, "%s• تعویض مسیر: %s\n", rlm, ltr(orNever(st.SecurePathRotatedAt)))
	if line := r.quotaLine(ctx, in.UserID); line != "" {
		b.WriteString(line)
	}
	fmt.Fprintf(&b, "\n%s🖥 پنل:\n%s\n", rlm, d.PanelURL())
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: b.String(), Buttons: [][]Button{
		{{Text: "🔗 لینک‌ها", Data: "w:sub:" + d.Name}, {Text: "🧹 آی‌پی تمیز", Data: "w:addip:" + d.Name}},
		{{Text: "🖥 باز کردن پنل", URL: d.PanelURL()}, {Text: "🔄 تازه کن", Data: "w:status:" + d.Name}},
		r.backToWorker(in.UserID, d.Name),
	}}}}
}

// quotaLine is the account's free-plan usage today. The 100k/day cap is
// account-wide and the usual reason a working config "dies at night", so it is
// shown with a warning well before the cut-off. Empty when it can't be read
// (an older token without Account Analytics) — status still renders.
func (r *Router) quotaLine(ctx context.Context, userID int64) string {
	token, account, ok := r.store.Creds(userID)
	if !ok {
		return ""
	}
	n, err := r.ops.DailyRequests(ctx, token, account)
	if err != nil {
		return ""
	}
	pct := n * 100 / edge.FreeDailyRequests
	s := fmt.Sprintf("%s• مصرف امروز Cloudflare: %s از %s درخواست (%s٪)\n", rlm,
		ltr(itoa(int(n))), ltr(itoa(edge.FreeDailyRequests)), ltr(itoa(int(pct))))
	if pct >= 80 {
		s += rlm + "⚠️ نزدیک سقف روزانه‌ی رایگانه — بعد از سقف تا ساعت ۳:۳۰ بامداد (به وقت ایران) قطع می‌شه. یه حساب Cloudflare دیگه وصل کن یا مصرف رو کم کن.\n"
	}
	return s
}

func (r *Router) handleConfigDump(ctx context.Context, in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	cfg, err := r.ops.GetConfig(ctx, d)
	if err != nil {
		return r.reply(in, "نتونستم تنظیمات رو بخونم:\n"+errText(err))
	}
	raw, _ := json.MarshalIndent(redactConfig(cfg), "", "  ")
	body := string(raw)
	const max = 3500
	if len(body) > max {
		body = body[:max] + "\n… (کوتاه شد — برای کاملش پنل رو باز کن)"
	}
	return r.reply(in, "📄 تنظیمات "+d.Name+":\n"+body)
}

func (r *Router) handleSub(ctx context.Context, in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	base := d.Origin + "/" + d.SecurePath
	var b strings.Builder
	fmt.Fprintf(&b, "%s🔗 لینک اشتراک — %s\n\n", rlm, ltr(d.DisplayName()))
	fmt.Fprintf(&b, "%s👇 این لینک رو توی برنامه‌ت (v2rayNG / Streisand / Hiddify / …) وارد کن:\n", rlm)
	fmt.Fprintf(&b, "%s/sub/?patt=0\n\n", base)
	// Patterniha: fp=unsafe + cipher suites + two-stage ClientHello fragment.
	// Older cores reject the fragment settings, hence a separate link.
	fmt.Fprintf(&b, "%s🧬 با تنظیمات پترنیها (Patterniha — فینگرپرینت unsafe، cipher suites و finalmask):\n", rlm)
	fmt.Fprintf(&b, "%s/sub/?patt=1\n", base)
	fmt.Fprintf(&b, "%sهر دو کنار هم (برنامه سریع‌ترین رو انتخاب می‌کنه):\n%s/sub/?patt=both\n", rlm, base)
	fmt.Fprintf(&b, "%sℹ️ پترنیها فقط با هسته Xray جدید کار می‌کنه: v2rayNG نسخه ۲.۲.۶ به بالا یا v2rayN جدید. اگه وصل نشد، لینک معمولی بالا رو بزن.\n\n", rlm)
	fmt.Fprintf(&b, "%s📱 یا صفحه نصب با QR (روی گوشی باز کن):\n", rlm)
	fmt.Fprintf(&b, "%s/import/\n\n", base)
	fmt.Fprintf(&b, "%s— اگه فیلترینگ خیلی شدید بود، این دوتا رو امتحان کن —\n", rlm)
	fmt.Fprintf(&b, "%s🛡 سرورلس:\n%s/sub/?serverless=cf\n\n", rlm, base)
	fmt.Fprintf(&b, "%s🧩 اسمارت‌فرگمنت:\n%s/sub/?smartfrag=1\n", rlm, base)
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: b.String(), Buttons: [][]Button{
		{{Text: "📋 کپی لینک معمولی", Copy: base + "/sub/?patt=0", Style: "primary"}},
		{{Text: "🧬 کپی لینک پترنیها", Copy: base + "/sub/?patt=1"}, {Text: "📋 کپی هر دو", Copy: base + "/sub/?patt=both"}},
		{{Text: "📱 صفحه نصب با QR", URL: base + "/import/"}, {Text: "📲 برنامه‌ها", Data: "m:apps"}},
		r.backToWorker(in.UserID, d.Name),
	}}}}
}

func (r *Router) handleRotate(ctx context.Context, in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	fresh, err := r.ops.RotatePath(ctx, d)
	if err != nil {
		return r.reply(in, "تعویض مسیر ناموفق بود:\n"+errText(err))
	}
	_ = r.store.UpdateDeployment(in.UserID, d.Name, func(dd *Deployment) { dd.SecurePath = fresh })
	return Result{Outs: []Out{{ChatID: in.ChatID,
		Text:    rlm + "♻️ مسیر " + ltr(d.DisplayName()) + " عوض شد.\n\n" + rlm + "پنل جدید:\n" + d.Origin + "/" + fresh + "/panel\n\n" + rlm + "⚠️ همه لینک‌های قبلی از کار افتادن — اشتراک‌ها رو دوباره برای کاربرات بفرست.",
		Buttons: [][]Button{r.backToWorker(in.UserID, d.Name)}}}}
}

func (r *Router) handleUpdate(ctx context.Context, in Incoming, args []string) Result {
	token, account, errMsg := r.requireCreds(in.UserID)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	if err := r.ops.Update(ctx, token, account, d); err != nil {
		return r.reply(in, "بروزرسانی ناموفق بود:\n"+errText(err))
	}
	// Re-apply the operator's current backend/relay settings so an old Worker
	// picks up the shared identity (VLESS UUID + Trojan password) it needs to
	// exit through the shared backend. Best-effort: the code refresh already
	// succeeded, so a seeding hiccup only means the settings weren't re-applied.
	msg := rlm + "🔄 " + ltr(d.DisplayName()) + " با آخرین نسخه و تنظیمات به‌روز شد. کاربرها و مسیر امن حفظ شدن."
	changed, err := r.ops.SeedDefaults(ctx, d)
	switch {
	case err != nil:
		msg = rlm + "🔄 " + ltr(d.DisplayName()) + " با آخرین نسخه آپلود شد، ولی اعمال تنظیمات بک‌اند ناموفق بود:\n" + errText(err)
	case changed:
		// Only when the client identity really changed — otherwise users would be
		// told to re-import for nothing.
		msg += "\n\n" + rlm + "⚠️ شناسه‌ی اتصال عوض شد: یک‌بار اشتراک رو دوباره وارد کن."
	}
	return Result{Outs: []Out{{ChatID: in.ChatID,
		Text:    msg,
		Buttons: [][]Button{r.backToWorker(in.UserID, d.Name)}}}}
}

func (r *Router) handleDestroyAsk(in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	return Result{Outs: []Out{{
		ChatID: in.ChatID,
		Text:   rlm + "⚠️ کانفیگ " + ltr(d.DisplayName()) + " حذف بشه؟\nهمه لینک‌های اشتراکش فوری از کار می‌افتن.",
		Buttons: [][]Button{{
			{Text: "🗑 بله، حذف کن", Style: "danger", Data: "destroy:" + d.Name},
			{Text: "انصراف", Data: "cancel:"},
		}},
	}}}
}

func (r *Router) doDestroy(ctx context.Context, in Incoming, name string) Result {
	token, account, errMsg := r.requireCreds(in.UserID)
	if errMsg != "" {
		return Result{CallbackAnswer: "بدون توکن.", Outs: []Out{{ChatID: in.ChatID, Text: errMsg}}}
	}
	d, ok := r.store.Deployment(in.UserID, name)
	if !ok {
		return Result{CallbackAnswer: "پیدا نشد.", Outs: []Out{{ChatID: in.ChatID, Text: "کانفیگی به اسم " + name + " نیست."}}}
	}
	if err := r.ops.Destroy(ctx, token, account, d, false); err != nil {
		return Result{CallbackAnswer: "ناموفق.", Outs: []Out{{ChatID: in.ChatID, Text: "حذف ناموفق بود:\n" + errText(err)}}}
	}
	_ = r.store.RemoveDeployment(in.UserID, name)
	return Result{CallbackAnswer: "حذف شد.", Outs: []Out{{ChatID: in.ChatID, Text: "🗑 " + name + " حذف شد.", Buttons: homeButton()}}}
}

func (r *Router) handleDomain(ctx context.Context, in Incoming, args []string) Result {
	token, account, errMsg := r.requireCreds(in.UserID)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	d, rest, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	if len(rest) < 1 {
		return r.reply(in, "روش استفاده: /domain [نام] <hostname>\nزون این دامنه باید توی همین حساب Cloudflare باشه.")
	}
	host := strings.TrimSpace(rest[0])
	if err := r.ops.AttachDomain(ctx, token, account, d, host); err != nil {
		return r.reply(in, "نتونستم "+host+" رو وصل کنم:\n"+errText(err))
	}
	_ = r.store.UpdateDeployment(in.UserID, d.Name, func(dd *Deployment) { dd.Domain = host })
	return Result{Outs: []Out{{ChatID: in.ChatID,
		Text:    "🌐 " + host + " به " + d.Name + " وصل شد. چند لحظه طول می‌کشه تا فعال بشه؛ بعد همون اشتراک آدرس workers.dev رو سرو می‌کنه.",
		Buttons: [][]Button{r.backToWorker(in.UserID, d.Name)}}}}
}

func (r *Router) handleWarp(ctx context.Context, in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	n, err := r.ops.Warp(ctx, d)
	if err != nil {
		return r.reply(in, "ثبت WARP ناموفق بود:\n"+errText(err))
	}
	return Result{Outs: []Out{{ChatID: in.ChatID,
		Text: rlm + fmt.Sprintf("🛡 %d حساب WARP ثبت و به %s اضافه شد.\n", n, ltr(d.Name)) +
			rlm + "حالا اشتراک شامل نودهای WireGuard + AmneziaWG هم هست.",
		Buttons: [][]Button{{{Text: "📥 دانلود فایل WARP", Data: "w:warpconf:" + d.Name}}, r.backToWorker(in.UserID, d.Name)}}}}
}

func (r *Router) handleWarpConf(ctx context.Context, in Incoming, args []string) Result {
	d, _, errMsg := r.mustDeployment(in, args)
	if errMsg != "" {
		return r.reply(in, errMsg)
	}
	plain, pro, err := r.ops.WarpConf(ctx, d)
	if err != nil {
		return r.reply(in, "نتونستم فایل conf رو بسازم:\n"+errText(err))
	}
	return Result{Outs: []Out{
		{ChatID: in.ChatID, Text: "WireGuard (ساده):\n" + plain},
		{ChatID: in.ChatID, Text: "AmneziaWG (مخفی):\n" + pro},
	}}
}

func orNever(s string) string {
	if strings.TrimSpace(s) == "" {
		return "never"
	}
	return s
}

// backendSummary describes backend mode without revealing where it points.
func backendSummary(mode string, managed bool) string {
	switch {
	case mode == "" || mode == "off":
		return "خاموش"
	case managed:
		return "🛡 روشن — خروج فقط از سرورهای اپراتور"
	default:
		return "روشن"
	}
}

// redactedValue replaces a secret in the /config dump.
const redactedValue = "••••"

// redactConfig returns a copy of a Worker config that is safe to show a user:
// the shared identity (every bot-deployed Worker uses the same one), the
// operator's backend addresses and token, relay hosts and any chain-proxy
// credentials are masked. The original map is not modified.
func redactConfig(cfg map[string]any) map[string]any {
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	for _, k := range []string{"vlessUUID", "trojanPassword", "proxyIPs", "chainProxy", "telegramBotToken", "feedPullToken"} {
		if v, ok := out[k]; ok && v != nil && v != "" {
			out[k] = redactedValue
		}
	}
	if be, ok := cfg["backend"].(map[string]any); ok {
		safe := make(map[string]any, len(be))
		for k, v := range be {
			safe[k] = v
		}
		for _, k := range []string{"url", "urls", "token"} {
			if _, ok := safe[k]; ok {
				safe[k] = redactedValue
			}
		}
		out["backend"] = safe
	}
	return out
}
