package edgebot

import (
	"context"
	"strings"
)

// router_ux.go holds the screens that make the bot self-service for someone who
// has never configured a proxy: which app to install, what to do when it does
// not connect, and a one-tap "Iran mode" that applies the recommended settings
// for the user's mobile operator. Download links point at the projects' own
// release pages and stores (verified live), never at a mirror.

// appLinks is the per-platform install list. Patterniha needs Xray core
// >= 26.6.22, which v2rayNG ships from 2.2.6.
func appsText() string {
	l := func(s string) string { return rlm + s + "\n" }
	var b strings.Builder
	b.WriteString(l("📲 برنامه‌ی مناسب گوشی یا کامپیوترت رو نصب کن، بعد لینک اشتراک رو از 🔗 لینک‌ها کپی کن و توی برنامه «Import from clipboard» بزن.\n"))
	b.WriteString(l("🤖 اندروید: v2rayNG (نسخه ۲.۲.۶ به بالا) یا Hiddify"))
	b.WriteString(l("🍏 آیفون / آیپد: Streisand یا V2Box"))
	b.WriteString(l("🪟 ویندوز: v2rayN یا Hiddify"))
	b.WriteString(l("🍎 مک: Hiddify یا v2rayN"))
	b.WriteString(l("🐧 لینوکس: Hiddify یا v2rayN"))
	b.WriteString("\n" + l("💡 روی کامپیوتر، برای اینکه همه‌ی برنامه‌ها (مثل ترمینال، ssh، بازی) هم از کانفیگ رد بشن، حالت TUN رو روشن کن — حالت System Proxy فقط مرورگر رو پوشش می‌ده."))
	return b.String()
}

func appsButtons() [][]Button {
	return [][]Button{
		{{Text: "🤖 v2rayNG", URL: "https://github.com/2dust/v2rayNG/releases/latest"}, {Text: "🤖 Hiddify (Play)", URL: "https://play.google.com/store/apps/details?id=app.hiddify.com"}},
		{{Text: "🍏 Streisand", URL: "https://apps.apple.com/app/id6450534064"}, {Text: "🍏 V2Box", URL: "https://apps.apple.com/app/id6446814690"}},
		{{Text: "🪟🍎 v2rayN", URL: "https://github.com/2dust/v2rayN/releases/latest"}, {Text: "💻 Hiddify (همه)", URL: "https://github.com/hiddify/hiddify-app/releases/latest"}},
		{{Text: "🏠 منو", Data: "home"}},
	}
}

// faqText answers what people actually get stuck on, each with the button
// that fixes it.
func faqText() string {
	l := func(s string) string { return rlm + s + "\n" }
	var b strings.Builder
	b.WriteString(l("❓ رفع مشکل — مشکل‌های رایج و راه‌حل سریع:\n"))
	b.WriteString(l("🔌 وصل نمی‌شه / خیلی کنده:"))
	b.WriteString(l("  ۱. توی کانفیگت 🇮🇷 حالت ایران رو بزن و اپراتورت رو انتخاب کن."))
	b.WriteString(l("  ۲. 🧹 آی‌پی تمیز → «تازه‌سازی خودکار»."))
	b.WriteString(l("  ۳. اشتراک رو توی برنامه به‌روز کن (Update subscription).\n"))
	b.WriteString(l("🧬 لینک پترنیها کار نمی‌کنه: برنامه‌ات قدیمیه — v2rayNG رو به ۲.۲.۶ به بالا آپدیت کن یا لینک معمولی رو بزن.\n"))
	b.WriteString(l("🚑 ارور 1101 یا «سرویس نمی‌ده»: توی کانفیگ 📊 وضعیت رو بزن؛ اگه خراب باشه دکمه‌ی 🚑 تعمیر نشونت می‌ده.\n"))
	b.WriteString(l("📈 شب‌ها قطع می‌شه: سقف روزانه‌ی رایگان Cloudflare (۱۰۰ هزار درخواست) پر شده. ساعت ۳:۳۰ بامداد خودش باز می‌شه — 📊 وضعیت مصرف امروز رو نشون می‌ده.\n"))
	b.WriteString(l("💻 روی کامپیوتر ssh یا ترمینال وصل نمی‌شه: توی برنامه حالت TUN رو روشن کن (نه System Proxy)."))
	b.WriteString(l("   یا: ssh -o ProxyCommand=\"nc -X 5 -x 127.0.0.1:10808 %h %p\" user@host\n"))
	b.WriteString(l("🔑 «توکن تأیید نشد»: توکن Cloudflare حذف یا منقضی شده — از منو 🔑 اتصال Cloudflare رو دوباره بزن."))
	return b.String()
}

func faqButtons() [][]Button {
	return [][]Button{
		{{Text: "📋 کانفیگ‌های من", Data: "m:list"}, {Text: "📲 برنامه‌ها", Data: "m:apps"}},
		{{Text: "🏠 منو", Data: "home"}},
	}
}

// iranModeButtons asks which operator the user is on; "Iran mode" then applies
// that operator's fragment preset and serves plain + Patterniha configs side
// by side, so the client keeps whichever the user's network lets through.
func (r *Router) iranModeButtons(userID int64, name string) [][]Button {
	b := func(key string) Button {
		return Button{Text: "📶 " + fragmentPresets[key].label, Data: "w:iran:" + name + ":" + key}
	}
	return [][]Button{
		{b("mci"), b("irancell")},
		{b("rightel"), b("tci")},
		r.backToWorker(userID, name),
	}
}

// applyIranMode sets the operator's fragment and the both-ways subscription.
func (r *Router) applyIranMode(ctx context.Context, in Incoming, name, operator string) Result {
	p, ok := fragmentPresets[operator]
	d, found := r.store.Deployment(in.UserID, name)
	if !ok || !found {
		return Result{CallbackAnswer: "پیدا نشد."}
	}
	lMin, lMax, _ := parseRange(p.length)
	dMin, dMax, _ := parseRange(p.delay)
	res := r.editConfig(ctx, in, d, func(cfg map[string]any) (string, error) {
		f := getMap(cfg, "fragment")
		f["enabled"] = true
		f["lengthMin"], f["lengthMax"] = lMin, lMax
		f["delayMin"], f["delayMax"] = dMin, dMax
		cfg["subPattern"] = "both"
		return "iran mode", nil
	})
	if len(res.Outs) == 1 && !strings.Contains(res.Outs[0].Text, "ناموفق") {
		res.Outs[0].Text = rlm + "🇮🇷 حالت ایران برای " + p.label + " روشن شد:\n" +
			rlm + "• فرگمنت مخصوص اپراتورت (طول " + ltr(p.length) + "، تأخیر " + ltr(p.delay) + ")\n" +
			rlm + "• اشتراک هم کانفیگ معمولی داره هم پترنیها — برنامه سریع‌ترین رو برمی‌داره\n\n" +
			rlm + "🔄 حالا توی برنامه‌ات اشتراک رو به‌روز کن (Update subscription)."
	}
	for i := range res.Outs {
		res.Outs[i].Buttons = [][]Button{{{Text: "🔗 لینک‌ها", Data: "w:sub:" + name}}, r.backToWorker(in.UserID, name)}
	}
	return res
}
