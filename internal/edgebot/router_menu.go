package edgebot

import (
	"context"
	"strings"
)

// router_menu.go makes the bot feel like an app instead of a command line: a
// Persian home screen with buttons, a per-edge action grid, an advanced submenu,
// and Telegram's "/" command list. Every button maps to the same handlers the
// typed commands use, so power users keep the English commands and everyone else
// just taps. User-facing text is Persian by design (the audience is Persian).

// menuCommands is the "/" list. The bot is fully button-driven, so only the
// standard entry point is exposed; every feature is a button, not a command.
func menuCommands() []BotCommand {
	return []BotCommand{
		{Command: "start", Description: "🏠 منوی اصلی"},
	}
}

// homeButtons is the main menu.
func (r *Router) homeButtons(userID int64) [][]Button {
	rows := [][]Button{
		{{Text: "🚀 ساخت کانفیگ جدید", Data: "m:deploy", Style: "success"}, {Text: "📋 کانفیگ‌های من", Data: "m:list", Style: "primary"}},
		{{Text: "📲 برنامه‌ها", Data: "m:apps"}, {Text: "❓ رفع مشکل", Data: "m:faq"}},
		{{Text: "🔑 اتصال Cloudflare", Data: "m:cf"}, {Text: "📖 راهنما", Data: "m:help"}},
	}
	if r.store.IsOwner(userID) {
		rows = append(rows, []Button{{Text: "👥 مدیریت کاربران", Data: "m:users"}, {Text: "🔄 بروزرسانی همه", Data: "m:rollout"}})
		rows = append(rows, []Button{{Text: "🚑 ترمیم همه (ارور 1101)", Data: "m:heal"}, {Text: "📣 پیام همگانی", Data: "m:broadcast"}})
	}
	return rows
}

// homeText greets the user and shows where they stand (creds set? edges?).
func (r *Router) homeText(in Incoming) string {
	name := firstWord(in.Name)
	if name == "" {
		name = "دوست عزیز"
	}
	var b strings.Builder
	b.WriteString(rlm + "👋 سلام " + ltr(name) + "!\n" + rlm + "من ForgeEdge هستم — برات یه کانفیگ اختصاصی روی Cloudflare می‌سازم و همینجا مدیریتش می‌کنی.\n\n")

	_, hasCreds := func() (string, bool) { t, _, ok := r.store.Creds(in.UserID); return t, ok }()
	edges := len(r.store.Deployments(in.UserID))

	switch {
	case !hasCreds:
		b.WriteString(rlm + "👉 قدم اول: دکمه 🔑 اتصال Cloudflare رو بزن (حدود ۱ دقیقه).")
	case edges == 0:
		b.WriteString(rlm + "✅ Cloudflare وصل شد. حالا دکمه 🚀 ساخت کانفیگ جدید رو بزن.")
	default:
		b.WriteString(rlm + "✅ الان " + plural(edges, "کانفیگ", "کانفیگ") + " داری. برای مدیریت 📋 کانفیگ‌های من رو بزن، یا 🚀 یکی دیگه بساز.")
	}
	return b.String()
}

// handleStart / handleMenu render the home screen.
func (r *Router) handleStart(in Incoming) Result {
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: r.homeText(in), Buttons: r.homeButtons(in.UserID)}}}
}

// homeButton is a single "back to menu" row appended to deeper screens.
func homeButton() [][]Button { return [][]Button{{{Text: "🏠 منو", Data: "home"}}} }

// dispName is the friendly label to show for a worker (falls back to its name).
func (r *Router) dispName(userID int64, name string) string {
	if d, ok := r.store.Deployment(userID, name); ok {
		return d.DisplayName()
	}
	return name
}

// rotatePanelRow pairs "rotate path" with a button that opens the panel — the
// latter only when the URL is known, since an empty URL button would make
// Telegram reject the whole keyboard.
func (r *Router) rotatePanelRow(userID int64, name string) []Button {
	row := []Button{{Text: "♻️ تعویض مسیر", Data: "w:rotate:" + name}}
	if u := r.panelURL(userID, name); u != "" {
		row = append(row, Button{Text: "🖥 پنل", URL: u})
	}
	return row
}

// panelURL is the Worker's panel link for a URL button ("" when unknown).
func (r *Router) panelURL(userID int64, name string) string {
	if d, ok := r.store.Deployment(userID, name); ok {
		return d.PanelURL()
	}
	return ""
}

// backToWorker is a two-button row: back to the edge menu (shown by its friendly
// name), and home.
func (r *Router) backToWorker(userID int64, name string) []Button {
	return []Button{{Text: "⚙️ " + r.dispName(userID, name), Data: "w:menu:" + name}, {Text: "🏠 منو", Data: "home"}}
}

// workerButtons is the per-edge action grid.
func (r *Router) workerButtons(userID int64, name string) [][]Button {
	return [][]Button{
		{{Text: "🔗 لینک‌ها", Data: "w:sub:" + name, Style: "primary"}, {Text: "📊 وضعیت", Data: "w:status:" + name}},
		{{Text: "🇮🇷 حالت ایران", Data: "w:iranmenu:" + name, Style: "success"}, {Text: "🔄 بروزرسانی", Data: "w:update:" + name}},
		r.rotatePanelRow(userID, name),
		{{Text: "🛡 WARP", Data: "w:warp:" + name}, {Text: "🌐 دامنه", Data: "w:domain:" + name}},
		{{Text: "🧹 آی‌پی تمیز", Data: "w:addip:" + name}, {Text: "⚙️ تنظیمات پیشرفته", Data: "w:adv:" + name}},
		{{Text: "✏️ تغییر نام", Data: "w:rename:" + name}, {Text: "🔑 رمز پنل", Data: "w:pw:" + name}},
		{{Text: "🗑 حذف", Data: "w:del:" + name, Style: "danger"}, {Text: "🏠 منو", Data: "home"}},
	}
}

// handleMenuCallback routes the home / edge navigation buttons. Everything here
// is behind the approved gate (checked in handleCallback before dispatch).
func (r *Router) handleMenuCallback(ctx context.Context, in Incoming, data string) Result {
	switch {
	case data == "home":
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: r.homeText(in), Buttons: r.homeButtons(in.UserID)}}}

	case data == "m:apps":
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: appsText(), Buttons: appsButtons()}}}

	case data == "m:faq":
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: faqText(), Buttons: faqButtons()}}}

	case data == "m:help":
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: r.helpText(r.store.IsOwner(in.UserID)), Buttons: homeButton()}}}

	case data == "m:cf":
		r.setPending(in.UserID, "cf")
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: cfHowTo(), Buttons: homeButton()}}}

	case data == "m:users":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		return r.handleUsers(in)

	case data == "m:list":
		return r.handleList(in)

	case data == "m:heal":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		if r.life == nil {
			return Result{CallbackAnswer: "در دسترس نیست."}
		}
		go r.life.healAll(in.ChatID)
		return Result{CallbackAnswer: "شروع شد", Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "🚑 در حال بررسی سلامت همه‌ی کانفیگ‌ها و ترمیم موارد خراب (ارور 1101) — گزارش را این‌جا می‌فرستم."}}}

	case data == "m:broadcast":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		return r.broadcastPrompt(in)

	case data == "m:rollout":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "🔄 همه‌ی کانفیگ‌های همه‌ی کاربران فعال با آخرین نسخه و تنظیمات سرورها به‌روز شوند؟\n" +
				rlm + "سه‌تا سه‌تا انجام می‌شود و در پایان گزارش می‌گیری.",
			Buttons: [][]Button{{{Text: "✅ شروع کن", Data: "rollout:go"}, {Text: "انصراف", Data: "home"}}}}}}

	case data == "m:deploy":
		if _, _, ok := r.store.Creds(in.UserID); !ok {
			return Result{CallbackAnswer: "اول Cloudflare رو وصل کن",
				Outs: []Out{{ChatID: in.ChatID, Text: "🔑 اول حساب Cloudflare‌ات رو وصل کن تا بتونم بسازم.\n\n" + cfHowTo(), Buttons: homeButton()}}}
		}
		return Result{CallbackAnswer: "در حال ساخت…",
			Outs: append([]Out{{ChatID: in.ChatID, Text: "🚀 در حال ساخت یک کانفیگ جدید — حدود ۳۰ ثانیه…"}}, r.handleDeploy(ctx, in, nil).Outs...)}

	case strings.HasPrefix(data, "w:menu:"):
		name := strings.TrimPrefix(data, "w:menu:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: "⚙️ " + r.dispName(in.UserID, name) + " — یک گزینه رو انتخاب کن:", Buttons: r.workerButtons(in.UserID, name)}}}

	case strings.HasPrefix(data, "w:status:"):
		return r.handleStatus(ctx, in, []string{strings.TrimPrefix(data, "w:status:")})

	case strings.HasPrefix(data, "w:sub:"):
		return r.handleSub(ctx, in, []string{strings.TrimPrefix(data, "w:sub:")})

	case strings.HasPrefix(data, "w:update:"):
		return Result{CallbackAnswer: "در حال بروزرسانی…", Outs: r.handleUpdate(ctx, in, []string{strings.TrimPrefix(data, "w:update:")}).Outs}

	case strings.HasPrefix(data, "w:rotate:"):
		return r.handleRotate(ctx, in, []string{strings.TrimPrefix(data, "w:rotate:")})

	case strings.HasPrefix(data, "w:warpconf:"):
		return r.handleWarpConf(ctx, in, []string{strings.TrimPrefix(data, "w:warpconf:")})

	case strings.HasPrefix(data, "w:warp:"):
		return Result{CallbackAnswer: "در حال ثبت WARP…", Outs: r.handleWarp(ctx, in, []string{strings.TrimPrefix(data, "w:warp:")}).Outs}

	case strings.HasPrefix(data, "w:adv:"):
		name := strings.TrimPrefix(data, "w:adv:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: rlm + "⚙️ تنظیمات پیشرفته — " + ltr(r.dispName(in.UserID, name)) + "\n" + rlm + "یک مورد رو انتخاب کن:", Buttons: r.advancedButtons(in.UserID, name)}}}

	// Fingerprint: preset choices, applied on tap.
	case strings.HasPrefix(data, "w:fp:"):
		name := strings.TrimPrefix(data, "w:fp:")
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: rlm + "🎭 فینگرپرینت TLS رو انتخاب کن:", Buttons: r.fingerprintButtons(in.UserID, name)}}}
	case strings.HasPrefix(data, "w:fpset:"):
		name, val := split2(strings.TrimPrefix(data, "w:fpset:"))
		return r.applyAdv(ctx, in, name, "fingerprint", []string{val}, "🎭 فینگرپرینت روی "+ltr(val)+" تنظیم شد.")

	// Fragment: on/off toggle.
	case strings.HasPrefix(data, "w:iranmenu:"):
		name := strings.TrimPrefix(data, "w:iranmenu:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "🇮🇷 حالت ایران — تنظیمات پیشنهادی برای اینترنت ایران با یک دکمه.\n" +
				rlm + "اپراتور یا نوع اینترنتت رو انتخاب کن:",
			Buttons: r.iranModeButtons(in.UserID, name)}}}
	case strings.HasPrefix(data, "w:iran:"):
		name, op := split2(strings.TrimPrefix(data, "w:iran:"))
		return r.applyIranMode(ctx, in, name, op)

	case strings.HasPrefix(data, "w:fragmenu:"):
		name := strings.TrimPrefix(data, "w:fragmenu:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text:    rlm + "✂️ اپراتورت رو انتخاب کن — فرگمنت برای همون تنظیم می‌شه:",
			Buttons: r.fragmentButtons(in.UserID, name)}}}
	case strings.HasPrefix(data, "w:frag:"):
		name, val := split2(strings.TrimPrefix(data, "w:frag:"))
		if p, ok := fragmentPresets[val]; ok {
			return r.applyAdv(ctx, in, name, "fragment", []string{"on", p.length, p.delay},
				"✂️ فرگمنت برای "+p.label+" تنظیم شد (طول "+ltr(p.length)+"، تأخیر "+ltr(p.delay)+").\n"+rlm+"🔄 اشتراک رو توی برنامه‌ت به‌روز کن.")
		}
		return r.applyAdv(ctx, in, name, "fragment", []string{val}, "✂️ فرگمنت "+map[string]string{"on": "روشن", "off": "خاموش"}[val]+" شد.")

	// Protocols: preset choices.
	case strings.HasPrefix(data, "w:proto:"):
		name, val := split2(strings.TrimPrefix(data, "w:proto:"))
		protos := "vless"
		if val == "vt" {
			protos = "vless,trojan"
		}
		return r.applyAdv(ctx, in, name, "protocols", []string{protos}, "🧩 پروتکل‌ها: "+ltr(protos))

	// Free-input advanced settings: prompt, then consume the next message.
	case strings.HasPrefix(data, "w:in:"):
		kind, name := split2(strings.TrimPrefix(data, "w:in:"))
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		r.setPending(in.UserID, kind+":"+name)
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: inputPrompt(kind), Buttons: [][]Button{r.backToWorker(in.UserID, name)}}}}

	case strings.HasPrefix(data, "w:domain:"):
		name := strings.TrimPrefix(data, "w:domain:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		r.setPending(in.UserID, "domain:"+name)
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text:    rlm + "🌐 دامنه‌ات رو همینجا بفرست (مثلاً " + ltr("sub.example.com") + ").\n" + rlm + "زون دامنه باید توی همون حساب Cloudflare باشه.",
			Buttons: [][]Button{r.backToWorker(in.UserID, name)}}}}

	case strings.HasPrefix(data, "w:addip:"):
		name := strings.TrimPrefix(data, "w:addip:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		r.setPending(in.UserID, "addip:"+name)
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text:    rlm + "🧹 آی‌پی تمیز رو همینجا بفرست (مثلاً " + ltr("188.114.96.3") + ").\n" + rlm + "می‌تونی چندتا با فاصله بفرستی. یا دکمه «تازه‌سازی خودکار» رو بزن.",
			Buttons: [][]Button{{{Text: "🔄 تازه‌سازی خودکار", Data: "w:refreship:" + name}}, r.backToWorker(in.UserID, name)}}}}

	case strings.HasPrefix(data, "w:refreship:"):
		name := strings.TrimPrefix(data, "w:refreship:")
		r.clearPending(in.UserID)
		return r.applyAdv(ctx, in, name, "refreships", nil, "🔄 آی‌پی‌های تمیز تازه ساخته شدن.")

	case strings.HasPrefix(data, "w:rename:"):
		name := strings.TrimPrefix(data, "w:rename:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		r.setPending(in.UserID, "label:"+name)
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text:    rlm + "✏️ اسم جدید کانفیگ رو بفرست (مثلاً «کانفیگ خونه»).",
			Buttons: [][]Button{r.backToWorker(in.UserID, name)}}}}

	case strings.HasPrefix(data, "w:pw:"):
		name := strings.TrimPrefix(data, "w:pw:")
		if _, ok := r.store.Deployment(in.UserID, name); !ok {
			return Result{CallbackAnswer: "پیدا نشد."}
		}
		r.setPending(in.UserID, "panelpw:"+name)
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "🔑 یک رمز برای پنل مدیریت این کانفیگ بفرست (حداقل ۱۰ حرف).\n" +
				rlm + "پیامت بلافاصله از چت پاک می‌شود. رمز را فقط خودت داشته باش.",
			Buttons: [][]Button{r.backToWorker(in.UserID, name)}}}}

	case strings.HasPrefix(data, "w:del:"):
		return r.handleDestroyAsk(in, []string{strings.TrimPrefix(data, "w:del:")})
	}
	return Result{}
}

// applyAdv runs a config change from a button and reports it with a back button.
func (r *Router) applyAdv(ctx context.Context, in Incoming, name, cmd string, rest []string, okMsg string) Result {
	if _, ok := r.store.Deployment(in.UserID, name); !ok {
		return Result{CallbackAnswer: "پیدا نشد."}
	}
	res := r.handleConfigCommand(ctx, in, cmd, append([]string{name}, rest...))
	// Prefer our short success line + a back button; keep any error text as-is.
	if len(res.Outs) == 1 && !strings.Contains(res.Outs[0].Text, "ناموفق") && !strings.Contains(res.Outs[0].Text, "روش استفاده") {
		res.Outs[0].Text = rlm + okMsg
	}
	for i := range res.Outs {
		res.Outs[i].Buttons = [][]Button{r.backToWorker(in.UserID, name)}
	}
	return res
}

// fragmentPreset is a TLS-fragment setting tuned for one Iranian operator's DPI.
// These are the community values the popular Worker panels ship; a user knows
// their operator's name, not a length range.
type fragmentPreset struct{ label, length, delay string }

var fragmentPresets = map[string]fragmentPreset{
	"mci":      {"همراه اول", "10-30", "2-5"},
	"irancell": {"ایرانسل", "100-200", "5-10"},
	"rightel":  {"رایتل", "50-100", "2-5"},
	"tci":      {"مخابرات / ADSL", "50-200", "1-3"},
	"gaming":   {"گیم (کم‌تأخیر)", "200-3000", "1-2"},
}

func (r *Router) fragmentButtons(userID int64, name string) [][]Button {
	b := func(key string) Button {
		return Button{Text: "📶 " + fragmentPresets[key].label, Data: "w:frag:" + name + ":" + key}
	}
	return [][]Button{
		{b("mci"), b("irancell")},
		{b("rightel"), b("tci")},
		{b("gaming"), {Text: "⏹ خاموش", Data: "w:frag:" + name + ":off"}},
		r.backToWorker(userID, name),
	}
}

// advancedButtons is the button grid for one edge's advanced settings.
func (r *Router) advancedButtons(userID int64, name string) [][]Button {
	rows := [][]Button{
		{{Text: "🎭 فینگرپرینت", Data: "w:fp:" + name}, {Text: "✂️ فرگمنت", Data: "w:fragmenu:" + name}},
		{{Text: "🧩 فقط VLESS", Data: "w:proto:" + name + ":vless"}, {Text: "🧩 VLESS+Trojan", Data: "w:proto:" + name + ":vt"}},
		{{Text: "🔌 پورت‌ها", Data: "w:in:ports:" + name}, {Text: "🌫 SNI", Data: "w:in:sni:" + name}},
	}
	if r.ops.BackendManaged() {
		// The exit is the operator's pool: no proxy-IP or backend controls.
		rows = append(rows, []Button{{Text: "🌐 CDN Host", Data: "w:in:cdnhost:" + name}, {Text: "📥 ساب خارجی", Data: "w:in:extsub:" + name}})
	} else {
		rows = append(rows,
			[]Button{{Text: "🕳 پروکسی‌آی‌پی", Data: "w:in:proxyip:" + name}, {Text: "🌐 CDN Host", Data: "w:in:cdnhost:" + name}},
			[]Button{{Text: "🔗 بک‌اند", Data: "w:in:backend:" + name}, {Text: "📥 ساب خارجی", Data: "w:in:extsub:" + name}},
		)
	}
	return append(rows, r.backToWorker(userID, name))
}

// fingerprintButtons offers the common uTLS fingerprints as one-tap choices.
func (r *Router) fingerprintButtons(userID int64, name string) [][]Button {
	return [][]Button{
		{{Text: "Chrome", Data: "w:fpset:" + name + ":chrome"}, {Text: "Firefox", Data: "w:fpset:" + name + ":firefox"}},
		{{Text: "Safari", Data: "w:fpset:" + name + ":safari"}, {Text: "iOS", Data: "w:fpset:" + name + ":ios"}},
		{{Text: "🎲 تصادفی", Data: "w:fpset:" + name + ":randomized"}},
		r.backToWorker(userID, name),
	}
}

// inputPrompt is the Persian "send me the value" line for a free-input setting.
func inputPrompt(kind string) string {
	switch kind {
	case "ports":
		return rlm + "🔌 پورت‌ها رو با فاصله بفرست (مثلاً " + ltr("443 2053 2083") + ")."
	case "sni":
		return rlm + "🌫 مقدار SNI رو بفرست (مثلاً " + ltr("www.speedtest.net") + ")."
	case "proxyip":
		return rlm + "🕳 پروکسی‌آی‌پی رو بفرست (مثلاً " + ltr("1.2.3.4:443") + ")."
	case "cdnhost":
		return rlm + "🌐 CDN Host رو بفرست (مثلاً " + ltr("cdn.example.com") + ")."
	case "backend":
		return rlm + "🔗 آدرس بک‌اند رو بفرست (یا " + ltr("off") + " برای خاموش کردن)."
	case "extsub":
		return rlm + "📥 لینک ساب خارجی رو بفرست."
	default:
		return rlm + "مقدارش رو همینجا بفرست."
	}
}

// split2 splits "a:b" into ("a","b"); if there is no colon, b is empty.
func split2(s string) (string, string) {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// cfHowTo is the shared, friendly "connect Cloudflare" explainer (Persian). It
// hands the user a one-click deep link with every needed permission already
// selected — they just press Create Token.
func cfHowTo() string {
	return rlm + "🔑 اتصال حساب Cloudflare (خیلی سریع):\n\n" +
		rlm + "۱️⃣ روی این لینک بزن — همه دسترسی‌ها از قبل انتخاب شدن، فقط دکمه Create Token رو بزن:\n\n" +
		cfTokenURL() + "\n\n" +
		rlm + "۲️⃣ توکنی که ساخته شد رو کپی کن و همین‌جا برام بفرست (فقط خود توکن).\n\n" +
		rlm + "🔒 بررسیش می‌کنم، رمزنگاری‌شده ذخیره می‌کنم و پیامت رو فوری پاک می‌کنم."
}

// --- tiny text helpers ------------------------------------------------------

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i]
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "۱ " + one
	}
	return itoa(n) + " " + many
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
