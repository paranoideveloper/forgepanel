package edgebot

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/forgepanel/forgepanel/internal/edge"
)

// Router turns one inbound Telegram event into outbound messages. It is
// transport-agnostic and holds no network state of its own: everything it needs
// is the Store (persistence) and Ops (Cloudflare / Worker actions), both
// injectable, so the whole command surface is unit-testable against fakes.

// Incoming is one normalised update — a message or a tapped inline button.
type Incoming struct {
	UserID       int64
	ChatID       int64
	Username     string
	Name         string
	Text         string
	MessageID    int64
	IsCallback   bool
	CallbackID   string
	CallbackData string
}

// Button is one inline keyboard button.
// Button is one inline-keyboard button. Exactly one action applies, in this
// order: URL opens a link, Copy puts text on the clipboard (Telegram's
// copy_text button — no long-press-and-select), otherwise Data is a callback.
//
// Style colours the button ("success" green, "danger" red, "primary" blue);
// empty leaves the app's default.
type Button struct {
	Text, Data string
	URL        string
	Copy       string
	Style      string
}

// Out is one message to send.
type Out struct {
	ChatID  int64
	Text    string
	Buttons [][]Button
}

// Result is everything the transport should do for one Incoming.
type Result struct {
	Outs           []Out
	DeleteIncoming bool   // scrub the user's message (a /cf credential)
	CallbackAnswer string // toast on a tapped button
}

// Router dispatches commands.
type Router struct {
	store       *Store
	ops         Ops
	botUsername string

	// pending is the button-driven "now send me the value" state: a tapped
	// button that needs free input (a token, a hostname, an IP) records what it
	// is waiting for here, and the user's next plain message is consumed as that
	// value. In-memory by design — if the bot restarts mid-prompt the user just
	// taps again. Keyed by Telegram user id; value is a "kind" or "kind:worker".
	mu      sync.Mutex
	pending map[int64]string
	// drafts is the owner's composed broadcast awaiting confirmation (see
	// broadcast.go). In-memory too: a restart just means composing it again.
	drafts map[int64]broadcastDraft

	// life runs the bot's background takedown/restore when the owner revokes or
	// re-approves someone. Nil when the router is used on its own (unit tests).
	life lifecycle
}

// lifecycle is the slow, background half of an owner decision.
type lifecycle interface {
	takedownUser(id int64, message string)
	restoreUser(id int64)
	rolloutAll(ownerChat int64)
	unbanMembers(ownerChat int64)
	healAll(ownerChat int64)
	broadcastAll(ownerChat int64, text string)
}

// NewRouter builds a router over a store and ops implementation.
func NewRouter(store *Store, ops Ops) *Router {
	return &Router{store: store, ops: ops, pending: map[int64]string{}, drafts: map[int64]broadcastDraft{}}
}

// setPending records that the next plain message from id is the value for want.
func (r *Router) setPending(id int64, want string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending[id] = want
}

// takePending returns and clears any pending input request for id.
func (r *Router) takePending(id int64) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	want, ok := r.pending[id]
	if ok {
		delete(r.pending, id)
	}
	return want, ok
}

// clearPending drops any pending request for id (e.g. when they navigate away).
func (r *Router) clearPending(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pending, id)
}

// SetBotUsername records the bot's @name for help text and group-command parsing.
func (r *Router) SetBotUsername(name string) { r.botUsername = name }

// reply is a single-message result to the incoming chat.
func (r *Router) reply(in Incoming, text string) Result {
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: text}}}
}

// Handle is the entry point.
func (r *Router) Handle(ctx context.Context, in Incoming) Result {
	if in.IsCallback {
		return r.handleCallback(ctx, in)
	}
	text := strings.TrimSpace(in.Text)
	if text == "" {
		return Result{}
	}

	owner := r.store.IsOwner(in.UserID)
	approved := owner || r.store.IsApproved(in.UserID)

	// A Cloudflare token pasted on its own (the how-to says "send it here") is
	// taken as /cf — and scrubbed from the chat whoever sent it.
	if !strings.HasPrefix(text, "/") && looksLikeCFToken(text) {
		if !approved {
			res := r.handleAccessRequest(in)
			res.DeleteIncoming = true
			return res
		}
		r.clearPending(in.UserID)
		return r.handleCF(ctx, in, []string{text})
	}

	// Gate: anyone not yet approved is funnelled into the request flow, whatever
	// they typed. /start is just the most common way they arrive.
	if !approved {
		return r.handleAccessRequest(in)
	}

	// Button-driven input: if a tapped button is waiting for a value and the user
	// sent a plain message (not a command), consume it as that value.
	if !strings.HasPrefix(text, "/") {
		if want, ok := r.takePending(in.UserID); ok {
			return r.handlePendingInput(ctx, in, want, text)
		}
	}

	cmd, args := parseCommand(text, r.botUsername)
	switch cmd {
	case "start", "menu":
		return r.handleStart(in)
	case "help":
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: r.helpText(owner), Buttons: homeButton()}}}
	case "cf":
		return r.handleCF(ctx, in, args)
	case "whoami":
		return r.handleWhoami(in)
	case "deploy":
		return r.handleDeploy(ctx, in, args)
	case "list", "ls":
		return r.handleList(in)
	case "status":
		return r.handleStatus(ctx, in, args)
	case "config":
		return r.handleConfigDump(ctx, in, args)
	case "sub", "links":
		return r.handleSub(ctx, in, args)
	case "rotate":
		return r.handleRotate(ctx, in, args)
	case "update":
		return r.handleUpdate(ctx, in, args)
	case "destroy", "delete":
		return r.handleDestroyAsk(in, args)
	case "domain":
		return r.handleDomain(ctx, in, args)
	case "warp":
		return r.handleWarp(ctx, in, args)
	case "warpconf":
		return r.handleWarpConf(ctx, in, args)
	// --- config editor (router_config.go) ---
	case "addip", "rmip", "ips", "probeip", "refreships", "refreshext",
		"sni", "cdnhost", "cdnaddr", "ports", "fingerprint", "fragment",
		"proxyip", "nat64", "chain", "backend", "extsub", "protocols":
		return r.handleConfigCommand(ctx, in, cmd, args)
	// --- owner-only ---
	case "users":
		return r.handleUsers(in)
	case "approve", "deny", "revoke":
		return r.handleDecision(ctx, in, cmd, args)
	case "unban":
		return r.handleDecision(ctx, in, "approve", args)
	case "broadcast":
		return r.handleBroadcastCommand(in, text)
	default:
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: "🤔 متوجه نشدم. اینم منو:", Buttons: r.homeButtons(in.UserID)}}}
	}
}

// cfTokenShape matches a Cloudflare API token: 40 URL-safe characters, or the
// newer prefixed form (cfut_…, cfat_…). A UUID (36 with hyphens) or a domain
// never matches.
var cfTokenShape = regexp.MustCompile(`^(cf[a-z]{2}_)?[A-Za-z0-9_-]{40,64}$`)

func looksLikeCFToken(s string) bool { return cfTokenShape.MatchString(s) }

// parseCommand splits "/cmd@bot arg1 arg2" into ("cmd", ["arg1","arg2"]).
func parseCommand(text, botUsername string) (string, []string) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "", nil
	}
	cmd := strings.TrimPrefix(fields[0], "/")
	if i := strings.IndexByte(cmd, '@'); i >= 0 { // strip @botname in groups
		cmd = cmd[:i]
	}
	return strings.ToLower(cmd), fields[1:]
}

// --- access / onboarding ----------------------------------------------------

func (r *Router) handleAccessRequest(in Incoming) Result {
	outcome, _ := r.store.EnsureRequest(in.UserID, in.Username, in.Name)
	switch outcome {
	case RequestNew:
		who := describeUser(in.UserID, in.Username, in.Name)
		ownerMsg := Out{
			ChatID: r.store.Owner(),
			Text:   "🔔 درخواست دسترسی جدید برای ربات ForgeEdge:\n" + who + "\n\nتأیید کن تا بتونه کانفیگ خودش رو بسازه.",
			Buttons: [][]Button{{
				{Text: "✅ تأیید", Data: "approve:" + strconv.FormatInt(in.UserID, 10)},
				{Text: "❌ رد", Data: "deny:" + strconv.FormatInt(in.UserID, 10)},
			}},
		}
		userMsg := Out{ChatID: in.ChatID, Text: "👋 درخواستت ثبت شد. مدیر باید تأییدت کنه — همین‌جا بهت خبر می‌دم."}
		return Result{Outs: []Out{userMsg, ownerMsg}}
	case RequestPending:
		return r.reply(in, "⏳ درخواستت هنوز منتظر تأیید مدیره. کمی صبر کن.")
	case RequestBlocked:
		return r.reply(in, "🚫 به این ربات دسترسی نداری.")
	default: // RequestApproved (owner) shouldn't reach here
		return r.reply(in, r.helpText(r.store.IsOwner(in.UserID)))
	}
}

func (r *Router) handleUsers(in Incoming) Result {
	if !r.store.IsOwner(in.UserID) {
		return r.reply(in, "این دستور فقط برای مدیره.")
	}
	return Result{Outs: []Out{r.usersScreen(in.ChatID)}}
}

// usersScreen is the owner's user manager: counts by status, and one tap to
// unban any blocked user or everyone who is in the channel.
func (r *Router) usersScreen(chat int64) Out {
	users := r.store.ListUsers()
	count := map[Status]int{}
	var blocked []User
	for _, u := range users {
		if r.store.IsOwner(u.ID) {
			continue
		}
		count[u.Status]++
		if u.Status != StatusApproved {
			blocked = append(blocked, u)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s👥 مدیریت کاربران\n\n", rlm)
	fmt.Fprintf(&b, "%s✅ فعال: %s\n", rlm, ltr(itoa(count[StatusApproved])))
	fmt.Fprintf(&b, "%s🚫 بن‌شده: %s\n", rlm, ltr(itoa(count[StatusRevoked]+count[StatusDenied])))
	fmt.Fprintf(&b, "%s⏸ معلق (کانال رو ترک کرده): %s\n", rlm, ltr(itoa(count[StatusSuspended])))
	fmt.Fprintf(&b, "%s⏳ در انتظار: %s\n", rlm, ltr(itoa(count[StatusPending])))
	var rows [][]Button
	if len(blocked) == 0 {
		b.WriteString("\n" + rlm + "هیچ کاربر مسدودی نیست. 🎉")
	} else {
		b.WriteString("\n" + rlm + "روی هر نفر بزن تا آزاد بشه (کانفیگ‌هاش هم برمی‌گرده):")
		const maxRows = 40
		for i, u := range blocked {
			if i == maxRows {
				b.WriteString("\n" + rlm + "… و " + ltr(itoa(len(blocked)-maxRows)) + " نفر دیگر — یا: /unban <id>")
				break
			}
			icon := map[Status]string{StatusRevoked: "🚫", StatusDenied: "🚫", StatusSuspended: "⏸", StatusPending: "⏳"}[u.Status]
			label := strings.TrimSpace(icon + " 🔓 " + describeUser(u.ID, u.Username, u.Name))
			if r := []rune(label); len(r) > 60 {
				label = string(r[:60]) + "…"
			}
			rows = append(rows, []Button{{Text: label, Data: "unban:" + strconv.FormatInt(u.ID, 10)}})
		}
		rows = append(rows, []Button{{Text: "🔓 آزاد کردن همه‌ی اعضای کانال", Data: "unbanall", Style: "success"}})
	}
	rows = append(rows, []Button{{Text: "🔄 تازه کن", Data: "m:users"}, {Text: "🏠 منو", Data: "home"}})
	return Out{ChatID: chat, Text: b.String(), Buttons: rows}
}

// handleDecision serves the typed /approve|/deny|/revoke <id> forms.
func (r *Router) handleDecision(ctx context.Context, in Incoming, cmd string, args []string) Result {
	if !r.store.IsOwner(in.UserID) {
		return r.reply(in, "این دستور فقط برای مدیره.")
	}
	if len(args) < 1 {
		return r.reply(in, "روش استفاده: /"+cmd+" <telegram_id>")
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return r.reply(in, "این آی‌دی تلگرام نیست. از /users بگیرش.")
	}
	return r.decide(in, cmd, id)
}

// decide is the shared body for typed commands and tapped buttons.
func (r *Router) decide(in Incoming, action string, targetID int64) Result {
	var status Status
	var note string
	switch action {
	case "approve":
		status, note = StatusApproved, "✅ تأیید شد. حالا می‌تونه از ربات استفاده کنه."
	case "deny":
		status, note = StatusDenied, "❌ رد شد."
	case "revoke":
		status, note = StatusRevoked, "🚫 لغو شد — دیگه نمی‌تونه از ربات استفاده کنه."
	default:
		return r.reply(in, "تصمیم ناشناخته.")
	}
	prev, _ := r.store.Lookup(targetID)
	if err := r.store.Decide(targetID, status); err != nil {
		return r.reply(in, "ثبت نشد: "+err.Error())
	}
	// Act on real transitions only. A revoke used to cut access but leave every
	// Worker running; it now takes them down (KV kept), and a later approve —
	// of someone revoked, or suspended by the channel gate — brings them back.
	if r.life != nil {
		switch {
		case status == StatusRevoked && prev.Status == StatusApproved:
			go r.life.takedownUser(targetID, "")
		case status == StatusApproved && (prev.Status == StatusRevoked || prev.Status == StatusSuspended):
			go r.life.restoreUser(targetID)
		}
	}
	outs := []Out{{ChatID: in.ChatID, Text: note}}
	// Tell the affected user, except on revoke where a silent cut-off is kinder.
	if status == StatusApproved {
		outs = append(outs, Out{ChatID: targetID,
			Text:    "🎉 دسترسیت فعال شد! به ForgeEdge خوش اومدی.\n\nبرات یه کانفیگ اختصاصی روی Cloudflare می‌سازم و همینجا مدیریتش می‌کنی. اول حساب Cloudflare‌ات رو وصل کن:",
			Buttons: [][]Button{{{Text: "🔑 اتصال Cloudflare", Data: "m:cf"}, {Text: "📖 راهنما", Data: "m:help"}}}})
	}
	res := Result{Outs: outs}
	if in.IsCallback {
		res.CallbackAnswer = note
	}
	return res
}

func (r *Router) handleCallback(ctx context.Context, in Incoming) Result {
	data := in.CallbackData
	parts := strings.SplitN(data, ":", 3)
	switch parts[0] {
	case "rollout":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		if r.life == nil {
			return Result{CallbackAnswer: "در دسترس نیست."}
		}
		go r.life.rolloutAll(in.ChatID)
		return Result{CallbackAnswer: "شروع شد", Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "⏳ بروزرسانی همه شروع شد — گزارش را این‌جا می‌فرستم."}}}

	case "unban":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		if len(parts) < 2 {
			return Result{CallbackAnswer: "نامعتبر."}
		}
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return Result{CallbackAnswer: "آی‌دی اشتباه."}
		}
		res := r.decide(in, "approve", id)
		// The refreshed list first, so it replaces the screen the owner tapped.
		res.Outs = append([]Out{r.usersScreen(in.ChatID)}, res.Outs...)
		res.CallbackAnswer = "🔓 آزاد شد"
		return res

	case "unbanall":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		if len(parts) < 2 || parts[1] != "go" {
			return Result{Outs: []Out{{ChatID: in.ChatID,
				Text: rlm + "🔓 همه‌ی کاربرانی که الان عضو کانال‌اند ولی بن، معلق یا در انتظارند آزاد شوند؟\n" +
					rlm + "کانفیگ‌هایی که حذف شده بودند با همان لینک‌های قبلی برمی‌گردند.",
				Buttons: [][]Button{{{Text: "✅ آزاد کن", Data: "unbanall:go", Style: "success"}, {Text: "انصراف", Data: "m:users"}}}}}}
		}
		if r.life == nil {
			return Result{CallbackAnswer: "در دسترس نیست."}
		}
		go r.life.unbanMembers(in.ChatID)
		return Result{CallbackAnswer: "شروع شد", Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "⏳ در حال بررسی عضویت و آزادسازی — گزارش را این‌جا می‌فرستم."}}}

	case "bcast":
		return r.handleBroadcastCallback(in, parts[1:])

	case "approve", "deny", "revoke":
		if !r.store.IsOwner(in.UserID) {
			return Result{CallbackAnswer: "فقط مدیر."}
		}
		if len(parts) < 2 {
			return Result{CallbackAnswer: "نامعتبر."}
		}
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return Result{CallbackAnswer: "آی‌دی اشتباه."}
		}
		return r.decide(in, parts[0], id)
	case "destroy":
		// destroy:<name> — confirmed deletion from the inline button.
		if len(parts) < 2 {
			return Result{CallbackAnswer: "نامعتبر."}
		}
		if !r.store.IsApproved(in.UserID) {
			return Result{CallbackAnswer: "دسترسی نداری."}
		}
		return r.doDestroy(ctx, in, parts[1])
	case "cancel":
		return Result{CallbackAnswer: "لغو شد.", Outs: []Out{{ChatID: in.ChatID, Text: "لغو شد — چیزی حذف نشد.", Buttons: homeButton()}}}
	case "home", "m", "w":
		// Navigation buttons — approved users (and the owner) only.
		if !r.store.IsApproved(in.UserID) {
			return Result{CallbackAnswer: "دسترسی نداری."}
		}
		return r.handleMenuCallback(ctx, in, data)
	default:
		return Result{}
	}
}

// --- credentials ------------------------------------------------------------

func (r *Router) handleCF(ctx context.Context, in Incoming, args []string) Result {
	// Always scrub the message: it carries a live API token.
	res := Result{DeleteIncoming: true}
	if len(args) < 1 {
		res.Outs = []Out{{ChatID: in.ChatID, Text: cfHowTo(), Buttons: homeButton()}}
		return res
	}
	token := args[0]
	account := ""
	if len(args) >= 2 {
		account = args[1]
	}
	resolved, err := r.ops.VerifyCreds(ctx, token, account)
	if err != nil {
		res.Outs = []Out{{ChatID: in.ChatID, Text: "❌ توکن تأیید نشد:\n" + errText(err) + "\n\nبرای ساختن توکن درست دکمه 🔑 رو بزن.",
			Buttons: [][]Button{{{Text: "🔑 روش گرفتن توکن", Data: "m:cf"}, {Text: "🏠 منو", Data: "home"}}}}}
		return res
	}
	if err := r.store.SetCreds(in.UserID, token, resolved); err != nil {
		res.Outs = []Out{{ChatID: in.ChatID, Text: "توکن گرفته شد ولی ذخیره نشد: " + err.Error()}}
		return res
	}
	res.Outs = []Out{{ChatID: in.ChatID, Text: "✅ Cloudflare وصل شد! (توکن رمزنگاری‌شده ذخیره شد، پیامت پاک شد)\nحساب: " + resolved + "\n\n🚀 آماده‌ای — دکمه ساخت کانفیگ رو بزن.",
		Buttons: [][]Button{{{Text: "🚀 ساخت کانفیگ جدید", Data: "m:deploy"}, {Text: "🏠 منو", Data: "home"}}}}}
	return res
}

func (r *Router) handleWhoami(in Incoming) Result {
	u, ok := r.store.Lookup(in.UserID)
	role := "کاربر"
	if r.store.IsOwner(in.UserID) {
		role = "مدیر"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "👤 تو %s هستی (%s).\n", describeUser(in.UserID, in.Username, in.Name), role)
	if ok && u.HasCreds() {
		fmt.Fprintf(&b, "حساب Cloudflare: %s\n", u.CFAccount)
	} else {
		b.WriteString("هنوز حساب Cloudflare وصل نکردی — از منوی اصلی دکمه 🔑 رو بزن.\n")
	}
	fmt.Fprintf(&b, "تعداد کانفیگ‌ها: %d", len(r.store.Deployments(in.UserID)))
	return Result{Outs: []Out{{ChatID: in.ChatID, Text: b.String(), Buttons: homeButton()}}}
}

// --- shared helpers ---------------------------------------------------------

// requireCreds fetches the caller's stored Cloudflare creds or an error message.
func (r *Router) requireCreds(userID int64) (token, account string, errMsg string) {
	t, a, ok := r.store.Creds(userID)
	if !ok {
		return "", "", "اول از منوی اصلی حساب Cloudflare‌ات رو وصل کن (دکمه 🔑)."
	}
	return t, a, ""
}

// mustDeployment resolves which Worker a command targets. If the first arg names
// one it's used; otherwise, if the user has exactly one Worker, that's assumed.
// A button always carries the exact name it was drawn for, so a callback never
// falls back: an old button for a deleted Worker must not act on the remaining one.
func (r *Router) mustDeployment(in Incoming, args []string) (Deployment, []string, string) {
	deps := r.store.Deployments(in.UserID)
	if len(deps) == 0 {
		return Deployment{}, nil, "هنوز کانفیگی نداری. از منوی اصلی دکمه 🚀 ساخت کانفیگ رو بزن."
	}
	if len(args) > 0 {
		for _, d := range deps {
			if d.Name == args[0] {
				return d, args[1:], ""
			}
		}
	}
	if in.IsCallback {
		return Deployment{}, nil, "این کانفیگ دیگه وجود نداره — از 📋 کانفیگ‌های من دوباره انتخاب کن."
	}
	if len(deps) == 1 {
		return deps[0], args, ""
	}
	names := make([]string, len(deps))
	for i, d := range deps {
		names[i] = d.Name
	}
	sort.Strings(names)
	return Deployment{}, nil, "چند تا کانفیگ داری — اسمشو بگو: " + strings.Join(names, ", ")
}

func (r *Router) helpText(owner bool) string {
	// The bot is fully button-driven: the guide explains the buttons, never a
	// command. Each line starts with RLM so the Persian reads right-to-left.
	l := func(s string) string { return rlm + s + "\n" }
	var b strings.Builder
	b.WriteString(l("📖 راهنمای ForgeEdge"))
	b.WriteString(l("همه‌چیز با دکمه‌ست — نیازی به تایپ دستور نیست. 👇\n"))
	b.WriteString(l("🔑 اتصال Cloudflare — لینک رو باز کن، Create Token بزن، و توکن رو همینجا بفرست."))
	b.WriteString(l("🚀 ساخت کانفیگ جدید — یه کانفیگ اختصاصی می‌سازه."))
	b.WriteString(l("📋 کانفیگ‌های من — لیست کانفیگ‌هات؛ روی هرکدوم بزن تا مدیریتش کنی."))
	b.WriteString(l("📲 برنامه‌ها — لینک دانلود مستقیم برنامه برای اندروید، آیفون، ویندوز، مک و لینوکس."))
	b.WriteString(l("❓ رفع مشکل — اگه وصل نشد، اینجا قدم‌به‌قدم راه‌حل هست.\n"))
	b.WriteString(l("داخل هر کانفیگ:"))
	b.WriteString(l("  🔗 لینک‌ها — با یه تاچ کپی کن: معمولی، 🧬 پترنیها، یا هر دو. صفحه‌ی QR هم داره."))
	b.WriteString(l("  🇮🇷 حالت ایران — اپراتورت رو بزن؛ بهترین تنظیمات خودکار اعمال می‌شه."))
	b.WriteString(l("  📊 وضعیت — سلامت کانفیگ + مصرف امروز از سقف ۱۰۰ هزار درخواست رایگان Cloudflare."))
	b.WriteString(l("  🚑 تعمیر — اگه کانفیگ خراب شده باشه (مثل ارور 1101)، وضعیت این دکمه رو نشونت می‌ده."))
	b.WriteString(l("  🔄 بروزرسانی · ♻️ تعویض مسیر · 🖥 پنل · 🛡 WARP · 🌐 دامنه · 🧹 آی‌پی تمیز · ⚙️ پیشرفته · 🗑 حذف\n"))
	b.WriteString(l("🌍 همه‌ی ترافیک از سرورهای خودمون خارج می‌شه، نه آی‌پی Cloudflare. تورنت و سایت‌های غیراخلاقی مسدودن."))
	b.WriteString(l("💡 وقتی دکمه‌ای مقدار بخواد (مثل دامنه یا آی‌پی)، فقط همون مقدار رو بفرست."))
	if owner {
		b.WriteString(l("\n👥 مدیریت کاربران — مخصوص مدیر: لیست بن‌شده‌ها، آزاد کردن با یک تاچ، یا «آزاد کردن همه‌ی اعضای کانال». تایپی: /unban <id>"))
		b.WriteString(l("📣 پیام همگانی — مخصوص مدیر: یک متن ساده برای همه‌ی کاربران فعال، با پیش‌نمایش و تأیید قبل از ارسال."))
	}
	return b.String()
}

// describeUser renders "Name (@user, 123)" with whatever is known.
func describeUser(id int64, username, name string) string {
	parts := []string{}
	if name != "" {
		parts = append(parts, name)
	}
	tag := ""
	if username != "" {
		tag = "@" + username + ", "
	}
	return fmt.Sprintf("%s(%s%d)", join(parts), tag, id)
}

func join(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ") + " "
}

// errText renders an error for chat.
func errText(err error) string {
	if err == nil {
		return ""
	}
	if e, ok := edge.AsError(err); ok {
		// Remediation is written for operators (forgectl flags, store paths);
		// a bot user can't act on it, so only the message is shown.
		return e.Message
	}
	return err.Error()
}
