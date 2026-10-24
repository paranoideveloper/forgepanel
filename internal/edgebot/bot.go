package edgebot

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Bot wires the transport, the store and the router together and runs the
// long-poll loop. Each update is handled in its own goroutine so a slow deploy
// (which can take the best part of a minute against Cloudflare) never blocks
// polling or other users; the store serialises all shared state internally.
type Bot struct {
	tg     *tgClient
	store  *Store
	router *Router
	ops    Ops

	// gate, when non-empty, is the Telegram channel (e.g. "@yourchannel") whose
	// members are the only non-owner users allowed. Leaving it cuts access and
	// takes the user's Workers down. Empty falls back to the request/approve flow.
	gate        string
	members     *memberCache
	sweepEvery  time.Duration
	healthEvery time.Duration

	busy     busyUsers
	inflight sync.WaitGroup

	// bcast paces the owner's broadcast; broadcasting lets one run at a time.
	bcast        broadcaster
	broadcasting atomic.Bool
}

// New builds a bot from a token, a store and an Ops implementation.
func New(token string, store *Store, ops Ops) *Bot {
	b := &Bot{
		tg:          newTGClient(token),
		store:       store,
		router:      NewRouter(store, ops),
		ops:         ops,
		members:     newMemberCache(90 * time.Second),
		sweepEvery:  15 * time.Minute,
		healthEvery: 20 * time.Minute,
		bcast:       broadcaster{pace: broadcastPace, sleep: sleepCtx},
	}
	b.router.life = b
	return b
}

// SetGateChannel enables channel-membership gating against the given channel
// (e.g. "@yourchannel"). Empty disables it. Call before Run.
func (b *Bot) SetGateChannel(channel string) { b.gate = strings.TrimSpace(channel) }

// SetHealthEvery sets the auto-heal sweep interval. Zero disables it.
func (b *Bot) SetHealthEvery(d time.Duration) { b.healthEvery = d }

// slowCommands get an immediate "working…" acknowledgement because they make a
// blocking Cloudflare round-trip that can take many seconds.
var slowCommands = map[string]bool{
	"deploy": true, "update": true, "destroy": true, "warp": true,
	"rotate": true, "refreships": true, "status": true, "probeip": true,
}

// Run connects and processes updates until ctx is cancelled.
func (b *Bot) Run(ctx context.Context) error {
	username, err := b.tg.GetMe(ctx)
	if err != nil {
		return fmt.Errorf("edgebot: could not connect to Telegram (check the token): %w", err)
	}
	b.router.SetBotUsername(username)
	// Populate Telegram's "Menu" button + "/" autocomplete so the bot is
	// discoverable without reading help. Best-effort: a failure here doesn't stop
	// the bot from serving.
	if err := b.tg.SetMyCommands(ctx, menuCommands()); err != nil {
		log.Printf("edgebot: setMyCommands: %v", err)
	}
	log.Printf("edgebot: connected as @%s — owner is %d", username, b.store.Owner())
	defer b.drain(80 * time.Second) // under systemd's default 90 s stop timeout
	if b.gate != "" {
		log.Printf("edgebot: channel gate ON — only members of %s may use the bot", b.gate)
		go b.sweepLoop(ctx)
	}
	if b.healthEvery > 0 {
		go b.healthLoop(ctx)
	}

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		updates, err := b.tg.GetUpdates(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var wait time.Duration
			wait, backoff = pollBackoff(err, backoff)
			log.Printf("edgebot: getUpdates: %v (retrying in %s)", err, wait)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		backoff = time.Second
		for _, u := range updates {
			b.inflight.Add(1)
			go func(u tgUpdate) {
				defer b.inflight.Done()
				b.dispatch(ctx, u)
			}(u)
		}
	}
}

// drain waits for in-flight updates to finish, up to max.
func (b *Bot) drain(max time.Duration) {
	done := make(chan struct{})
	go func() { b.inflight.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(max):
		log.Printf("edgebot: shutdown: gave up waiting for in-flight updates after %s", max)
	}
}

// pollBackoff decides how long to wait after a failed getUpdates and what the
// next backoff is: exponential from 1 s, capped at a minute, with Telegram's own
// retry_after (flood control) taking precedence. A revoked token (401) or a
// second poller (409) therefore backs off instead of spinning.
func pollBackoff(err error, backoff time.Duration) (wait, next time.Duration) {
	wait = backoff
	var api *tgAPIError
	if errors.As(err, &api) && api.RetryAfter > 0 {
		wait = time.Duration(api.RetryAfter) * time.Second
	}
	next = backoff * 2
	if next > time.Minute {
		next = time.Minute
	}
	return wait, next
}

// dispatch normalises one update, runs the router, and applies the result.
func (b *Bot) dispatch(parent context.Context, u tgUpdate) {
	in, ok := toIncoming(u)
	if !ok {
		return
	}
	// A deploy can run for the better part of a minute. The context survives a
	// shutdown signal (Run drains in-flight work) so a SIGTERM mid-deploy no
	// longer leaves an uploaded, unseeded Worker the bot has no record of.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 8*time.Minute)
	defer cancel()

	// One update at a time per user: a double tap must not deploy twice, and two
	// config edits must not overwrite each other.
	if !b.busy.acquire(in.UserID) {
		const wait = "⏳ کار قبلی هنوز تموم نشده — یک لحظه صبر کن."
		if in.IsCallback {
			_ = b.tg.AnswerCallback(ctx, in.CallbackID, wait)
		} else {
			_ = b.tg.Send(ctx, Out{ChatID: in.ChatID, Text: wait})
		}
		return
	}
	defer b.busy.release(in.UserID)

	// Channel gate: a non-owner must be a member of the configured channel. A
	// non-member is turned away here and never reaches the router.
	if b.gate != "" && !b.store.IsOwner(in.UserID) {
		if !b.ensureMember(ctx, in) {
			if in.IsCallback {
				_ = b.tg.AnswerCallback(ctx, in.CallbackID, "") // stop the spinner
			}
			return
		}
	}

	// Acknowledge slow work up front, so the user sees it started instead of a
	// spinner for 30–90 s (and Telegram rejects answers that arrive too late).
	answered := false
	if in.IsCallback && slowCallback(in.CallbackData) {
		_ = b.tg.AnswerCallback(ctx, in.CallbackID, "⏳ در حال انجام…")
		answered = true
	}
	if !in.IsCallback {
		if cmd, _ := parseCommand(strings.TrimSpace(in.Text), b.router.botUsername); slowCommands[cmd] {
			_ = b.tg.Send(ctx, Out{ChatID: in.ChatID, Text: "⏳ در حال انجام…"})
		}
	}

	res := b.router.Handle(ctx, in)

	if res.DeleteIncoming && in.MessageID != 0 {
		if err := b.tg.DeleteMessage(ctx, in.ChatID, in.MessageID); err != nil {
			log.Printf("edgebot: could not delete message %d: %v", in.MessageID, err)
		}
	}
	for i, out := range res.Outs {
		// A tapped button turns its own message into the next screen, so the chat
		// reads like an app rather than a scroll of menus. Anything that can't be
		// edited (too old, too long, deleted) is sent as a new message instead.
		if i == 0 && in.IsCallback && in.MessageID != 0 && out.ChatID == in.ChatID {
			if err := b.tg.EditMessage(ctx, in.ChatID, in.MessageID, out); err == nil {
				continue
			}
		}
		if err := b.tg.Send(ctx, out); err != nil {
			log.Printf("edgebot: send to %d: %v", out.ChatID, err)
		}
	}
	if in.IsCallback && !answered {
		_ = b.tg.AnswerCallback(ctx, in.CallbackID, res.CallbackAnswer)
	}
}

// slowCallbackPrefixes are buttons that make a long Cloudflare round-trip.
var slowCallbackPrefixes = []string{
	"m:deploy", "w:status:", "w:update:", "w:iran:", "w:rotate:", "w:warp:", "w:warpconf:", "w:refreship:", "destroy:",
}

func slowCallback(data string) bool {
	for _, p := range slowCallbackPrefixes {
		if strings.HasPrefix(data, p) {
			return true
		}
	}
	return false
}

// busyUsers serialises updates per user.
type busyUsers struct {
	mu sync.Mutex
	m  map[int64]bool
}

func (u *busyUsers) acquire(id int64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[int64]bool{}
	}
	if u.m[id] {
		return false
	}
	u.m[id] = true
	return true
}

func (u *busyUsers) release(id int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.m, id)
}

// noticeWindow is how often one user may receive the same gate notice.
const noticeWindow = time.Minute

// ensureMember enforces the channel gate for one incoming update and returns
// whether the user may proceed.
//
//   - An owner decision outranks membership: a user the owner revoked or denied
//     stays out even while still in the channel.
//   - A confirmed member is auto-approved; one the gate had suspended (they left
//     and came back) gets their Workers restored.
//   - A confirmed leaver is suspended and their Workers taken down — exactly
//     once, via an atomic status transition.
//   - When membership cannot be read (bot not an admin, channel gone) the gate
//     FAILS OPEN; on a transient error (timeout, 5xx, flood control) an already
//     approved member keeps access. Neither ever tears anything down.
func (b *Bot) ensureMember(ctx context.Context, in Incoming) bool {
	prev, known := b.store.Lookup(in.UserID)
	if known && (prev.Status == StatusRevoked || prev.Status == StatusDenied) {
		b.notice(ctx, in, revokedByOwner())
		return false
	}
	if b.members.fresh(in.UserID) {
		return true
	}
	status, err := b.tg.GetChatMember(ctx, b.gate, in.UserID)
	if err != nil {
		switch {
		case cannotReadMembership(err):
			log.Printf("edgebot: cannot read membership for %d (fail-open): %v", in.UserID, err)
			return true
		case notAMember(err):
			b.members.forget(in.UserID)
			b.notice(ctx, in, joinPrompt(b.gate))
			return false
		default:
			if known && prev.Status == StatusApproved {
				log.Printf("edgebot: membership check failed for %d, keeping access: %v", in.UserID, err)
				return true
			}
			log.Printf("edgebot: membership check failed for %d: %v", in.UserID, err)
			b.notice(ctx, in, membershipRetry())
			return false
		}
	}

	if memberAllowed(status) {
		b.members.remember(in.UserID)
		switch {
		case known && prev.Status == StatusSuspended:
			// Rejoined after the gate cut them off: bring their Workers back.
			if b.store.Transition(in.UserID, StatusSuspended, StatusApproved) {
				go b.restoreUser(in.UserID)
			}
		case !known || prev.Status != StatusApproved:
			_ = b.store.Authorize(in.UserID, in.Username, in.Name)
		}
		return true
	}

	// Confirmed out.
	b.members.forget(in.UserID)
	b.notice(ctx, in, joinPrompt(b.gate))
	if definitelyOut(status) && b.store.Transition(in.UserID, StatusApproved, StatusSuspended) {
		go b.takedownUser(in.UserID, leftMessage(b.gate))
	}
	return false
}

// notice sends a gate message at most once per noticeWindow per user.
func (b *Bot) notice(ctx context.Context, in Incoming, text string) {
	if b.members.shouldNotify(in.UserID, noticeWindow) {
		_ = b.tg.Send(ctx, Out{ChatID: in.ChatID, Text: text})
	}
}

// sweepLoop periodically re-checks every approved user's membership so someone
// who leaves the channel and then goes quiet is still caught and cut off.
func (b *Bot) sweepLoop(ctx context.Context) {
	t := time.NewTicker(b.sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.sweepOnce(ctx)
		}
	}
}

// sweepOnce suspends any approved non-owner who has left the channel. It acts
// ONLY on a definite left/kicked; an error is logged and skipped so a transient
// API failure never destroys anyone's config.
func (b *Bot) sweepOnce(ctx context.Context) {
	for _, u := range b.store.ListUsers() {
		if b.store.IsOwner(u.ID) || u.Status != StatusApproved {
			continue
		}
		status, err := b.tg.GetChatMember(ctx, b.gate, u.ID)
		if err != nil {
			log.Printf("edgebot: sweep: membership of %d unreadable: %v", u.ID, err)
			continue
		}
		if definitelyOut(status) && b.store.Transition(u.ID, StatusApproved, StatusSuspended) {
			b.members.forget(u.ID)
			b.takedownUser(u.ID, leftMessage(b.gate))
		}
	}
}

// takedownUser takes every Worker a user owns DOWN while keeping its KV, so a
// later restore brings back the same identity and links. The status change is
// the caller's (an atomic Transition, or the owner's decision); this only does
// the slow part. message, when non-empty, is sent to the user afterwards.
func (b *Bot) takedownUser(id int64, message string) {
	u, ok := b.store.Lookup(id)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if u.CFToken != "" {
		for _, d := range u.Deployments {
			if err := b.ops.Destroy(ctx, u.CFToken, u.CFAccount, d, true); err != nil {
				log.Printf("edgebot: takedown %d: destroy %s: %v", id, d.Name, err)
			}
		}
	}
	if message != "" {
		_ = b.tg.Send(ctx, Out{ChatID: id, Text: message})
	}
}

// restoreUser brings a user's Workers back after a suspension or a revoke is
// lifted. It re-uploads each one with Update — which reuses the stored secure
// path and the KV kept by the takedown — so the Worker comes back with the
// same links, passes its health check and gets its schedules back. (Deploy used
// to mint a new path the Worker never adopted: the health probe failed and the
// scheduled refresh jobs never returned.) The existing records are kept.
func (b *Bot) restoreUser(id int64) {
	u, ok := b.store.Lookup(id)
	if !ok || u.CFToken == "" || len(u.Deployments) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	restored := 0
	for _, d := range u.Deployments {
		// Restore, not Update: the takedown deleted the script, and Update now
		// refuses to create one.
		if err := b.ops.Restore(ctx, u.CFToken, u.CFAccount, d); err != nil {
			log.Printf("edgebot: restore %d: %s: %v", id, d.Name, err)
			continue
		}
		if d.Domain != "" {
			if err := b.ops.AttachDomain(ctx, u.CFToken, u.CFAccount, d, d.Domain); err != nil {
				log.Printf("edgebot: restore %d: domain %s: %v", id, d.Domain, err)
			}
		}
		if _, err := b.ops.SeedDefaults(ctx, d); err != nil {
			log.Printf("edgebot: restore %d: seed %s: %v", id, d.Name, err)
		}
		restored++
	}
	if restored > 0 {
		_ = b.tg.Send(ctx, Out{ChatID: id, Text: welcomeBack()})
	}
}

// toIncoming maps a raw Telegram update to the router's normalised Incoming.
// Only private chats are served: the bot handles Cloudflare tokens and panel
// passwords, and in a group a pasted secret is seen by every member.
func toIncoming(u tgUpdate) (Incoming, bool) {
	if u.CallbackQuery != nil {
		cb := u.CallbackQuery
		if cb.Message != nil && !cb.Message.Chat.private() {
			return Incoming{}, false
		}
		in := Incoming{
			UserID:       cb.From.ID,
			Username:     cb.From.Username,
			Name:         cb.From.displayName(),
			IsCallback:   true,
			CallbackID:   cb.ID,
			CallbackData: cb.Data,
		}
		if cb.Message != nil {
			in.ChatID = cb.Message.Chat.ID
			in.MessageID = cb.Message.MessageID
		} else {
			in.ChatID = cb.From.ID
		}
		return in, true
	}
	if u.Message != nil && u.Message.From != nil && u.Message.Chat.private() {
		m := u.Message
		return Incoming{
			UserID:    m.From.ID,
			ChatID:    m.Chat.ID,
			Username:  m.From.Username,
			Name:      m.From.displayName(),
			Text:      m.Text,
			MessageID: m.MessageID,
		}, true
	}
	return Incoming{}, false
}

// healthLoop periodically probes every deployed Worker and recreates any that
// are stuck on Cloudflare error 1101. A stuck isolate cannot heal from its own
// cron (that code is dead too), so the repair must come from outside — here.
func (b *Bot) healthLoop(ctx context.Context) {
	t := time.NewTicker(b.healthEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.healOnce(ctx, 0)
		}
	}
}

// healOnce probes every active user's Workers once. ownerChat != 0 sends a
// summary even when nothing needed fixing (a manual "heal all"); the background
// sweep passes 0 and reports to the owner only when it actually healed or
// failed something, staying silent on a clean pass.
func (b *Bot) healOnce(ctx context.Context, ownerChat int64) {
	res := healSweep(ctx, b.store, b.ops)
	if ownerChat == 0 && len(res.healed) == 0 && len(res.failed) == 0 {
		return // quiet background pass, nothing to report
	}
	chat := ownerChat
	if chat == 0 {
		chat = b.store.Owner()
	}
	if chat == 0 {
		return
	}
	_ = b.tg.Send(ctx, Out{ChatID: chat, Text: healText(res, ownerChat != 0)})
}

// healResult is one auto-heal sweep's tally.
type healResult struct {
	checked int
	healed  []string
	failed  []string
}

// healSweep probes every active user's Workers once, recreating any stuck on
// 1101 (keeping KV), rolloutParallel at a time. Shared by the background loop,
// the owner's manual button and the `heal` CLI.
func healSweep(ctx context.Context, store *Store, ops Ops) healResult {
	type job struct {
		id        int64
		tok, acct string
		d         Deployment
	}
	var jobs []job
	for _, u := range store.ListUsers() {
		if u.Status != StatusApproved && !store.IsOwner(u.ID) {
			continue
		}
		if u.CFToken == "" {
			continue
		}
		for _, d := range u.Deployments {
			jobs = append(jobs, job{u.ID, u.CFToken, u.CFAccount, d})
		}
	}

	var (
		mu  sync.Mutex
		res healResult
		wg  sync.WaitGroup
		sem = make(chan struct{}, rolloutParallel)
	)
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			hctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
			defer cancel()
			out, err := ops.Heal(hctx, j.tok, j.acct, j.d)
			mu.Lock()
			defer mu.Unlock()
			res.checked++
			switch out {
			case HealHealed:
				res.healed = append(res.healed, j.d.Name)
				log.Printf("edgebot: auto-heal recreated %s (user %d)", j.d.Name, j.id)
			case HealFailed:
				res.failed = append(res.failed, j.d.Name)
				log.Printf("edgebot: auto-heal could NOT fix %s (user %d): %v", j.d.Name, j.id, err)
			}
		}(j)
	}
	wg.Wait()
	return res
}

// healText renders the owner-facing summary. allHealthy adds a clean-bill line
// for a manual run that found nothing to fix.
func healText(res healResult, manual bool) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s🚑 بررسی سلامت کانفیگ‌ها: %s بررسی شد\n", rlm, ltr(fmt.Sprint(res.checked)))
	fmt.Fprintf(&sb, "%s• ترمیم‌شده (ارور 1101): %s\n", rlm, ltr(fmt.Sprint(len(res.healed))))
	if len(res.failed) > 0 {
		fmt.Fprintf(&sb, "%s• ترمیم نشد: %s\n", rlm, ltr(fmt.Sprint(len(res.failed))))
	}
	if manual && len(res.healed) == 0 && len(res.failed) == 0 {
		sb.WriteString(rlm + "✅ همه سالم‌اند.")
	}
	return sb.String()
}

// HealReport runs one sweep and returns the summary as plain text (for the
// `forgeedge-bot heal` one-shot CLI; reads the state file, writes nothing to it).
func HealReport(ctx context.Context, store *Store, ops Ops) string {
	return healText(healSweep(ctx, store, ops), true)
}

// healAll is the owner's manual "repair every Worker now".
func (b *Bot) healAll(ownerChat int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	b.healOnce(ctx, ownerChat)
}
