package edgebot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// broadcast.go is the owner's announcement to every approved user ("refresh
// your subscription, the path changed"). The owner composes it in the chat,
// sees a preview with the recipient count and must confirm; the bot then sends
// it as plain text — no parse mode, so nothing in it is ever read as markup —
// one user at a time, paced under Telegram's flood limits. Nothing is fetched
// from anywhere: the text is exactly what the owner typed.

const (
	// broadcastMaxRunes keeps the preview (frame + text + count) inside one
	// Telegram message, so the confirm button sits under the whole text and the
	// broadcast itself is always a single message per user.
	broadcastMaxRunes = 3500
	// broadcastPace is the gap between two sends: 20 messages a second, under
	// the Bot API's ~30/s bulk limit with room for the bot's own replies.
	broadcastPace = 50 * time.Millisecond
	// broadcastRetries is how many times one user is retried after a 429.
	broadcastRetries = 3
	// broadcastTimeout bounds a whole run; unsent users count as failed.
	broadcastTimeout = 45 * time.Minute
)

// broadcastDraft is a composed message waiting for the owner's confirmation.
// id is bound into the confirm button, so an older preview can never send a
// newer draft.
type broadcastDraft struct {
	id   string
	text string
}

// broadcastRecipients is everyone a broadcast reaches: approved users only.
// The owner composed it and gets the report instead; pending, banned and
// suspended users (they left the gate channel) are never messaged.
func broadcastRecipients(store *Store) []int64 {
	var ids []int64
	for _, u := range store.ListUsers() {
		if u.Status == StatusApproved && !store.IsOwner(u.ID) {
			ids = append(ids, u.ID)
		}
	}
	return ids
}

// --- router: compose, preview, confirm --------------------------------------

func (r *Router) setDraft(id int64, d broadcastDraft) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drafts[id] = d
}

// takeDraft returns and clears the owner's draft, but only when draftID matches
// the one the tapped preview was drawn for. Taking it is what makes a double tap
// on "send" fan out once.
func (r *Router) takeDraft(id int64, draftID string) (broadcastDraft, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.drafts[id]
	if !ok || draftID == "" || d.id != draftID {
		return broadcastDraft{}, false
	}
	delete(r.drafts, id)
	return d, true
}

func (r *Router) dropDraft(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.drafts, id)
}

func newDraftID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// broadcastCancelRow is the way out of every broadcast screen.
func broadcastCancelRow() []Button {
	return []Button{{Text: "✖️ انصراف", Data: "bcast:cancel"}}
}

// handleBroadcastCommand serves the typed /broadcast: bare, it asks for the
// text like the button does; "/broadcast <text>" goes straight to the preview,
// keeping the text's own line breaks.
func (r *Router) handleBroadcastCommand(in Incoming, text string) Result {
	if !r.store.IsOwner(in.UserID) {
		return r.reply(in, "این دستور فقط برای مدیره.")
	}
	body := ""
	if i := strings.IndexAny(text, " \t\n"); i >= 0 {
		body = strings.TrimSpace(text[i:])
	}
	if body == "" {
		return r.broadcastPrompt(in)
	}
	return r.broadcastPreview(in, body)
}

// broadcastPrompt arms the pending input: the owner's next plain message is the
// text to broadcast.
func (r *Router) broadcastPrompt(in Incoming) Result {
	r.dropDraft(in.UserID)
	r.setPending(in.UserID, "broadcast")
	n := len(broadcastRecipients(r.store))
	return Result{Outs: []Out{{ChatID: in.ChatID,
		Text: rlm + "📣 پیام همگانی\n\n" +
			rlm + "متن پیام را همین‌جا بفرست. برای " + ltr(itoa(n)) + " کاربر تأییدشده به صورت متن ساده (بدون قالب‌بندی) فرستاده می‌شود.\n" +
			rlm + "قبل از ارسال پیش‌نمایش را می‌بینی و باید تأیید کنی.",
		Buttons: [][]Button{broadcastCancelRow()}}}}
}

// broadcastPreview validates the composed text and shows it back exactly as
// users will see it, with the recipient count and a confirm button.
func (r *Router) broadcastPreview(in Incoming, text string) Result {
	if !r.store.IsOwner(in.UserID) {
		return r.reply(in, "این دستور فقط برای مدیره.")
	}
	retry := func(msg string) Result {
		r.setPending(in.UserID, "broadcast")
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: rlm + msg, Buttons: [][]Button{broadcastCancelRow()}}}}
	}
	text = strings.TrimSpace(text)
	switch n := len([]rune(text)); {
	case n == 0:
		return retry("⚠️ پیام خالی است. متن را دوباره بفرست.")
	case n > broadcastMaxRunes:
		return retry("⚠️ پیام طولانی است (" + ltr(itoa(n)) + " حرف، حداکثر " + ltr(itoa(broadcastMaxRunes)) + "). کوتاه‌ترش کن و دوباره بفرست.")
	}
	n := len(broadcastRecipients(r.store))
	if n == 0 {
		r.dropDraft(in.UserID)
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: rlm + "📣 هیچ کاربر تأییدشده‌ای نیست — پیامی فرستاده نشد.", Buttons: homeButton()}}}
	}
	d := broadcastDraft{id: newDraftID(), text: text}
	r.setDraft(in.UserID, d)
	const rule = "────────────"
	return Result{Outs: []Out{{ChatID: in.ChatID,
		Text: rlm + "📣 پیش‌نمایش — دقیقاً همین متن فرستاده می‌شود:\n" + rule + "\n" + text + "\n" + rule + "\n" +
			rlm + "👥 گیرندگان: " + ltr(itoa(n)) + " کاربر تأییدشده\n" + rlm + "ارسال شود؟",
		Buttons: [][]Button{
			{{Text: "✅ ارسال برای " + itoa(n) + " نفر", Data: "bcast:go:" + d.id, Style: "success"}},
			broadcastCancelRow(),
		}}}}
}

// handleBroadcastCallback serves bcast:go:<draft> and bcast:cancel.
func (r *Router) handleBroadcastCallback(in Incoming, parts []string) Result {
	if !r.store.IsOwner(in.UserID) {
		return Result{CallbackAnswer: "فقط مدیر."}
	}
	action, draftID := "", ""
	if len(parts) > 0 {
		action = parts[0]
	}
	if len(parts) > 1 {
		draftID = parts[1]
	}
	switch action {
	case "go":
		if r.life == nil {
			return Result{CallbackAnswer: "در دسترس نیست."}
		}
		d, ok := r.takeDraft(in.UserID, draftID)
		if !ok {
			return Result{CallbackAnswer: "این پیش‌نمایش دیگر معتبر نیست.", Outs: []Out{{ChatID: in.ChatID,
				Text: rlm + "این پیش‌نمایش منقضی شده — پیامی فرستاده نشد. از منو دوباره بنویس.", Buttons: homeButton()}}}
		}
		r.clearPending(in.UserID)
		go r.life.broadcastAll(in.ChatID, d.text)
		return Result{CallbackAnswer: "شروع شد", Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "⏳ ارسال پیام همگانی شروع شد — گزارش را این‌جا می‌فرستم."}}}
	case "cancel":
		r.dropDraft(in.UserID)
		r.clearPending(in.UserID)
		return Result{CallbackAnswer: "لغو شد.", Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "لغو شد — پیامی فرستاده نشد.", Buttons: homeButton()}}}
	default:
		return Result{CallbackAnswer: "نامعتبر."}
	}
}

// --- bot: the paced fan-out -------------------------------------------------

// broadcaster paces a fan-out. sleep waits out both the pace and Telegram's
// retry_after and returns early with an error when ctx ends; tests swap it.
type broadcaster struct {
	pace  time.Duration
	sleep func(context.Context, time.Duration) error
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// broadcastTally is one run's outcome, for the owner's report.
type broadcastTally struct {
	total, sent, blocked, failed int
}

type deliveryOutcome int

const (
	deliverySent deliveryOutcome = iota
	deliveryBlocked
	deliveryFailed
)

// run sends text to every id in turn, one message each, pace apart. A user who
// blocked the bot (or deleted their account) is skipped, not retried; a 429 is
// waited out for as long as Telegram asks, then the same user is tried again.
func (bc broadcaster) run(ctx context.Context, send func(context.Context, Out) error, ids []int64, text string) broadcastTally {
	t := broadcastTally{total: len(ids)}
	for i, id := range ids {
		if i > 0 && bc.sleep(ctx, bc.pace) != nil {
			t.failed += len(ids) - i // out of time: the rest were never sent
			break
		}
		switch bc.deliver(ctx, send, id, text) {
		case deliverySent:
			t.sent++
		case deliveryBlocked:
			t.blocked++
		default:
			t.failed++
		}
	}
	return t
}

func (bc broadcaster) deliver(ctx context.Context, send func(context.Context, Out) error, id int64, text string) deliveryOutcome {
	for attempt := 0; ; attempt++ {
		err := send(ctx, Out{ChatID: id, Text: text})
		if err == nil {
			return deliverySent
		}
		if unreachableChat(err) {
			return deliveryBlocked
		}
		var api *tgAPIError
		if errors.As(err, &api) && api.Code == 429 && attempt < broadcastRetries {
			wait := time.Duration(api.RetryAfter) * time.Second
			if wait <= 0 {
				wait = time.Second
			}
			if bc.sleep(ctx, wait) != nil {
				return deliveryFailed
			}
			continue
		}
		log.Printf("edgebot: broadcast to %d: %v", id, err)
		return deliveryFailed
	}
}

// unreachableChat reports a recipient Telegram will never deliver to: they
// blocked the bot, deleted their account, or never opened a chat with it.
func unreachableChat(err error) bool {
	var api *tgAPIError
	if !errors.As(err, &api) {
		return false
	}
	if api.Code == 403 {
		return true
	}
	d := strings.ToLower(api.Description)
	return api.Code == 400 && (strings.Contains(d, "chat not found") || strings.Contains(d, "user is deactivated"))
}

// broadcastAll is the background half of a confirmed broadcast: one at a time,
// then a report to the owner.
func (b *Bot) broadcastAll(ownerChat int64, text string) {
	if !b.broadcasting.CompareAndSwap(false, true) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = b.tg.Send(ctx, Out{ChatID: ownerChat, Text: rlm + "⏳ یک پیام همگانی دیگر هنوز در حال ارسال است — این یکی فرستاده نشد. بعد از گزارش آن دوباره امتحان کن."})
		return
	}
	defer b.broadcasting.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), broadcastTimeout)
	defer cancel()
	res := b.bcast.run(ctx, b.tg.Send, broadcastRecipients(b.store), text)

	rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer rcancel()
	_ = b.tg.Send(rctx, Out{ChatID: ownerChat, Text: broadcastReport(res)})
}

// broadcastReport renders the owner-facing summary.
func broadcastReport(t broadcastTally) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s📣 پیام همگانی تمام شد: %s رسید\n", rlm, ltr(fmt.Sprintf("%d/%d", t.sent, t.total)))
	if t.blocked > 0 {
		fmt.Fprintf(&sb, "%s• ربات را بلاک کرده‌اند یا حسابشان حذف شده: %s\n", rlm, ltr(itoa(t.blocked)))
	}
	if t.failed > 0 {
		fmt.Fprintf(&sb, "%s• ناموفق: %s\n", rlm, ltr(itoa(t.failed)))
	}
	return sb.String()
}
