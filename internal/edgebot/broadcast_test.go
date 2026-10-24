package edgebot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeLife records the router's background calls instead of running them.
type fakeLife struct {
	mu         sync.Mutex
	broadcasts []string
}

func (f *fakeLife) takedownUser(int64, string) {}
func (f *fakeLife) restoreUser(int64)          {}
func (f *fakeLife) rolloutAll(int64)           {}
func (f *fakeLife) unbanMembers(int64)         {}
func (f *fakeLife) healAll(int64)              {}
func (f *fakeLife) broadcastAll(_ int64, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broadcasts = append(f.broadcasts, text)
}

func (f *fakeLife) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.broadcasts...)
}

// seedAudience gives the owner (1) two approved users and one of every status
// a broadcast must skip.
func seedAudience(store *Store) {
	_ = store.Decide(2, StatusApproved)
	_ = store.Decide(3, StatusApproved)
	_, _ = store.EnsureRequest(4, "p", "Pending")
	_ = store.Decide(5, StatusRevoked)
	_ = store.Decide(6, StatusSuspended)
	_ = store.Decide(7, StatusDenied)
}

func broadcastRouter(t *testing.T) (*Router, *Store, *fakeLife) {
	t.Helper()
	r, store, _ := harness(t, 1)
	life := &fakeLife{}
	r.life = life
	seedAudience(store)
	return r, store, life
}

// confirmData is the callback data of the preview's send button.
func confirmData(t *testing.T, res Result) string {
	t.Helper()
	for _, o := range res.Outs {
		for _, row := range o.Buttons {
			for _, b := range row {
				if strings.HasPrefix(b.Data, "bcast:go:") {
					return b.Data
				}
			}
		}
	}
	t.Fatalf("no confirm button in %+v", res)
	return ""
}

func TestBroadcast_PreviewThenConfirmSendsOnce(t *testing.T) {
	r, _, life := broadcastRouter(t)

	prompt := tap(r, 1, "m:broadcast")
	if !strings.Contains(firstText(prompt), "متن ساده") || !strings.Contains(firstText(prompt), ltr("2")) {
		t.Fatalf("prompt should say plain text and the recipient count: %q", firstText(prompt))
	}
	checkButtons(t, "broadcast prompt", prompt.Outs[0].Buttons)

	preview := send(r, 1, "path rotated\nrefresh your subscription")
	if !strings.Contains(firstText(preview), "path rotated\nrefresh your subscription") {
		t.Fatalf("preview must show the text exactly: %q", firstText(preview))
	}
	if !strings.Contains(firstText(preview), ltr("2")) {
		t.Fatalf("preview must show the recipient count: %q", firstText(preview))
	}
	checkButtons(t, "broadcast preview", preview.Outs[0].Buttons)
	if len(life.sent()) != 0 {
		t.Fatal("a preview must never send")
	}

	if res := tap(r, 1, "bcast:go:00000000"); len(life.sent()) != 0 || !strings.Contains(res.CallbackAnswer, "معتبر") {
		t.Fatalf("a confirm for another draft must not send: %+v", res)
	}

	data := confirmData(t, preview)
	tap(r, 1, data)
	eventually(t, "broadcast launched", func() bool { return len(life.sent()) == 1 })
	if got := life.sent()[0]; got != "path rotated\nrefresh your subscription" {
		t.Fatalf("broadcast text = %q", got)
	}

	tap(r, 1, data) // a double tap
	time.Sleep(50 * time.Millisecond)
	if n := len(life.sent()); n != 1 {
		t.Fatalf("a double tap broadcast %d times", n)
	}
}

func TestBroadcast_NewDraftInvalidatesTheOldPreview(t *testing.T) {
	r, _, life := broadcastRouter(t)
	tap(r, 1, "m:broadcast")
	old := confirmData(t, send(r, 1, "first"))
	tap(r, 1, "m:broadcast")
	fresh := confirmData(t, send(r, 1, "second"))

	tap(r, 1, old)
	time.Sleep(50 * time.Millisecond)
	if len(life.sent()) != 0 {
		t.Fatalf("an old preview sent the newer draft: %v", life.sent())
	}
	tap(r, 1, fresh)
	eventually(t, "the current draft is sent", func() bool { return len(life.sent()) == 1 && life.sent()[0] == "second" })
}

func TestBroadcast_CancelBeforeConfirm(t *testing.T) {
	r, _, life := broadcastRouter(t)

	// Cancel at the prompt: the next plain message is not a draft.
	tap(r, 1, "m:broadcast")
	if res := tap(r, 1, "bcast:cancel"); !strings.Contains(firstText(res), "لغو") {
		t.Fatalf("cancel reply: %+v", res)
	}
	if res := send(r, 1, "just chatting"); strings.Contains(firstText(res), "پیش‌نمایش") {
		t.Fatal("a cancelled prompt still turned the next message into a draft")
	}

	// Cancel at the preview: its send button is dead.
	tap(r, 1, "m:broadcast")
	data := confirmData(t, send(r, 1, "never sent"))
	tap(r, 1, "bcast:cancel")
	tap(r, 1, data)
	time.Sleep(50 * time.Millisecond)
	if len(life.sent()) != 0 {
		t.Fatalf("a cancelled draft was sent: %v", life.sent())
	}
}

func TestBroadcast_OwnerOnly(t *testing.T) {
	r, _, life := broadcastRouter(t)

	if got := firstText(send(r, 2, "/broadcast hello")); !strings.Contains(got, "مدیر") {
		t.Fatalf("a user's /broadcast must be refused, got %q", got)
	}
	if ans := tap(r, 2, "m:broadcast").CallbackAnswer; !strings.Contains(ans, "مدیر") {
		t.Fatalf("a user's broadcast button must be refused, got %q", ans)
	}
	if ans := tap(r, 2, "bcast:go:00000000").CallbackAnswer; !strings.Contains(ans, "مدیر") {
		t.Fatalf("a user's confirm must be refused, got %q", ans)
	}
	// An unapproved stranger never reaches the command at all.
	if got := firstText(send(r, 99, "/broadcast hello")); strings.Contains(got, "پیش‌نمایش") {
		t.Fatalf("a stranger got a broadcast preview: %q", got)
	}
	if strings.Contains(fmt.Sprint(r.homeButtons(2)), "m:broadcast") {
		t.Error("a user's home menu shows the broadcast button")
	}
	if !strings.Contains(fmt.Sprint(r.homeButtons(1)), "m:broadcast") {
		t.Error("the owner's home menu lacks the broadcast button")
	}
	if len(life.sent()) != 0 {
		t.Fatalf("a non-owner caused a broadcast: %v", life.sent())
	}
}

func TestBroadcast_TypedCommandKeepsLineBreaks(t *testing.T) {
	r, _, _ := broadcastRouter(t)
	if got := firstText(send(r, 1, "/broadcast")); !strings.Contains(got, "همین‌جا بفرست") {
		t.Fatalf("bare /broadcast should prompt, got %q", got)
	}
	res := send(r, 1, "/broadcast line one\nline two")
	if !strings.Contains(firstText(res), "line one\nline two") {
		t.Fatalf("typed text lost its line breaks: %q", firstText(res))
	}
	confirmData(t, res)
}

func TestBroadcast_RejectsEmptyAndOverlongText(t *testing.T) {
	r, _, _ := broadcastRouter(t)
	tap(r, 1, "m:broadcast")
	res := send(r, 1, strings.Repeat("ب", broadcastMaxRunes+1))
	if !strings.Contains(firstText(res), "طولانی") {
		t.Fatalf("an overlong text should be refused: %q", firstText(res))
	}
	// The prompt stays armed: the next message is the draft.
	confirmData(t, send(r, 1, "short"))
}

func TestBroadcast_NoRecipientsNoDraft(t *testing.T) {
	r, _, _ := harness(t, 1)
	r.life = &fakeLife{}
	tap(r, 1, "m:broadcast")
	res := send(r, 1, "anyone?")
	if !strings.Contains(firstText(res), "هیچ کاربر") {
		t.Fatalf("got %q", firstText(res))
	}
	for _, row := range res.Outs[0].Buttons {
		for _, b := range row {
			if strings.HasPrefix(b.Data, "bcast:go:") {
				t.Fatal("offered to send to nobody")
			}
		}
	}
}

// --- the fan-out, against the fake Bot API --------------------------------

// scriptedTG wraps fakeTG: sendMessage replies can be scripted per chat, one
// step per attempt ("429:<seconds>" or "403"), and every sendMessage body is
// kept so the payload itself can be checked.
type scriptedTG struct {
	*fakeTG
	smu    sync.Mutex
	script map[int64][]string
	bodies []map[string]any
}

func (s *scriptedTG) handler(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/sendMessage") {
		s.fakeTG.handler(w, r)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	chat, _ := body["chat_id"].(float64)
	s.smu.Lock()
	s.bodies = append(s.bodies, body)
	step := ""
	if q := s.script[int64(chat)]; len(q) > 0 {
		step, s.script[int64(chat)] = q[0], q[1:]
	}
	s.smu.Unlock()
	switch {
	case strings.HasPrefix(step, "429:"):
		w.WriteHeader(429)
		fmt.Fprintf(w, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after %s","parameters":{"retry_after":%s}}`, step[4:], step[4:])
		return
	case step == "403":
		w.WriteHeader(403)
		fmt.Fprint(w, `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	s.fakeTG.handler(w, r)
}

// sendsTo is every sendMessage body addressed to chat, failed attempts included.
func (s *scriptedTG) sendsTo(chat int64) []map[string]any {
	s.smu.Lock()
	defer s.smu.Unlock()
	var out []map[string]any
	for _, b := range s.bodies {
		if c, _ := b["chat_id"].(float64); int64(c) == chat {
			out = append(out, b)
		}
	}
	return out
}

// sleepLog stands in for real waiting: it records each wait and returns at once.
type sleepLog struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (s *sleepLog) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waits = append(s.waits, d)
	return ctx.Err()
}

func (s *sleepLog) count(d time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, w := range s.waits {
		if w == d {
			n++
		}
	}
	return n
}

func broadcastBot(t *testing.T) (*Bot, *Store, *scriptedTG, *sleepLog) {
	t.Helper()
	store, err := Open(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	tg := &scriptedTG{fakeTG: newFakeTG(), script: map[int64][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(tg.handler))
	t.Cleanup(srv.Close)
	b := New(testToken, store, newFakeOps())
	b.tg.base = srv.URL
	sl := &sleepLog{}
	b.bcast.sleep = sl.sleep
	return b, store, tg, sl
}

func TestBroadcast_FanOutIsPlainTextToApprovedUsersOnly(t *testing.T) {
	b, store, tg, sl := broadcastBot(t)
	seedAudience(store)
	const text = "<b>not markup</b> *nor this* [x](https://example.com)"

	b.broadcastAll(1, text)

	for _, id := range []int64{2, 3} {
		got := tg.sendsTo(id)
		if len(got) != 1 {
			t.Fatalf("user %d got %d messages, want 1", id, len(got))
		}
		if got[0]["text"] != text {
			t.Errorf("user %d text = %q", id, got[0]["text"])
		}
		if _, ok := got[0]["parse_mode"]; ok {
			t.Errorf("user %d: a broadcast must not set parse_mode: %v", id, got[0])
		}
		if _, ok := got[0]["reply_markup"]; ok {
			t.Errorf("user %d: a broadcast carries no buttons: %v", id, got[0])
		}
	}
	for _, id := range []int64{4, 5, 6, 7} {
		if n := len(tg.sendsTo(id)); n != 0 {
			t.Errorf("user %d (not approved) got %d messages", id, n)
		}
	}
	owner := tg.sendsTo(1)
	if len(owner) != 1 || !strings.Contains(fmt.Sprint(owner[0]["text"]), "2/2") {
		t.Fatalf("owner report = %v", owner)
	}
	if n := sl.count(broadcastPace); n != 1 {
		t.Errorf("two sends should be paced once, got %d pace waits", n)
	}
}

func TestBroadcast_SkipsBlockedUsersAndWaitsOutFloodControl(t *testing.T) {
	b, store, tg, sl := broadcastBot(t)
	for _, id := range []int64{2, 3, 4} {
		_ = store.Decide(id, StatusApproved)
	}
	tg.script[3] = []string{"403"}
	tg.script[4] = []string{"429:7"}

	b.broadcastAll(1, "hello")

	if n := len(tg.sendsTo(3)); n != 1 {
		t.Errorf("a user who blocked the bot was tried %d times, want 1", n)
	}
	if n := len(tg.sendsTo(4)); n != 2 {
		t.Errorf("after a 429 the user should be tried exactly once more, got %d attempts", n)
	}
	if n := sl.count(7 * time.Second); n != 1 {
		t.Errorf("retry_after 7 should be waited out once, waits = %v", sl.waits)
	}
	report := fmt.Sprint(tg.sendsTo(1)[0]["text"])
	if !strings.Contains(report, "2/3") || !strings.Contains(report, ltr("1")) {
		t.Fatalf("report = %q", report)
	}
}

func TestBroadcast_PersistentFloodControlGivesUp(t *testing.T) {
	b, store, tg, _ := broadcastBot(t)
	_ = store.Decide(2, StatusApproved)
	tg.script[2] = []string{"429:1", "429:1", "429:1", "429:1", "429:1", "429:1"}

	b.broadcastAll(1, "hello")

	if n := len(tg.sendsTo(2)); n != broadcastRetries+1 {
		t.Fatalf("attempts = %d, want %d (bounded, no spinning)", n, broadcastRetries+1)
	}
	if report := fmt.Sprint(tg.sendsTo(1)[0]["text"]); !strings.Contains(report, "0/1") || !strings.Contains(report, "ناموفق") {
		t.Fatalf("report = %q", report)
	}
}

func TestBroadcast_OneRunAtATime(t *testing.T) {
	b, store, tg, _ := broadcastBot(t)
	seedAudience(store)
	b.broadcasting.Store(true) // another run in progress

	b.broadcastAll(1, "second")

	if n := len(tg.sendsTo(2)) + len(tg.sendsTo(3)); n != 0 {
		t.Fatalf("a concurrent broadcast still sent %d messages", n)
	}
	if owner := tg.sendsTo(1); len(owner) != 1 || !strings.Contains(fmt.Sprint(owner[0]["text"]), "در حال ارسال") {
		t.Fatalf("owner should be told one is already running: %v", owner)
	}
}

func TestBroadcast_DeadlineCountsTheRestAsFailed(t *testing.T) {
	calls := 0
	bc := broadcaster{pace: time.Millisecond, sleep: func(context.Context, time.Duration) error {
		return context.DeadlineExceeded
	}}
	res := bc.run(context.Background(), func(context.Context, Out) error { calls++; return nil }, []int64{2, 3, 4}, "x")
	if calls != 1 || res.sent != 1 || res.failed != 2 || res.total != 3 {
		t.Fatalf("calls=%d tally=%+v", calls, res)
	}
}

func TestBroadcast_UnreachableChatClassification(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&tgAPIError{Code: 403, Description: "Forbidden: bot was blocked by the user"}, true},
		{&tgAPIError{Code: 403, Description: "Forbidden: user is deactivated"}, true},
		{&tgAPIError{Code: 400, Description: "Bad Request: chat not found"}, true},
		{&tgAPIError{Code: 400, Description: "Bad Request: message text is empty"}, false},
		{&tgAPIError{Code: 429, RetryAfter: 3}, false},
		{errors.New("connection reset"), false},
	}
	for _, c := range cases {
		if got := unreachableChat(c.err); got != c.want {
			t.Errorf("unreachableChat(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// The whole wire: button, typed text, confirm, then the background fan-out.
func TestBroadcast_EndToEndThroughDispatch(t *testing.T) {
	b, store, tg, _ := broadcastBot(t)
	seedAudience(store)
	ctx := context.Background()

	b.dispatch(ctx, ownerCallback("m:broadcast"))
	b.dispatch(ctx, message(1, "maintenance tonight"))
	if n := len(tg.sendsTo(2)); n != 0 {
		t.Fatal("sent before the owner confirmed")
	}
	b.router.mu.Lock()
	draft := b.router.drafts[1]
	b.router.mu.Unlock()
	if draft.id == "" || draft.text != "maintenance tonight" {
		t.Fatalf("draft = %+v", draft)
	}
	b.dispatch(ctx, ownerCallback("bcast:go:"+draft.id))

	eventually(t, "both approved users receive it", func() bool {
		return len(tg.sendsTo(2)) == 1 && len(tg.sendsTo(3)) == 1
	})
	eventually(t, "the owner gets the report", func() bool {
		for _, m := range tg.sendsTo(1) {
			if strings.Contains(fmt.Sprint(m["text"]), "2/2") {
				return true
			}
		}
		return false
	})
	if got := tg.sendsTo(2)[0]["text"]; got != "maintenance tonight" {
		t.Fatalf("user got %q", got)
	}
}
