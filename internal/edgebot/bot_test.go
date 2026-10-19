package edgebot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTG is a local stand-in for the Bot API so the real dispatch/gate code runs
// end to end without contacting Telegram.
type fakeTG struct {
	mu      sync.Mutex
	member  map[int64]string // getChatMember status per user
	errCode map[int64]int    // force an error reply for a user (400/500/…)
	log     []string         // "send:<chat>:<text>" / "edit:<chat>:<msg>:<text>" / "answer:<id>:<text>", in order

	editFail   bool // answer editMessageText with an error
	lastMarkup any  // reply_markup of the last edit
}

func newFakeTG() *fakeTG {
	return &fakeTG{member: map[int64]string{}, errCode: map[int64]int{}}
}

func (f *fakeTG) handler(w http.ResponseWriter, r *http.Request) {
	method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch method {
	case "getChatMember":
		var id int64
		fmt.Sscan(r.URL.Query().Get("user_id"), &id)
		if code := f.errCode[id]; code != 0 {
			desc := "Internal Server Error"
			if code == 400 {
				desc = "Bad Request: user not found"
			}
			w.WriteHeader(code)
			fmt.Fprintf(w, `{"ok":false,"error_code":%d,"description":%q}`, code, desc)
			return
		}
		st := f.member[id]
		if st == "" {
			st = "member"
		}
		fmt.Fprintf(w, `{"ok":true,"result":{"status":%q}}`, st)
	case "sendMessage":
		f.log = append(f.log, fmt.Sprintf("send:%v:%v", body["chat_id"], body["text"]))
		fmt.Fprint(w, `{"ok":true,"result":{}}`)
	case "editMessageText":
		if f.editFail {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"Bad Request: message can't be edited"}`)
			return
		}
		f.log = append(f.log, fmt.Sprintf("edit:%v:%v:%v", body["chat_id"], body["message_id"], body["text"]))
		f.lastMarkup = body["reply_markup"]
		fmt.Fprint(w, `{"ok":true,"result":{}}`)
	case "answerCallbackQuery":
		f.log = append(f.log, fmt.Sprintf("answer:%v:%v", body["callback_query_id"], body["text"]))
		fmt.Fprint(w, `{"ok":true,"result":true}`)
	default:
		fmt.Fprint(w, `{"ok":true,"result":{}}`)
	}
}

func (f *fakeTG) entries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

func (f *fakeTG) sentTo(chat int64) []string {
	var out []string
	for _, e := range f.entries() {
		if strings.HasPrefix(e, fmt.Sprintf("send:%d:", chat)) {
			out = append(out, e)
		}
	}
	return out
}

func gatedBot(t *testing.T) (*Bot, *Store, *fakeOps, *fakeTG) {
	t.Helper()
	store, err := Open(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	tg := newFakeTG()
	srv := httptest.NewServer(http.HandlerFunc(tg.handler))
	t.Cleanup(srv.Close)
	b := New(testToken, store, ops)
	b.tg.base = srv.URL
	b.SetGateChannel("@gate")
	return b, store, ops, tg
}

// withWorker gives a user Cloudflare creds and one recorded Worker.
func withWorker(t *testing.T, store *Store, id int64, status Status) Deployment {
	t.Helper()
	d := Deployment{Name: fmt.Sprintf("w%d", id), Origin: fmt.Sprintf("https://w%d.example", id),
		SecurePath: fmt.Sprintf("path%d", id), FeedPushToken: "push"}
	_ = store.Decide(id, StatusApproved)
	_ = store.SetCreds(id, "tok", "acct")
	_ = store.AddDeployment(id, d)
	if status != StatusApproved {
		_ = store.Decide(id, status)
	}
	return d
}

func message(id int64, text string) tgUpdate {
	return tgUpdate{Message: &tgMessage{MessageID: 1, From: &tgFrom{ID: id, FirstName: "U"}, Chat: tgChat{ID: id}, Text: text}}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func statusOf(store *Store, id int64) Status {
	u, _ := store.Lookup(id)
	return u.Status
}

func TestGate_OwnerRevokeIsNotUndoneByTheGate(t *testing.T) {
	b, store, ops, tg := gatedBot(t)
	withWorker(t, store, 5, StatusRevoked) // owner revoked; still in the channel
	b.dispatch(context.Background(), message(5, "/help"))
	time.Sleep(100 * time.Millisecond)
	if statusOf(store, 5) != StatusRevoked {
		t.Fatalf("gate re-approved an owner-revoked user: %s", statusOf(store, 5))
	}
	if got := ops.calls(&ops.updateCalls); len(got) != 0 {
		t.Errorf("revoked user's Workers were restored: %v", got)
	}
	if msgs := tg.sentTo(5); len(msgs) == 0 || !strings.Contains(msgs[0], "مدیر") {
		t.Errorf("revoked user should be told the admin cut them off, got %v", msgs)
	}
}

func TestGate_RejoinRestoresWithUpdateKeepingTheRecord(t *testing.T) {
	b, store, ops, _ := gatedBot(t)
	d := withWorker(t, store, 6, StatusSuspended) // left earlier, now back in
	b.dispatch(context.Background(), message(6, "/help"))
	if statusOf(store, 6) != StatusApproved {
		t.Fatalf("rejoined member not re-approved: %s", statusOf(store, 6))
	}
	eventually(t, "restore via Update", func() bool { return len(ops.calls(&ops.updateCalls)) == 1 })
	eventually(t, "re-seed after restore", func() bool { return len(ops.calls(&ops.seedCalls)) == 1 })
	if got := ops.calls(&ops.deployCalls); len(got) != 0 {
		t.Errorf("restore minted a new deployment (new path the Worker ignores): %v", got)
	}
	if kept, _ := store.Deployment(6, d.Name); kept.SecurePath != d.SecurePath || kept.FeedPushToken != d.FeedPushToken {
		t.Errorf("deployment record changed: %+v", kept)
	}
}

func TestGate_LeaverIsTakenDownOnce(t *testing.T) {
	b, store, ops, tg := gatedBot(t)
	withWorker(t, store, 7, StatusApproved)
	tg.member[7] = "left"
	for i := 0; i < 3; i++ {
		b.dispatch(context.Background(), message(7, "/help"))
	}
	eventually(t, "takedown", func() bool { return len(ops.calls(&ops.destroyCalls)) >= 1 })
	time.Sleep(150 * time.Millisecond)
	if got := ops.calls(&ops.destroyCalls); len(got) != 1 {
		t.Fatalf("Workers destroyed %d times, want exactly once: %v", len(got), got)
	}
	if statusOf(store, 7) != StatusSuspended {
		t.Errorf("leaver status = %s, want suspended", statusOf(store, 7))
	}
}

func TestGate_TransientErrorKeepsAnApprovedMemberIn(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	withWorker(t, store, 8, StatusApproved)
	tg.errCode[8] = 500
	b.dispatch(context.Background(), message(8, "/help"))
	for _, m := range tg.sentTo(8) {
		if strings.Contains(m, "@gate") {
			t.Fatalf("a Telegram hiccup locked an approved member out: %v", m)
		}
	}
	if len(tg.sentTo(8)) == 0 {
		t.Fatal("approved member got no reply at all")
	}
}

func TestGate_DefiniteNonMemberIsDenied(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	tg.errCode[9] = 400 // user not found in the channel
	b.dispatch(context.Background(), message(9, "/help"))
	if u, ok := store.Lookup(9); ok && u.Status == StatusApproved {
		t.Fatal("non-member was approved")
	}
	if msgs := tg.sentTo(9); len(msgs) == 0 || !strings.Contains(msgs[0], "@gate") {
		t.Fatalf("non-member should get the join prompt, got %v", msgs)
	}
}

func ownerCallback(data string) tgUpdate {
	return tgUpdate{CallbackQuery: &tgCallback{ID: "cb-" + data, From: tgFrom{ID: 1},
		Message: &tgMessage{MessageID: 5, Chat: tgChat{ID: 1}}, Data: data}}
}

func TestOwnerRevokeTakesWorkersDown_AndApproveRestoresThem(t *testing.T) {
	b, store, ops, _ := gatedBot(t)
	withWorker(t, store, 10, StatusApproved)

	b.dispatch(context.Background(), ownerCallback("revoke:10"))
	if statusOf(store, 10) != StatusRevoked {
		t.Fatalf("status = %s, want revoked", statusOf(store, 10))
	}
	eventually(t, "revoke takes the Workers down", func() bool { return len(ops.calls(&ops.destroyCalls)) == 1 })

	b.dispatch(context.Background(), ownerCallback("approve:10"))
	if statusOf(store, 10) != StatusApproved {
		t.Fatalf("status = %s, want approved", statusOf(store, 10))
	}
	eventually(t, "approve restores the Workers", func() bool { return len(ops.calls(&ops.updateCalls)) == 1 })
	if got := ops.calls(&ops.deployCalls); len(got) != 0 {
		t.Errorf("restore minted new deployments: %v", got)
	}
}

func userCallback(id int64, data string) tgUpdate {
	return tgUpdate{CallbackQuery: &tgCallback{ID: fmt.Sprintf("cb%d-%s", id, data), From: tgFrom{ID: id},
		Message: &tgMessage{MessageID: 7, Chat: tgChat{ID: id}}, Data: data}}
}

func TestDispatch_SlowButtonIsAnsweredBeforeTheWork(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	withWorker(t, store, 11, StatusApproved)
	b.dispatch(context.Background(), userCallback(11, "w:status:w11"))
	log := tg.entries()
	answer, send := -1, -1
	for i, e := range log {
		if answer < 0 && strings.HasPrefix(e, "answer:") {
			answer = i
		}
		if send < 0 && (strings.HasPrefix(e, "send:11:") || strings.HasPrefix(e, "edit:11:")) {
			send = i
		}
	}
	if answer < 0 || send < 0 || answer > send {
		t.Fatalf("the tap must be acknowledged before the slow work replies: %v", log)
	}
}

func TestDispatch_OneUpdateAtATimePerUser(t *testing.T) {
	b, store, ops, tg := gatedBot(t)
	withWorker(t, store, 12, StatusApproved)
	ops.statusEntered = make(chan struct{}, 1)
	ops.statusBlock = make(chan struct{})

	done := make(chan struct{})
	go func() {
		b.dispatch(context.Background(), message(12, "/status w12"))
		close(done)
	}()
	<-ops.statusEntered // the first update is now mid-work

	b.dispatch(context.Background(), message(12, "/status w12")) // a double tap
	close(ops.statusBlock)
	<-done

	still := 0
	for _, m := range tg.sentTo(12) {
		if strings.Contains(m, "کار قبلی") {
			still++
		}
	}
	if still != 1 {
		t.Fatalf("second update should be told to wait exactly once, got %v", tg.sentTo(12))
	}
}

func TestDispatch_GatedOutTapIsStillAnswered(t *testing.T) {
	b, _, _, tg := gatedBot(t)
	tg.errCode[13] = 400 // not in the channel
	b.dispatch(context.Background(), userCallback(13, "m:list"))
	found := false
	for _, e := range tg.entries() {
		if strings.HasPrefix(e, "answer:cb13-") {
			found = true
		}
	}
	if !found {
		t.Fatal("a non-member's button tap was never answered (spinner hangs forever)")
	}
}

func TestOwnerRolloutUpdatesEveryActiveWorker(t *testing.T) {
	b, store, ops, tg := gatedBot(t)
	withWorker(t, store, 20, StatusApproved)
	withWorker(t, store, 21, StatusApproved)
	withWorker(t, store, 22, StatusSuspended) // left the channel: Workers are down, leave them
	ops.seedChanged = true

	b.dispatch(context.Background(), ownerCallback("rollout:go"))
	eventually(t, "summary to the owner", func() bool {
		for _, m := range tg.sentTo(1) {
			if strings.Contains(m, "۲/۲") || strings.Contains(m, "2/2") {
				return true
			}
		}
		return false
	})
	got := strings.Join(ops.calls(&ops.updateCalls), ",")
	if !strings.Contains(got, "w20") || !strings.Contains(got, "w21") || strings.Contains(got, "w22") {
		t.Fatalf("updated %q, want w20+w21 only", got)
	}
	if n := len(ops.calls(&ops.seedCalls)); n != 2 {
		t.Errorf("re-seeded %d Workers, want 2", n)
	}
}

func TestRolloutIsOwnerOnly(t *testing.T) {
	b, store, ops, _ := gatedBot(t)
	withWorker(t, store, 23, StatusApproved)
	b.dispatch(context.Background(), userCallback(23, "rollout:go"))
	time.Sleep(100 * time.Millisecond)
	if n := len(ops.calls(&ops.updateCalls)); n != 0 {
		t.Fatalf("a non-owner triggered a rollout (%d updates)", n)
	}
}

func TestDispatch_ButtonEditsItsOwnMessage(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	withWorker(t, store, 11, StatusApproved)
	b.dispatch(context.Background(), userCallback(11, "w:menu:w11"))
	var edited, sent int
	for _, e := range tg.entries() {
		if strings.HasPrefix(e, "edit:11:7:") {
			edited++
		}
		if strings.HasPrefix(e, "send:11:") {
			sent++
		}
	}
	if edited != 1 || sent != 0 {
		t.Fatalf("a menu tap should edit message 7 in place: %v", tg.entries())
	}
}

func TestDispatch_UneditableMessageFallsBackToSend(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	withWorker(t, store, 11, StatusApproved)
	tg.mu.Lock()
	tg.editFail = true
	tg.mu.Unlock()
	b.dispatch(context.Background(), userCallback(11, "w:menu:w11"))
	if len(tg.sentTo(11)) != 1 {
		t.Fatalf("a failed edit must still deliver the screen: %v", tg.entries())
	}
}

func TestInlineKeyboardRendersURLAndCopyButtons(t *testing.T) {
	kb := inlineKeyboard([][]Button{{
		{Text: "a", Data: "cb"}, {Text: "b", URL: "https://x.example"}, {Text: "c", Copy: "secret-link"},
	}})
	raw, _ := json.Marshal(kb)
	got := string(raw)
	for _, want := range []string{`"callback_data":"cb"`, `"url":"https://x.example"`, `"copy_text":{"text":"secret-link"}`} {
		if !strings.Contains(got, want) {
			t.Errorf("keyboard %s lacks %s", got, want)
		}
	}
	if strings.Count(got, "callback_data") != 1 {
		t.Errorf("URL/copy buttons must not also carry callback_data: %s", got)
	}
}
