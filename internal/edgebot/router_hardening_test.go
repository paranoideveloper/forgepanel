package edgebot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/forgepanel/forgepanel/internal/edge"
)

func TestStaleButtonNeverActsOnAnotherWorker(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy keepme")
	res := r.Handle(context.Background(), Incoming{UserID: 2, ChatID: 2, IsCallback: true, CallbackID: "c", CallbackData: "w:update:gone-worker"})
	if n := len(ops.calls(&ops.updateCalls)); n != 0 {
		t.Fatalf("a button for a deleted Worker updated the remaining one (%d calls)", n)
	}
	if res.CallbackAnswer == "" {
		t.Error("stale button should say the Worker is gone")
	}
}

func TestDeployRejectsUnsafeNames(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	for _, bad := range []string{strings.Repeat("a", 41), "Upper", "bad_name", "dot.name"} {
		send(r, 2, "/deploy "+bad)
	}
	if n := len(ops.calls(&ops.deployCalls)); n != 0 {
		t.Fatalf("unsafe names reached Cloudflare: %v", ops.calls(&ops.deployCalls))
	}
	send(r, 2, "/deploy good-name-1")
	if n := len(ops.calls(&ops.deployCalls)); n != 1 {
		t.Fatalf("a valid name was refused")
	}
}

func TestLongMessagesAreSplit(t *testing.T) {
	var mu sync.Mutex
	var texts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		_ = jsonDecode(r, &body)
		mu.Lock()
		texts = append(texts, body.Text)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer srv.Close()
	c := tgAgainst(srv.URL)
	long := strings.Repeat("خط نمونه برای آزمایش\n", 600) // ~12k chars
	if err := c.Send(context.Background(), Out{ChatID: 1, Text: long, Buttons: [][]Button{{{Text: "x", Data: "y"}}}}); err != nil {
		t.Fatal(err)
	}
	if len(texts) < 3 {
		t.Fatalf("expected the message split into several parts, got %d", len(texts))
	}
	for _, s := range texts {
		if len([]rune(s)) > 4096 {
			t.Fatalf("part of %d runes exceeds Telegram's limit", len([]rune(s)))
		}
	}
}

func TestGroupMessagesAreIgnored(t *testing.T) {
	u := tgUpdate{Message: &tgMessage{MessageID: 1, From: &tgFrom{ID: 2}, Chat: tgChat{ID: -100, Type: "supergroup"}, Text: "/cf secret-token"}}
	if _, ok := toIncoming(u); ok {
		t.Fatal("a group message (which may carry a pasted token) must not be processed")
	}
	p := tgUpdate{Message: &tgMessage{MessageID: 1, From: &tgFrom{ID: 2}, Chat: tgChat{ID: 2, Type: "private"}, Text: "/start"}}
	if _, ok := toIncoming(p); !ok {
		t.Fatal("private messages must still work")
	}
}

func TestErrTextHidesInternalTooling(t *testing.T) {
	e := &edge.Error{Op: "x", Kind: edge.KindAuth, Message: "token rejected", Remediation: "run forgectl edge deploy --json --force"}
	if got := errText(e); strings.Contains(got, "forgectl") || !strings.Contains(got, "token rejected") {
		t.Fatalf("errText = %q", got)
	}
	if got := errText(errors.New("plain")); got != "plain" {
		t.Fatalf("errText = %q", got)
	}
}

func TestBareTokenIsTakenAsCFAndScrubbed(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	tok := strings.Repeat("A", 40)
	res := send(r, 2, tok)
	if !res.DeleteIncoming {
		t.Fatal("a pasted token must be deleted from the chat")
	}
	if _, _, ok := store.Creds(2); !ok {
		t.Fatal("a pasted token should be verified and stored like /cf")
	}
	// Someone not yet approved: scrubbed, not stored.
	res = send(r, 9, tok)
	if !res.DeleteIncoming {
		t.Fatal("token from an unapproved user must still be deleted")
	}
	if _, _, ok := store.Creds(9); ok {
		t.Fatal("unapproved user's token was stored")
	}
	for _, notTok := range []string{"b125ccb0-785f-4abc-82fc-98468ca1c35d", "sub.example.com", "hello"} {
		if looksLikeCFToken(notTok) {
			t.Errorf("%q misread as a token", notTok)
		}
	}
	if !looksLikeCFToken("cfut_" + strings.Repeat("x", 48)) {
		t.Error("prefixed token not recognised")
	}
}

func TestSubLinksOfferPlainAndPatterniha(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")
	text := firstText(send(r, 2, "/sub"))
	for _, want := range []string{"/sub/?patt=0", "/sub/?patt=1", "/sub/?patt=both", "Patterniha"} {
		if !strings.Contains(text, want) {
			t.Errorf("links screen lacks %q:\n%s", want, text)
		}
	}
}

func TestFragmentPresetsByOperator(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")
	menu := r.Handle(context.Background(), Incoming{UserID: 2, ChatID: 2, IsCallback: true, CallbackData: "w:fragmenu:myedge"})
	if !strings.Contains(fmt.Sprint(menu.Outs), "w:frag:myedge:irancell") {
		t.Fatalf("preset menu lacks operators: %v", menu.Outs)
	}
	for _, row := range menu.Outs[0].Buttons {
		for _, b := range row {
			if len(b.Data) > 64 {
				t.Errorf("callback data %q exceeds Telegram's 64 bytes", b.Data)
			}
		}
	}
	res := r.Handle(context.Background(), Incoming{UserID: 2, ChatID: 2, IsCallback: true, CallbackData: "w:frag:myedge:mci"})
	f, _ := ops.config["myedge"]["fragment"].(map[string]any)
	if f == nil || f["enabled"] != true || fmt.Sprint(f["lengthMin"]) != "10" || fmt.Sprint(f["delayMax"]) != "5" {
		t.Fatalf("MCI preset not applied: %#v", f)
	}
	if !strings.Contains(firstText(res), "همراه اول") {
		t.Errorf("reply = %q", firstText(res))
	}
}

func TestStatusShowsDailyCloudflareQuota(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")

	ops.daily = 12_345
	text := firstText(send(r, 2, "/status"))
	if !strings.Contains(text, "12345") || !strings.Contains(text, "100000") || strings.Contains(text, "⚠️") {
		t.Fatalf("quota line wrong at 12%%:\n%s", text)
	}
	ops.daily = 85_000
	if text := firstText(send(r, 2, "/status")); !strings.Contains(text, "⚠️") {
		t.Fatalf("no warning at 85%%:\n%s", text)
	}
	ops.dailyErr = errors.New("token lacks analytics")
	text = firstText(send(r, 2, "/status"))
	if strings.Contains(text, "مصرف امروز") || !strings.Contains(text, "نسخه") {
		t.Fatalf("an unreadable quota must just be omitted:\n%s", text)
	}
}

func TestWorkerOpsUseTheAccountTheWorkerLivesIn(t *testing.T) {
	if got := accountOf(Deployment{AccountID: "old-acct"}, "new-acct"); got != "old-acct" {
		t.Fatalf("an old Worker was aimed at the user's new account: %q", got)
	}
	if got := accountOf(Deployment{}, "new-acct"); got != "new-acct" {
		t.Fatalf("a record without an account id should use the current one: %q", got)
	}
}
