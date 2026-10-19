package edgebot

import (
	"context"
	"strings"
	"testing"
)

// Each user sets their own panel password through the bot; the worker refuses
// an anonymous first-run claim, so this is how a bot user gets panel access.
func TestPanelPasswordFlow(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")

	tap := r.Handle(context.Background(), Incoming{UserID: 2, ChatID: 2, IsCallback: true, CallbackID: "c", CallbackData: "w:pw:myedge"})
	if !strings.Contains(firstText(tap), "رمز") {
		t.Fatalf("prompt: %q", firstText(tap))
	}

	short := send(r, 2, "short")
	if !short.DeleteIncoming || !strings.Contains(firstText(short), "۱۰") {
		t.Fatalf("a short password must be scrubbed and rejected: %+v", short)
	}
	if len(ops.calls(&ops.passwordCalls)) != 0 {
		t.Fatal("short password reached the worker")
	}

	// The prompt stays armed after a rejection.
	ok := send(r, 2, "my-own-panel-password-1")
	if !ok.DeleteIncoming {
		t.Error("the message carrying the password must be deleted from the chat")
	}
	if got := ops.calls(&ops.passwordCalls); len(got) != 1 || got[0] != "myedge" {
		t.Fatalf("password not set on the worker: %v", got)
	}
	if !strings.Contains(firstText(ok), "/panel") {
		t.Errorf("reply should carry the panel link: %q", firstText(ok))
	}
	if strings.Contains(firstText(ok), "my-own-panel-password-1") {
		t.Error("the password must never be echoed back")
	}
}
