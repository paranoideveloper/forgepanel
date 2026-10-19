package edgebot

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestUnbanMembers_FreesOnlyChannelMembersAndRestoresWorkers(t *testing.T) {
	b, store, ops, tg := gatedBot(t)
	withWorker(t, store, 21, StatusRevoked)   // banned, in channel, has a Worker
	withWorker(t, store, 22, StatusSuspended) // left then rejoined
	_ = store.Decide(23, StatusDenied)        // denied, in channel, no Worker
	withWorker(t, store, 24, StatusRevoked)   // banned, NOT in channel
	withWorker(t, store, 25, StatusApproved)  // already fine
	tg.mu.Lock()
	tg.member[24] = "left"
	tg.mu.Unlock()

	report := b.UnbanMembers(context.Background())

	for _, id := range []int64{21, 22, 23, 25} {
		if !store.IsApproved(id) {
			t.Errorf("user %d should be approved", id)
		}
	}
	if store.IsApproved(24) {
		t.Error("a non-member was unbanned")
	}
	restored := ops.calls(&ops.updateCalls)
	if fmt.Sprint(restored) != "[w21 w22]" && fmt.Sprint(restored) != "[w22 w21]" {
		t.Errorf("restored Workers = %v, want w21 and w22", restored)
	}
	if !strings.Contains(report, "3") {
		t.Errorf("report should count 3 freed users:\n%s", report)
	}
}

func TestUsersScreen_OneTapUnban(t *testing.T) {
	b, store, ops, _ := gatedBot(t)
	withWorker(t, store, 31, StatusRevoked)
	r := b.router

	screen := tap(r, 1, "m:users")
	got := fmt.Sprint(screen.Outs[0].Buttons)
	if !strings.Contains(got, "unban:31") || !strings.Contains(got, "unbanall") {
		t.Fatalf("users screen lacks unban buttons: %v", got)
	}
	checkButtons(t, "users", screen.Outs[0].Buttons)

	res := tap(r, 1, "unban:31")
	if !store.IsApproved(31) {
		t.Fatal("tap did not unban")
	}
	if res.Outs[0].ChatID != 1 || strings.Contains(fmt.Sprint(res.Outs[0].Buttons), "unban:31") {
		t.Errorf("first reply should be the refreshed list without user 31: %v", res.Outs[0])
	}
	eventually(t, "unban restores the Worker", func() bool { return len(ops.calls(&ops.updateCalls)) == 1 })

	if res := tap(r, 31, "unban:31"); store.IsOwner(31) || res.CallbackAnswer != "فقط مدیر." {
		t.Errorf("a non-owner could use unban: %q", res.CallbackAnswer)
	}
}

func TestTypedUnban(t *testing.T) {
	b, store, _, _ := gatedBot(t)
	_ = store.Decide(41, StatusDenied)
	send(b.router, 1, "/unban 41")
	if !store.IsApproved(41) {
		t.Fatal("/unban did not approve")
	}
}

func TestHealOnce_RecreatesOnly1101Workers(t *testing.T) {
	b, store, ops, tg := gatedBot(t)
	withWorker(t, store, 51, StatusApproved)
	withWorker(t, store, 52, StatusApproved)
	withWorker(t, store, 53, StatusApproved)
	_ = store.Decide(54, StatusRevoked) // not active → skipped
	withWorker(t, store, 54, StatusRevoked)
	ops.healResults = map[string]HealOutcome{"w52": HealHealed, "w53": HealFailed}

	b.healOnce(context.Background(), 0) // background pass

	probed := ops.calls(&ops.healCalls)
	for _, w := range []string{"w51", "w52", "w53"} {
		found := false
		for _, p := range probed {
			if p == w {
				found = true
			}
		}
		if !found {
			t.Errorf("active worker %s was not probed: %v", w, probed)
		}
	}
	for _, p := range probed {
		if p == "w54" {
			t.Error("a revoked user's worker was probed")
		}
	}
	// Background pass reports to the owner because something healed/failed.
	owner := tg.sentTo(1)
	if len(owner) != 1 || !strings.Contains(owner[0], "1") {
		t.Fatalf("owner summary = %v", owner)
	}
}

func TestHealOnce_QuietWhenAllHealthy(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	withWorker(t, store, 61, StatusApproved)
	b.healOnce(context.Background(), 0) // background pass, all HealOK
	if n := len(tg.sentTo(1)); n != 0 {
		t.Fatalf("a clean background pass must stay silent, sent %d", n)
	}
}

func TestHealAll_ManualAlwaysReports(t *testing.T) {
	b, store, _, tg := gatedBot(t)
	withWorker(t, store, 71, StatusApproved)
	b.healOnce(context.Background(), 1) // manual pass, ownerChat=1
	msgs := tg.sentTo(1)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "سالم") {
		t.Fatalf("manual pass should confirm all-healthy: %v", msgs)
	}
}
