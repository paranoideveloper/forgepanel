package edgebot

import (
	"testing"
	"time"
)

func TestMemberAllowed(t *testing.T) {
	in := []string{"creator", "administrator", "member", "restricted"}
	out := []string{"left", "kicked", "", "banned"}
	for _, s := range in {
		if !memberAllowed(s) {
			t.Errorf("memberAllowed(%q) = false, want true", s)
		}
	}
	for _, s := range out {
		if memberAllowed(s) {
			t.Errorf("memberAllowed(%q) = true, want false", s)
		}
	}
}

func TestDefinitelyOut(t *testing.T) {
	if !definitelyOut("left") || !definitelyOut("kicked") {
		t.Fatal("left/kicked must be definitely out")
	}
	// A blank status (the shape of an API/permission error) is NOT definitely
	// out — it must never trigger a takedown.
	for _, s := range []string{"", "member", "administrator"} {
		if definitelyOut(s) {
			t.Errorf("definitelyOut(%q) = true, want false", s)
		}
	}
}

func TestMemberCache(t *testing.T) {
	c := newMemberCache(50 * time.Millisecond)
	if c.fresh(7) {
		t.Fatal("empty cache should not be fresh")
	}
	c.remember(7)
	if !c.fresh(7) {
		t.Fatal("just-remembered id should be fresh")
	}
	c.forget(7)
	if c.fresh(7) {
		t.Fatal("forgotten id should not be fresh")
	}
	c.remember(9)
	time.Sleep(70 * time.Millisecond)
	if c.fresh(9) {
		t.Fatal("expired entry should not be fresh")
	}
}

func TestCannotReadMembership(t *testing.T) {
	// bot-level failures → fail open
	for _, s := range []string{
		"getChatMember: Bad Request: member list is inaccessible",
		"getChatMember: Bad Request: not enough rights",
		"getChatMember: Forbidden: bot is not a member of the channel chat",
		"getChatMember: Bad Request: chat not found",
	} {
		if !cannotReadMembership(errorString(s)) {
			t.Errorf("cannotReadMembership(%q) = false, want true", s)
		}
	}
	// user-specific failures → deny (NOT fail-open)
	for _, s := range []string{
		"getChatMember: Bad Request: PARTICIPANT_ID_INVALID",
		"getChatMember: Bad Request: user not found",
		"some network timeout",
	} {
		if cannotReadMembership(errorString(s)) {
			t.Errorf("cannotReadMembership(%q) = true, want false", s)
		}
	}
	if cannotReadMembership(nil) {
		t.Error("nil error must be false")
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
