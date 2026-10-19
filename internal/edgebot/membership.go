package edgebot

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// membership.go gates the bot on membership of a Telegram channel: only people
// in the channel may use it, and leaving cuts them off (and takes their Workers
// down — see bot.go). The channel is set via FORGEEDGE_GATE_CHANNEL; empty
// disables the gate and the bot falls back to its request/approve flow.

// memberAllowed reports whether a getChatMember status grants access. "left" and
// "kicked" are the only statuses that deny; everything else (including the
// group-only "restricted", already folded to "left" when not a member) is in.
func memberAllowed(status string) bool {
	switch status {
	case "creator", "administrator", "member", "restricted":
		return true
	default:
		return false
	}
}

// definitelyOut reports a status that means the user has genuinely left or been
// removed — as opposed to an API/permission error, which returns no status at
// all. Only a definite "out" may tear a user's Workers down; a transient error
// must never do so.
func definitelyOut(status string) bool {
	return status == "left" || status == "kicked"
}

// cannotReadMembership reports whether an error means the bot itself cannot read
// the channel's membership at all — it was never made an admin, lost admin, or
// the channel is gone. That is a system misconfiguration, not a verdict on the
// user, so the caller FAILS OPEN (lets people through) rather than lock everyone
// out. Every OTHER error is about the specific user (e.g. unknown participant)
// and means "not a member" for access purposes — deny, but never take down.
func cannotReadMembership(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, sig := range []string{
		"member list is inaccessible",
		"not enough rights",
		"chat admin required",
		"chat_admin_required",
		"chat not found",
		"bot is not a member",
		"forbidden",
	} {
		if strings.Contains(s, sig) {
			return true
		}
	}
	return false
}

// notAMember reports an answer that definitively says the user is not in the
// channel — Telegram's 400 for an unknown participant. Anything else that is
// not a misconfiguration (timeouts, 5xx, 429 flood control) is TRANSIENT and
// says nothing about the user, so it must never lock an approved member out.
func notAMember(err error) bool {
	var api *tgAPIError
	if !errors.As(err, &api) || api.Code != 400 {
		return false
	}
	d := strings.ToLower(api.Description)
	return strings.Contains(d, "user not found") ||
		strings.Contains(d, "participant_id_invalid") ||
		strings.Contains(d, "member not found")
}

// memberCache memoises membership answers for a short TTL so the bot does not
// call getChatMember on every single message. It only caches a positive answer;
// a miss or an error always re-checks, so a user who just left is not served
// from a stale "in" for long.
type memberCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	in       map[int64]time.Time // id -> expiry of a known-good membership
	notified map[int64]time.Time // id -> when we last sent them a gate notice
}

func newMemberCache(ttl time.Duration) *memberCache {
	return &memberCache{ttl: ttl, in: map[int64]time.Time{}, notified: map[int64]time.Time{}}
}

// shouldNotify rate-limits gate notices (join prompt, revoked, left) to one per
// window per user, so someone who keeps messaging is not answered every time —
// and cannot drive the bot into Telegram's flood control.
func (c *memberCache) shouldNotify(id int64, window time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.notified[id]; ok && time.Since(last) < window {
		return false
	}
	c.notified[id] = time.Now()
	return true
}

// fresh reports whether id was confirmed a member within the TTL.
func (c *memberCache) fresh(id int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.in[id]
	return ok && time.Now().Before(exp)
}

// remember records id as a confirmed member for the TTL.
func (c *memberCache) remember(id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.in[id] = time.Now().Add(c.ttl)
}

// forget drops any cached membership for id (used the moment they are denied).
func (c *memberCache) forget(id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.in, id)
}
