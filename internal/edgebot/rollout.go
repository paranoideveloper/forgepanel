package edgebot

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// rollout.go is the owner's "update every Worker" action: it re-uploads the
// current bundle to every active user's Workers and re-applies the operator's
// seeding (exit pool, shared identity), a few at a time, then reports back.
// Revoked and suspended users are skipped — their Workers are deliberately down.

const rolloutParallel = 3

type rolloutJob struct {
	user int64
	tok  string
	acct string
	d    Deployment
}

func (b *Bot) rolloutAll(ownerChat int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	_ = b.tg.Send(ctx, Out{ChatID: ownerChat, Text: Rollout(ctx, b.store, b.ops)})
}

// Rollout re-uploads the current bundle to every active user's Workers and
// re-applies the operator's seeding, rolloutParallel at a time, returning the
// owner-facing report. It only reads the store, so it is also safe to run as a
// one-shot command beside the live bot ("forgeedge-bot rollout").
func Rollout(ctx context.Context, store *Store, ops Ops) string {
	var jobs []rolloutJob
	for _, u := range store.ListUsers() {
		if u.Status != StatusApproved && !store.IsOwner(u.ID) {
			continue
		}
		if u.CFToken == "" {
			continue
		}
		for _, d := range u.Deployments {
			jobs = append(jobs, rolloutJob{user: u.ID, tok: u.CFToken, acct: u.CFAccount, d: d})
		}
	}

	var (
		mu       sync.Mutex
		ok       int
		changed  []int64
		failures []string
		wg       sync.WaitGroup
		sem      = make(chan struct{}, rolloutParallel)
	)
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j rolloutJob) {
			defer wg.Done()
			defer func() { <-sem }()
			err := ops.Update(ctx, j.tok, j.acct, j.d)
			var idChanged bool
			if err == nil {
				idChanged, err = ops.SeedDefaults(ctx, j.d)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures = append(failures, fmt.Sprintf("%s: %s", j.d.Name, errText(err)))
				log.Printf("edgebot: rollout %s (user %d): %v", j.d.Name, j.user, err)
				return
			}
			ok++
			if idChanged {
				changed = append(changed, j.user)
			}
		}(j)
	}
	wg.Wait()

	var b2 strings.Builder
	fmt.Fprintf(&b2, "%s🔄 بروزرسانی همه تمام شد: %s موفق\n", rlm, ltr(fmt.Sprintf("%d/%d", ok, len(jobs))))
	if len(changed) > 0 {
		fmt.Fprintf(&b2, "%s• شناسه‌ی اتصال %s کانفیگ عوض شد (کاربرانشان باید یک‌بار اشتراک را دوباره وارد کنند).\n", rlm, ltr(fmt.Sprint(len(changed))))
	}
	if len(failures) > 0 {
		fmt.Fprintf(&b2, "%s• ناموفق (%s):\n", rlm, ltr(fmt.Sprint(len(failures))))
		for i, f := range failures {
			if i == 15 {
				fmt.Fprintf(&b2, "%s…\n", rlm)
				break
			}
			fmt.Fprintf(&b2, "  %s\n", ltr(f))
		}
	}
	return b2.String()
}
