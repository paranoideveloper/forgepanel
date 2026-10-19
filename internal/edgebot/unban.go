package edgebot

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// unban.go is the owner's "let everyone in the channel back in": every user
// who is banned (revoked/denied), suspended or still pending and IS a member of
// the gate channel becomes approved again, and anyone whose Workers were taken
// down gets them restored with their old links.

func (b *Bot) unbanMembers(ownerChat int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	_ = b.tg.Send(ctx, Out{ChatID: ownerChat, Text: b.UnbanMembers(ctx)})
}

// UnbanMembers does the work and returns the owner-facing report. With no gate
// channel configured, every blocked user counts as a member.
func (b *Bot) UnbanMembers(ctx context.Context) string {
	var (
		freed, notMember, unknown int
		restore                   []int64
	)
	for _, u := range b.store.ListUsers() {
		if b.store.IsOwner(u.ID) || u.Status == StatusApproved {
			continue
		}
		if b.gate != "" {
			st, err := b.tg.GetChatMember(ctx, b.gate, u.ID)
			switch {
			case err != nil && notAMember(err):
				notMember++
				continue
			case err != nil:
				log.Printf("edgebot: unban: membership of %d unreadable: %v", u.ID, err)
				unknown++
				continue
			case !memberAllowed(st):
				notMember++
				continue
			}
		}
		prev := u.Status
		if err := b.store.Decide(u.ID, StatusApproved); err != nil {
			log.Printf("edgebot: unban %d: %v", u.ID, err)
			continue
		}
		freed++
		if (prev == StatusRevoked || prev == StatusSuspended) && len(u.Deployments) > 0 && u.CFToken != "" {
			restore = append(restore, u.ID)
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, rolloutParallel)
	for _, id := range restore {
		wg.Add(1)
		sem <- struct{}{}
		go func(id int64) {
			defer wg.Done()
			defer func() { <-sem }()
			b.restoreUser(id)
		}(id)
	}
	wg.Wait()

	var r strings.Builder
	fmt.Fprintf(&r, "%s🔓 آزادسازی اعضای کانال تمام شد:\n", rlm)
	fmt.Fprintf(&r, "%s• آزاد شدند: %s کاربر\n", rlm, ltr(fmt.Sprint(freed)))
	fmt.Fprintf(&r, "%s• کانفیگ‌هایشان برگردانده شد: %s کاربر\n", rlm, ltr(fmt.Sprint(len(restore))))
	if notMember > 0 {
		fmt.Fprintf(&r, "%s• عضو کانال نیستند (دست نخوردند): %s\n", rlm, ltr(fmt.Sprint(notMember)))
	}
	if unknown > 0 {
		fmt.Fprintf(&r, "%s• عضویت قابل بررسی نبود (دست نخوردند): %s\n", rlm, ltr(fmt.Sprint(unknown)))
	}
	return r.String()
}
