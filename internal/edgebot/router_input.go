package edgebot

import (
	"context"
	"strings"
)

// router_input.go turns free-form settings into a button-only flow: a tapped
// button records what it wants (setPending), the user sends just the value, and
// this consumes it — no slash command is ever shown to the user.

// handlePendingInput applies a plain message as the value a button asked for.
// want is "cf" or "kind:worker"; value is the user's message.
func (r *Router) handlePendingInput(ctx context.Context, in Incoming, want, value string) Result {
	value = strings.TrimSpace(value)
	kind, worker := want, ""
	if i := strings.IndexByte(want, ':'); i >= 0 {
		kind, worker = want[:i], want[i+1:]
	}

	// The Cloudflare token flow verifies, stores and scrubs the message itself.
	if kind == "cf" {
		return r.handleCF(ctx, in, []string{value})
	}
	// The owner's broadcast text: previewed, never sent from here.
	if kind == "broadcast" {
		return r.broadcastPreview(in, value)
	}

	// Everything else targets a specific worker that must still exist.
	if _, ok := r.store.Deployment(in.UserID, worker); !ok {
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: rlm + "این کانفیگ دیگه وجود نداره.", Buttons: homeButton()}}}
	}

	// Renaming is local (a display label), no Cloudflare call.
	if kind == "label" {
		label := value
		if len(label) > 40 {
			label = label[:40]
		}
		_ = r.store.UpdateDeployment(in.UserID, worker, func(dd *Deployment) { dd.Label = label })
		return Result{Outs: []Out{{ChatID: in.ChatID,
			Text:    rlm + "✏️ اسم به «" + ltr(label) + "» تغییر کرد.",
			Buttons: [][]Button{r.backToWorker(in.UserID, worker)}}}}
	}

	// The panel password: always scrub the message (it carries the secret),
	// never echo it, and keep the prompt armed after a rejection.
	if kind == "panelpw" {
		return r.handlePanelPassword(ctx, in, worker, value)
	}

	fields := strings.Fields(value)

	var res Result
	switch kind {
	case "domain":
		res = r.handleDomain(ctx, in, []string{worker, value})
	case "addip":
		res = r.handleConfigCommand(ctx, in, "addip", append([]string{worker}, fields...))
	case "ports":
		res = r.handleConfigCommand(ctx, in, "ports", append([]string{worker}, fields...))
	case "sni":
		res = r.handleConfigCommand(ctx, in, "sni", []string{worker, value})
	case "cdnhost":
		res = r.handleConfigCommand(ctx, in, "cdnhost", []string{worker, value})
	case "proxyip":
		res = r.handleConfigCommand(ctx, in, "proxyip", append([]string{worker}, fields...))
	case "nat64":
		res = r.handleConfigCommand(ctx, in, "nat64", append([]string{worker}, fields...))
	case "chain":
		res = r.handleConfigCommand(ctx, in, "chain", []string{worker, value})
	case "backend":
		res = r.handleConfigCommand(ctx, in, "backend", append([]string{worker}, fields...))
	case "extsub":
		res = r.handleConfigCommand(ctx, in, "extsub", []string{worker, "add", value})
	default:
		return Result{Outs: []Out{{ChatID: in.ChatID, Text: rlm + "متوجه نشدم. از منو دوباره انتخاب کن.", Buttons: homeButton()}}}
	}

	// Give every applied value a way back to the worker menu.
	for i := range res.Outs {
		if len(res.Outs[i].Buttons) == 0 {
			res.Outs[i].Buttons = [][]Button{r.backToWorker(in.UserID, worker)}
		}
	}
	return res
}

func (r *Router) handlePanelPassword(ctx context.Context, in Incoming, worker, password string) Result {
	back := [][]Button{r.backToWorker(in.UserID, worker)}
	if len([]rune(password)) < 10 {
		r.setPending(in.UserID, "panelpw:"+worker)
		return Result{DeleteIncoming: true, Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "⚠️ رمز باید حداقل ۱۰ حرف باشد. دوباره بفرست.", Buttons: back}}}
	}
	d, _ := r.store.Deployment(in.UserID, worker)
	if err := r.ops.SetPanelPassword(ctx, d, password); err != nil {
		return Result{DeleteIncoming: true, Outs: []Out{{ChatID: in.ChatID,
			Text: rlm + "رمز ثبت نشد:\n" + errText(err), Buttons: back}}}
	}
	return Result{DeleteIncoming: true, Outs: []Out{{ChatID: in.ChatID,
		Text:    rlm + "✅ رمز پنل ثبت شد و همه‌ی ورودهای قبلی بسته شدند.\n\n" + rlm + "🖥 پنل:\n" + d.PanelURL(),
		Buttons: back}}}
}
