package edgebot

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func tap(r *Router, user int64, data string) Result {
	return r.Handle(context.Background(), Incoming{UserID: user, ChatID: user, IsCallback: true, CallbackID: "c", CallbackData: data})
}

func uxHarness(t *testing.T) (*Router, *fakeOps) {
	t.Helper()
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")
	return r, ops
}

// Every button the bot can draw must be valid for Telegram: callback data at
// most 64 bytes, and URL/copy buttons never empty.
func checkButtons(t *testing.T, where string, rows [][]Button) {
	t.Helper()
	for _, row := range rows {
		for _, b := range row {
			switch {
			case b.URL != "":
				if !strings.HasPrefix(b.URL, "https://") {
					t.Errorf("%s: %q has a non-https URL %q", where, b.Text, b.URL)
				}
			case b.Copy != "":
			case b.Data == "":
				t.Errorf("%s: %q has no action", where, b.Text)
			case len(b.Data) > 64:
				t.Errorf("%s: %q callback data is %d bytes", where, b.Text, len(b.Data))
			}
		}
	}
}

func TestUX_HomeOffersAppsAndTroubleshooting(t *testing.T) {
	r, _ := uxHarness(t)
	res := tap(r, 2, "home")
	got := fmt.Sprint(res.Outs[0].Buttons)
	for _, want := range []string{"m:apps", "m:faq", "m:deploy", "m:list"} {
		if !strings.Contains(got, want) {
			t.Errorf("home lacks %s", want)
		}
	}
	checkButtons(t, "home", res.Outs[0].Buttons)
	for _, data := range []string{"m:apps", "m:faq"} {
		res := tap(r, 2, data)
		if len(res.Outs) != 1 || res.Outs[0].Text == "" {
			t.Fatalf("%s rendered nothing", data)
		}
		checkButtons(t, data, res.Outs[0].Buttons)
	}
}

func TestUX_WorkerMenuAndSubScreensAreValid(t *testing.T) {
	r, _ := uxHarness(t)
	menu := tap(r, 2, "w:menu:myedge")
	checkButtons(t, "worker menu", menu.Outs[0].Buttons)
	if !strings.Contains(fmt.Sprint(menu.Outs[0].Buttons), "w:iranmenu:myedge") {
		t.Error("worker menu lacks Iran mode")
	}
	links := tap(r, 2, "w:sub:myedge")
	checkButtons(t, "links", links.Outs[0].Buttons)
	var copies []string
	for _, row := range links.Outs[0].Buttons {
		for _, b := range row {
			if b.Copy != "" {
				copies = append(copies, b.Copy)
			}
		}
	}
	if len(copies) != 3 || !strings.HasSuffix(copies[0], "/sub/?patt=0") || !strings.HasSuffix(copies[1], "/sub/?patt=1") {
		t.Fatalf("links screen copy buttons = %v", copies)
	}
	checkButtons(t, "iran menu", tap(r, 2, "w:iranmenu:myedge").Outs[0].Buttons)
}

func TestUX_IranModeAppliesOperatorFragmentAndBothSubs(t *testing.T) {
	r, ops := uxHarness(t)
	res := tap(r, 2, "w:iran:myedge:irancell")
	cfg := ops.config["myedge"]
	f, _ := cfg["fragment"].(map[string]any)
	if f == nil || f["enabled"] != true || fmt.Sprint(f["lengthMin"]) != "100" || fmt.Sprint(f["delayMax"]) != "10" {
		t.Fatalf("Irancell fragment not applied: %#v", f)
	}
	if cfg["subPattern"] != "both" {
		t.Errorf("subPattern = %v, want both", cfg["subPattern"])
	}
	if !strings.Contains(firstText(res), "ایرانسل") {
		t.Errorf("reply = %q", firstText(res))
	}
	checkButtons(t, "iran result", res.Outs[0].Buttons)
}

func TestUX_BrokenWorkerStatusOffersRepair(t *testing.T) {
	r, ops := uxHarness(t)
	ops.statusErr = errors.New("the Worker threw an exception (Cloudflare error 1101)")
	res := tap(r, 2, "w:status:myedge")
	if !strings.Contains(fmt.Sprint(res.Outs[0].Buttons), "w:update:myedge") {
		t.Fatalf("no repair button on a broken Worker: %v", res.Outs)
	}
}

func TestUX_ButtonStylesAreOnlyTelegramsThree(t *testing.T) {
	r, _ := uxHarness(t)
	for _, data := range []string{"home", "w:menu:myedge", "w:sub:myedge", "w:del:myedge"} {
		for _, row := range tap(r, 2, data).Outs[0].Buttons {
			for _, b := range row {
				switch b.Style {
				case "", "success", "danger", "primary":
				default:
					t.Errorf("%s: %q has style %q, which Telegram rejects", data, b.Text, b.Style)
				}
			}
		}
	}
	kb := inlineKeyboard([][]Button{{{Text: "x", Data: "d", Style: "danger"}, {Text: "y", Data: "e"}}})
	row := kb["inline_keyboard"].([][]map[string]any)[0]
	if row[0]["style"] != "danger" || row[1]["style"] != nil {
		t.Errorf("style rendering = %v", row)
	}
}
