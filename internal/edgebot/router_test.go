package edgebot

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/forgepanel/forgepanel/internal/edge"
)

// fakeOps is an in-memory Ops so the router can be tested with no network.
type fakeOps struct {
	deployed        map[string]Deployment
	config          map[string]map[string]any // per worker name
	deployErr       error
	deployRecreated bool
	daily           int64
	statusErr       error
	healResults     map[string]HealOutcome // per worker name; default HealOK
	healCalls       []string
	dailyErr        error
	verifyErr       error
	warpCount       int
	// managed mirrors liveOps.BackendManaged: an operator exit pool is configured.
	managed bool
	// seedChanged is what SeedDefaults reports as an identity change.
	seedChanged bool
	// statusBackend is the BackendMode the fake Worker status reports.
	statusBackend string
	// statusEntered/statusBlock, when set, make Status signal entry and then wait
	// — a stand-in for a slow Cloudflare round-trip.
	statusEntered chan struct{}
	statusBlock   chan struct{}

	mu            sync.Mutex
	updateCalls   []string
	deployCalls   []string
	destroyCalls  []string
	seedCalls     []string
	passwordCalls []string
}

func (f *fakeOps) record(list *[]string, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*list = append(*list, name)
}

func (f *fakeOps) calls(list *[]string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), (*list)...)
}

func newFakeOps() *fakeOps {
	return &fakeOps{deployed: map[string]Deployment{}, config: map[string]map[string]any{}}
}

func (f *fakeOps) VerifyCreds(_ context.Context, _, account string) (string, error) {
	if f.verifyErr != nil {
		return "", f.verifyErr
	}
	if account == "" {
		account = "acct-auto"
	}
	return account, nil
}

func (f *fakeOps) Deploy(_ context.Context, _, account, name, domain string) (Deployment, error) {
	f.record(&f.deployCalls, name)
	if f.deployErr != nil {
		return Deployment{}, f.deployErr
	}
	if name == "" {
		name = "forgeedge-abc123"
	}
	d := Deployment{
		Name: name, Origin: "https://" + name + ".workers.dev", SecurePath: "securepath23456789abcd",
		FeedPushToken: "push-" + name, AccountID: account, Domain: domain,
		Recreated: f.deployRecreated,
	}
	f.deployed[name] = d
	f.config[name] = map[string]any{
		"version": float64(1), "protocols": []any{"vless"}, "ports": []any{float64(443)},
		"cleanIPs": []any{}, "customCdnSni": "", "customCdnAddrs": []any{},
		"fragment": map[string]any{"enabled": false, "lengthMin": float64(1), "lengthMax": float64(2), "delayMin": float64(1), "delayMax": float64(2)},
		"backend":  map[string]any{"enabled": false, "url": ""},
	}
	return d, nil
}

func (f *fakeOps) Update(_ context.Context, _, _ string, d Deployment) error {
	f.record(&f.updateCalls, d.Name)
	return nil
}
func (f *fakeOps) Destroy(_ context.Context, _, _ string, d Deployment, _ bool) error {
	f.record(&f.destroyCalls, d.Name)
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.deployed, d.Name)
	return nil
}
func (f *fakeOps) AttachDomain(_ context.Context, _, _ string, _ Deployment, _ string) error {
	return nil
}
func (f *fakeOps) Status(_ context.Context, d Deployment) (*edge.WorkerStatus, error) {
	if f.statusEntered != nil {
		f.statusEntered <- struct{}{}
	}
	if f.statusBlock != nil {
		<-f.statusBlock
	}
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	mode := f.statusBackend
	if mode == "" {
		mode = "off"
	}
	st := &edge.WorkerStatus{Version: "1.19.1", Users: 3, BackendMode: mode}
	st.CleanIPs.Count = 5
	return st, nil
}
func (f *fakeOps) GetConfig(_ context.Context, d Deployment) (map[string]any, error) {
	c := f.config[d.Name]
	// return a shallow copy so the router's edits don't mutate our master
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	return out, nil
}
func (f *fakeOps) PutConfig(_ context.Context, d Deployment, cfg map[string]any) (map[string]any, error) {
	// mimic the worker's validation: reject an SNI that isn't a plausible host.
	if sni, _ := cfg["customCdnSni"].(string); strings.Contains(sni, " ") || sni == "bad" {
		return nil, &edge.Error{Op: "edge-config-put", Kind: edge.KindValidation, Message: "customCdnSni is not a hostname"}
	}
	f.config[d.Name] = cfg
	return cfg, nil
}
func (f *fakeOps) RefreshCleanIPs(_ context.Context, _ Deployment) (*edge.CleanIPStore, error) {
	return &edge.CleanIPStore{Entries: []string{"1.1.1.1", "104.16.0.1"}}, nil
}
func (f *fakeOps) ProbeCleanIP(_ context.Context, _ Deployment, target string) (*edge.CleanIPProbe, error) {
	ms := 42
	return &edge.CleanIPProbe{Target: target, SuccessRate: "3/3", AvgLatencyMs: &ms}, nil
}
func (f *fakeOps) RefreshExternal(_ context.Context, _ Deployment) (int, error) { return 7, nil }
func (f *fakeOps) RotatePath(_ context.Context, _ Deployment) (string, error) {
	return "freshpath23456789abcd", nil
}
func (f *fakeOps) SeedDefaults(_ context.Context, d Deployment) (bool, error) {
	f.record(&f.seedCalls, d.Name)
	return f.seedChanged, nil
}
func (f *fakeOps) BackendManaged() bool { return f.managed }
func (f *fakeOps) Restore(_ context.Context, _, _ string, d Deployment) error {
	f.record(&f.updateCalls, d.Name)
	return nil
}
func (f *fakeOps) Heal(_ context.Context, _, _ string, d Deployment) (HealOutcome, error) {
	f.record(&f.healCalls, d.Name)
	if f.healResults != nil {
		if out, ok := f.healResults[d.Name]; ok {
			return out, nil
		}
	}
	return HealOK, nil
}

func (f *fakeOps) DailyRequests(context.Context, string, string) (int64, error) {
	if f.dailyErr != nil {
		return 0, f.dailyErr
	}
	return f.daily, nil
}

func (f *fakeOps) SetPanelPassword(_ context.Context, d Deployment, _ string) error {
	f.record(&f.passwordCalls, d.Name)
	return nil
}
func (f *fakeOps) Warp(_ context.Context, _ Deployment) (int, error) { return f.warpCount, nil }
func (f *fakeOps) WarpConf(_ context.Context, _ Deployment) (string, string, error) {
	return "[Interface]\nplain", "[Interface]\npro", nil
}

// harness builds a router with a fresh store and fake ops.
func harness(t *testing.T, owner int64) (*Router, *Store, *fakeOps) {
	t.Helper()
	store, err := Open(t.TempDir(), owner)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ops := newFakeOps()
	return NewRouter(store, ops), store, ops
}

// send routes one text message from a user and returns the result.
func send(r *Router, userID int64, text string) Result {
	return r.Handle(context.Background(), Incoming{
		UserID: userID, ChatID: userID, Username: "u", Text: text, MessageID: 100,
	})
}

// firstText returns the text of the first outbound message.
func firstText(res Result) string {
	if len(res.Outs) == 0 {
		return ""
	}
	return res.Outs[0].Text
}

func hasOutTo(res Result, chatID int64) *Out {
	for i := range res.Outs {
		if res.Outs[i].ChatID == chatID {
			return &res.Outs[i]
		}
	}
	return nil
}

func TestRouter_AccessRequestAndApproval(t *testing.T) {
	const owner, stranger = int64(1), int64(2)
	r, store, _ := harness(t, owner)

	// A stranger's first message becomes a request; the owner is notified with buttons.
	res := send(r, stranger, "/start")
	if hasOutTo(res, stranger) == nil {
		t.Fatal("stranger should get a 'request sent' reply")
	}
	ownerMsg := hasOutTo(res, owner)
	if ownerMsg == nil || len(ownerMsg.Buttons) == 0 {
		t.Fatal("owner should get a notification with approve/deny buttons")
	}
	if store.IsApproved(stranger) {
		t.Fatal("stranger must not be approved yet")
	}

	// Stranger still can't run commands.
	if !strings.Contains(firstText(send(r, stranger, "/deploy")), "منتظر") {
		t.Fatal("pending user should be told they're waiting")
	}

	// Owner taps Approve.
	cb := r.Handle(context.Background(), Incoming{
		UserID: owner, ChatID: owner, IsCallback: true, CallbackID: "c1",
		CallbackData: "approve:2",
	})
	if !store.IsApproved(stranger) {
		t.Fatalf("approve callback did not approve: %+v", cb)
	}
	if hasOutTo(cb, stranger) == nil {
		t.Fatal("approved user should be notified")
	}

	// A non-owner cannot approve anyone.
	deny := r.Handle(context.Background(), Incoming{
		UserID: stranger, ChatID: stranger, IsCallback: true, CallbackID: "c2",
		CallbackData: "approve:999",
	})
	if !strings.Contains(deny.CallbackAnswer, "مدیر") {
		t.Fatalf("non-owner approve should be refused, got %q", deny.CallbackAnswer)
	}
}

func tapButton(r *Router, userID int64, data string) Result {
	return r.Handle(context.Background(), Incoming{
		UserID: userID, ChatID: userID, IsCallback: true, CallbackID: "cb", CallbackData: data,
	})
}

func TestRouter_MenuNavigation(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)

	// /start shows a home screen WITH buttons.
	res := send(r, 2, "/start")
	if len(res.Outs) == 0 || len(res.Outs[0].Buttons) == 0 {
		t.Fatalf("/start should render buttons: %+v", res)
	}

	// Tapping "Connect Cloudflare" explains how to get a token.
	if !strings.Contains(firstText(tapButton(r, 2, "m:cf")), "Create Token") {
		t.Fatal("m:cf should show the token how-to")
	}

	// Tapping Deploy without creds nudges to connect first (no crash).
	dep := tapButton(r, 2, "m:deploy")
	if !strings.Contains(firstText(dep), "وصل کن") {
		t.Fatalf("m:deploy without creds: %q", firstText(dep))
	}

	// A non-approved user's taps are refused.
	if ans := tapButton(r, 999, "m:list").CallbackAnswer; !strings.Contains(ans, "دسترسی نداری") {
		t.Fatalf("unapproved tap should be refused, got %q", ans)
	}
}

func TestRouter_CredentialsScrubbed(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)

	res := send(r, 2, "/cf my-secret-token acct-9")
	if !res.DeleteIncoming {
		t.Fatal("/cf must delete the incoming credential message")
	}
	tok, acct, ok := store.Creds(2)
	if !ok || tok != "my-secret-token" || acct != "acct-9" {
		t.Fatalf("creds not stored: %q %q %v", tok, acct, ok)
	}
}

func TestRouter_DeployAndConfigEditor(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")

	// Deploy with an explicit name.
	res := send(r, 2, "/deploy myedge")
	if !strings.Contains(firstText(res), "ساخته") || !strings.Contains(firstText(res), "myedge") {
		t.Fatalf("deploy reply: %q", firstText(res))
	}
	if _, ok := store.Deployment(2, "myedge"); !ok {
		t.Fatal("deployment not recorded")
	}

	// Add a clean IP (name omitted → the single worker is assumed).
	res = send(r, 2, "/addip 188.114.96.3")
	if !strings.Contains(firstText(res), "آی‌پی تمیز اضافه شد") {
		t.Fatalf("addip reply: %q", firstText(res))
	}
	if got := asStringSlice(ops.config["myedge"]["cleanIPs"]); len(got) != 1 || got[0] != "188.114.96.3" {
		t.Fatalf("cleanIPs after add: %v", ops.config["myedge"]["cleanIPs"])
	}

	// A bad SNI is rejected by the (fake) worker and relayed verbatim.
	res = send(r, 2, "/sni bad")
	if !strings.Contains(firstText(res), "customCdnSni") {
		t.Fatalf("expected relayed validation error, got %q", firstText(res))
	}

	// A good SNI sticks.
	res = send(r, 2, "/sni www.digikala.com")
	if !strings.Contains(firstText(res), "www.digikala.com") {
		t.Fatalf("sni set reply: %q", firstText(res))
	}

	// A non-Cloudflare port is rejected before it ever reaches the worker.
	res = send(r, 2, "/ports 12345")
	if !strings.Contains(firstText(res), "not a Cloudflare-reachable port") {
		t.Fatalf("ports validation: %q", firstText(res))
	}

	// Fragment on with ranges.
	res = send(r, 2, "/fragment on 10-100 5-15")
	if !strings.Contains(firstText(res), "fragmentation on") {
		t.Fatalf("fragment reply: %q", firstText(res))
	}
	frag, _ := ops.config["myedge"]["fragment"].(map[string]any)
	if frag["enabled"] != true || frag["lengthMax"] != 100 {
		t.Fatalf("fragment not applied: %v", frag)
	}
}

func TestRouter_PerUserIsolationInRouter(t *testing.T) {
	r, store, _ := harness(t, 1)
	for _, id := range []int64{2, 3} {
		_ = store.Decide(id, StatusApproved)
		_ = store.SetCreds(id, "tok", "acct")
	}
	_ = send(r, 2, "/deploy alpha")
	_ = send(r, 3, "/deploy beta")

	// User 3 cannot target user 2's worker by name.
	res := send(r, 3, "/status alpha")
	// mustDeployment falls back to user 3's single worker "beta" since "alpha"
	// isn't theirs — the status is for beta, never alpha.
	if strings.Contains(firstText(res), "alpha") {
		t.Fatalf("user 3 must not see alpha: %q", firstText(res))
	}
}

func TestRouter_RequiresCredsBeforeDeploy(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	res := send(r, 2, "/deploy")
	if !strings.Contains(firstText(res), "وصل کن") {
		t.Fatalf("expected a creds prompt, got %q", firstText(res))
	}
}

func TestRouter_DestroyConfirmFlow(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	_ = send(r, 2, "/deploy gamma")

	ask := send(r, 2, "/destroy gamma")
	btn := hasOutTo(ask, 2)
	if btn == nil || len(btn.Buttons) == 0 || btn.Buttons[0][0].Data != "destroy:gamma" {
		t.Fatalf("destroy should ask for confirmation with a button: %+v", ask)
	}

	// Tap confirm.
	res := r.Handle(context.Background(), Incoming{
		UserID: 2, ChatID: 2, IsCallback: true, CallbackID: "c", CallbackData: "destroy:gamma",
	})
	if _, ok := ops.deployed["gamma"]; ok {
		t.Fatal("confirm did not destroy the worker")
	}
	if _, ok := store.Deployment(2, "gamma"); ok {
		t.Fatal("deployment not removed from store")
	}
	if !strings.Contains(res.CallbackAnswer, "حذف شد") {
		t.Fatalf("callback answer: %q", res.CallbackAnswer)
	}
}

// --- post-deploy verification surfaced to the user --------------------------

func TestDeployReplyDoesNotHandOutLinksForAWorkerThatIsNotServing(t *testing.T) {
	// The exact thing that happened on a real account: the upload succeeded, the
	// bot said "your edge is live" and printed a panel URL and a subscription
	// URL, and every one of them returned Cloudflare error 1101. The person had
	// no way to tell that from a Worker still propagating.
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	ops.deployErr = &edge.ErrWorkerUnhealthy{
		Name:   "w",
		Health: edge.Health{Detail: "the Worker threw an exception on every request (Cloudflare error 1101)"},
	}

	text := firstText(send(r, 2, "/deploy myedge"))

	// The behaviour that CHANGED is upstream: edge.Deploy now returns an error
	// for a Worker that uploaded but does not serve, where it used to return
	// success. The bot's job is to recognise that specific failure and say
	// something useful about it — a generic "Deploy failed" would leave someone
	// retrying the same stuck name forever.
	if !strings.Contains(text, "سرویس نمی") {
		t.Fatalf("the 1101 case was not distinguished from any other failure:\n%s", text)
	}
	if !strings.Contains(text, "دوباره") {
		t.Errorf("the reply gives no way forward:\n%s", text)
	}
	if !strings.Contains(text, "1101") {
		t.Errorf("the reply does not say what went wrong:\n%s", text)
	}

	// Regression guard, not new behaviour: the error path already withheld the
	// links, and it must keep doing so.
	if strings.Contains(text, "is live") {
		t.Fatalf("the bot still claimed the edge is live:\n%s", text)
	}
	for _, leak := range []string{"/panel", "/sub/"} {
		if strings.Contains(text, leak) {
			t.Fatalf("the bot handed out a %s link for a Worker that does not serve:\n%s", leak, text)
		}
	}
	if _, ok := store.Deployment(2, "myedge"); ok {
		t.Error("a Worker that does not serve was recorded as one of the user's deployments")
	}
}

func TestDeployReplySaysWhenTheWorkerHadToBeRecreated(t *testing.T) {
	// Reporting a second attempt as a clean first-time success hides the one
	// detail an operator would want if it starts happening repeatedly.
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	ops.deployRecreated = true

	text := firstText(send(r, 2, "/deploy myedge"))
	if !strings.Contains(text, "دوباره ساخت") {
		t.Fatalf("a deploy that needed a recreate was reported as a clean success:\n%s", text)
	}
	if !strings.Contains(text, "تغییری نکرده") {
		t.Errorf("the reply does not reassure that the identity survived:\n%s", text)
	}
	if !strings.Contains(text, "/sub/") {
		t.Errorf("a recovered deploy withheld its links:\n%s", text)
	}
}

// The bot is button-only: a settings button that needs a value must PROMPT and
// then consume the user's next plain message — no slash command in sight.
func TestRouter_ButtonInputFlow_Domain(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	_ = send(r, 2, "/deploy edge1")

	// Tap the domain button: prompts, and arms pending input.
	dep := tapButton(r, 2, "w:domain:edge1")
	if !strings.Contains(firstText(dep), "دامنه") {
		t.Fatalf("domain button should prompt for a hostname: %q", firstText(dep))
	}
	if _, ok := r.pending[2]; !ok {
		t.Fatal("tapping domain should arm pending input")
	}

	// A plain hostname (no command) is consumed as the domain.
	res := send(r, 2, "sub.example.com")
	if !strings.Contains(firstText(res), "sub.example.com") {
		t.Fatalf("plain hostname should be applied as the domain: %q", firstText(res))
	}
	if _, ok := r.pending[2]; ok {
		t.Fatal("pending should be cleared after consuming the value")
	}
}

// Tapping Connect Cloudflare arms the token flow; the next plain message is
// treated as the token (and its message scrubbed), no /cf typed.
func TestRouter_ButtonInputFlow_CFToken(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)

	tapButton(r, 2, "m:cf")
	if r.pending[2] != "cf" {
		t.Fatalf("m:cf should arm the cf token flow, got %q", r.pending[2])
	}
	res := send(r, 2, "some-cloudflare-token")
	if !res.DeleteIncoming {
		t.Fatal("the pasted token message must be scrubbed")
	}
	if _, _, ok := store.Creds(2); !ok {
		t.Fatal("the token should have been stored")
	}
}

// Renaming is a button → prompt → plain-text label, and it shows everywhere.
func TestRouter_RenameFlow(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	_ = send(r, 2, "/deploy edge1")

	tapButton(r, 2, "w:rename:edge1")
	if r.pending[2] != "label:edge1" {
		t.Fatalf("rename should arm label input, got %q", r.pending[2])
	}
	res := send(r, 2, "کانفیگ خونه")
	if !strings.Contains(firstText(res), "کانفیگ خونه") {
		t.Fatalf("rename reply should confirm the label: %q", firstText(res))
	}
	d, _ := store.Deployment(2, "edge1")
	if d.DisplayName() != "کانفیگ خونه" {
		t.Fatalf("DisplayName should be the label, got %q", d.DisplayName())
	}
	// The list button now shows the friendly label, not the raw name.
	list := r.handleList(Incoming{UserID: 2, ChatID: 2})
	if !hasButtonText(list, "⚙️ کانفیگ خونه") {
		t.Fatal("list should show the friendly label on the button")
	}
}

// The subscription screen shows a real usable link, never the <sub_token> template.
func TestRouter_SubHasNoPlaceholder(t *testing.T) {
	r, store, _ := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	_ = send(r, 2, "/deploy edge1")
	txt := firstText(r.handleSub(context.Background(), Incoming{UserID: 2, ChatID: 2}, nil))
	if strings.Contains(txt, "<sub_token>") {
		t.Fatalf("sub screen must not show the <sub_token> placeholder:\n%s", txt)
	}
	if !strings.Contains(txt, "/sub/") {
		t.Fatalf("sub screen must show a real subscription link:\n%s", txt)
	}
}

// hasButtonText reports whether any button in the result carries the given text.
func hasButtonText(res Result, text string) bool {
	for _, o := range res.Outs {
		for _, row := range o.Buttons {
			for _, b := range row {
				if b.Text == text {
					return true
				}
			}
		}
	}
	return false
}
