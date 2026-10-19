package edgebot

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/forgepanel/forgepanel/internal/edge"
	"github.com/forgepanel/forgepanel/internal/netegress"
)

// Ops is every Cloudflare / deployed-Worker action the bot performs, behind an
// interface so the command router can be unit-tested against a fake. The live
// implementation wraps internal/edge — the same engine the panel uses — so a
// Worker deployed here is identical to one the panel deploys.
//
// Credentialled operations take the caller's own (token, account); Worker
// operations take a Deployment, whose FeedPushToken authenticates every call.
type Ops interface {
	// VerifyCreds confirms a token works and returns the account id to store
	// (resolving it when the caller left it blank and the token sees exactly one).
	VerifyCreds(ctx context.Context, token, account string) (string, error)

	Deploy(ctx context.Context, token, account, name, domain string) (Deployment, error)
	Update(ctx context.Context, token, account string, d Deployment) error
	Destroy(ctx context.Context, token, account string, d Deployment, keepKV bool) error
	AttachDomain(ctx context.Context, token, account string, d Deployment, host string) error

	Status(ctx context.Context, d Deployment) (*edge.WorkerStatus, error)
	GetConfig(ctx context.Context, d Deployment) (map[string]any, error)
	PutConfig(ctx context.Context, d Deployment, cfg map[string]any) (map[string]any, error)
	RefreshCleanIPs(ctx context.Context, d Deployment) (*edge.CleanIPStore, error)
	ProbeCleanIP(ctx context.Context, d Deployment, target string) (*edge.CleanIPProbe, error)
	RefreshExternal(ctx context.Context, d Deployment) (int, error)
	RotatePath(ctx context.Context, d Deployment) (string, error)

	// SeedDefaults re-applies the operator's deploy-time seeding (relays and/or the
	// backend exit pool with the shared identity) to an already-deployed Worker,
	// so /update brings an old Worker up to the current settings. It reports
	// whether the client identity changed (the only case users must re-import).
	// A no-op when no seeding is configured.
	SeedDefaults(ctx context.Context, d Deployment) (identityChanged bool, err error)

	// BackendManaged reports whether the operator runs an exit pool. When true,
	// every Worker's exit settings are operator-managed: users cannot point a
	// Worker at their own backend, proxy IP, NAT64 or chain, because re-seeding
	// would silently undo it and strict mode never uses them anyway.
	BackendManaged() bool

	// SetPanelPassword sets the Worker's panel password, chosen by its owner.
	SetPanelPassword(ctx context.Context, d Deployment, password string) error
	// Restore re-uploads a Worker that a takedown deleted (KV kept), in the
	// account it was deployed to. Unlike Update it may create the script.
	Restore(ctx context.Context, token, account string, d Deployment) error
	// Heal probes a Worker and, only if it is throwing 1101, recreates it
	// (keeping KV, so links survive). A probe that cannot reach Cloudflare, or
	// a Worker answering normally, is left untouched.
	Heal(ctx context.Context, token, account string, d Deployment) (HealOutcome, error)
	// DailyRequests is the account's Worker requests since 00:00 UTC, against
	// the free plan's 100k/day cap.
	DailyRequests(ctx context.Context, token, account string) (int64, error)

	Warp(ctx context.Context, d Deployment) (int, error)
	WarpConf(ctx context.Context, d Deployment) (plain, pro string, err error)
}

// liveOps is the production Ops backed by real Cloudflare calls.
type liveOps struct {
	apiBase string // "" in production; an httptest base in tests of the live path
	// relays, when set, are seeded as the proxyIP fallback on every freshly
	// deployed Worker (FORGEEDGE_RELAYS). Empty leaves the Worker's own default.
	relays []string
	// backend, when active, puts every deployed Worker on the operator's exit
	// pool with the shared identity (see BackendSeed). Inactive leaves the
	// Worker terminating at the edge.
	backend BackendSeed
}

// NewOps returns the production Ops implementation.
func NewOps() Ops { return &liveOps{} }

// NewOpsWithRelays is NewOps plus a default proxyIP relay list applied to every
// Worker this bot deploys (see relays.go). An empty list behaves like NewOps.
func NewOpsWithRelays(relays []string) Ops { return &liveOps{relays: relays} }

// OpsConfig carries every deploy-time default the bot seeds into new Workers.
type OpsConfig struct {
	Relays  []string
	Backend BackendSeed
}

// NewOpsFull is NewOps plus the operator's deploy-time seeding (relays and/or
// the backend exit pool). Empty fields behave like NewOps.
func NewOpsFull(c OpsConfig) Ops {
	return &liveOps{relays: c.Relays, backend: c.Backend}
}

func (o *liveOps) BackendManaged() bool { return o.backend.Active() }

func (o *liveOps) DailyRequests(ctx context.Context, token, account string) (int64, error) {
	c, err := o.client(ctx, token, account)
	if err != nil {
		return 0, err
	}
	return c.DailyRequests(ctx, time.Now())
}

func (o *liveOps) SetPanelPassword(ctx context.Context, d Deployment, password string) error {
	return o.worker(d).SetAdminPassword(ctx, password)
}

// client builds a Cloudflare API client, resolving the account when blank.
// accountOf is the account a Worker actually lives in: the one recorded when it
// was deployed. The user's current account is only a fallback for records that
// predate the field — a user who later connects a different Cloudflare account
// must not have their old Workers "updated" into the new one, which used to
// upload a stray, unconfigured copy there and leave the real Worker untouched.
func accountOf(d Deployment, current string) string {
	if d.AccountID != "" {
		return d.AccountID
	}
	return current
}

func (o *liveOps) client(ctx context.Context, token, account string) (*edge.Client, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, &edge.Error{Op: "edgebot", Kind: edge.KindNoCredentials,
			Message:     "no Cloudflare token stored",
			Remediation: "run /cf <api_token> <account_id> first."}
	}
	c := edge.NewClient(token, strings.TrimSpace(account))
	if o.apiBase != "" {
		c.BaseURL = o.apiBase
	}
	if c.AccountID == "" {
		accts, err := c.ListAccounts(ctx)
		if err != nil {
			return nil, err
		}
		switch len(accts) {
		case 0:
			return nil, &edge.Error{Op: "edgebot", Kind: edge.KindAuth,
				Message: "این توکن به هیچ حساب Cloudflare دسترسی ندارد — بخش Account Resources توکن را بررسی کن."}
		case 1:
			c.AccountID = accts[0].ID
		default:
			var b strings.Builder
			for _, a := range accts {
				fmt.Fprintf(&b, "\n  %s  %s", a.ID, a.Name)
			}
			return nil, &edge.Error{Op: "edgebot", Kind: edge.KindValidation,
				Message: "این توکن به چند حساب دسترسی دارد. دوباره بفرست با شناسه‌ی حساب: /cf <token> <account_id>\nحساب‌ها:" + b.String()}
		}
	}
	return c, nil
}

func (o *liveOps) VerifyCreds(ctx context.Context, token, account string) (string, error) {
	c, err := o.client(ctx, token, account)
	if err != nil {
		return "", err
	}
	return c.AccountID, nil
}

func (o *liveOps) worker(d Deployment) *edge.WorkerClient {
	wc := edge.NewWorkerClient(d.Origin, d.SecurePath)
	wc.Bearer = d.FeedPushToken // machine credential — no admin password needed
	return wc
}

func (o *liveOps) Deploy(ctx context.Context, token, account, name, domain string) (Deployment, error) {
	c, err := o.client(ctx, token, account)
	if err != nil {
		return Deployment{}, err
	}
	if !edge.HasBundle() {
		return Deployment{}, &edge.Error{Op: "edgebot", Kind: edge.KindServer,
			Message: "no Worker bundle is compiled into this build"}
	}
	if strings.TrimSpace(name) == "" {
		if name, err = edge.RandomName(); err != nil {
			return Deployment{}, err
		}
	}
	res, err := edge.Deploy(ctx, c, edge.DeploySpec{
		Name: name, Target: "workers", Bundle: edge.Bundle(), Domain: strings.TrimSpace(domain),
	})
	if err != nil {
		return Deployment{}, err
	}
	d := Deployment{
		Name: res.Name, Origin: res.Origin, SecurePath: res.SecurePath,
		FeedPushToken: res.FeedPushToken, AccountID: c.AccountID, Domain: res.Hostname,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Recreated: res.Health != nil && res.Health.Recreated,
	}
	// Point the new Worker at the operator's SNI relays so Cloudflare-hosted
	// destinations are reachable through them. Best-effort: a hiccup here leaves
	// the Worker on its built-in default (public NAT64), which still reaches
	// Cloudflare — so a seed failure must not fail the deploy.
	o.seedRelays(ctx, d)
	return d, nil
}

// seedRelays switches a freshly deployed Worker to proxyIP mode pointed at the
// configured relays, and into backend mode with the shared identity, via a
// read-modify-write of its live config. No-op when nothing is configured. Errors
// are swallowed by design (see Deploy).
func (o *liveOps) seedRelays(ctx context.Context, d Deployment) {
	_, _ = o.SeedDefaults(ctx, d)
}

// SeedDefaults applies the operator's deploy-time seeding to a Worker's live
// config. Unlike seedRelays it reports the error, so /update can tell the user if
// re-applying the backend settings failed. No-op when nothing is configured.
func (o *liveOps) SeedDefaults(ctx context.Context, d Deployment) (bool, error) {
	if len(o.relays) == 0 && !o.backend.Active() {
		return false, nil
	}
	cfg, err := o.GetConfig(ctx, d)
	if err != nil {
		return false, err
	}
	cfg = applyRelays(cfg, o.relays)
	cfg, changed := applyBackend(cfg, o.backend)
	if _, err := o.PutConfig(ctx, d, cfg); err != nil {
		return false, err
	}
	return changed, nil
}

func (o *liveOps) Update(ctx context.Context, token, account string, d Deployment) error {
	c, err := o.client(ctx, token, accountOf(d, account))
	if err != nil {
		return err
	}
	// No SelfManage here: the bot only ever updates Workers its own Deploy
	// created, and that never binds the credential. A future /selfmanage command
	// MUST carry the flag through Deployment and into this spec, or the next
	// /update strips the binding — every upload sends a closed bindings list and
	// keep_bindings covers only KV and D1.
	_, err = edge.Deploy(ctx, c, edge.DeploySpec{
		Name: d.Name, Target: "workers", SecurePath: d.SecurePath,
		Bundle: edge.Bundle(), Update: true, Force: true, RequireExisting: true,
	})
	return err
}

// HealOutcome is what an auto-heal probe did to one Worker.
type HealOutcome string

const (
	HealOK          HealOutcome = "ok"          // already serving; untouched
	HealHealed      HealOutcome = "healed"      // was 1101, recreated, now serving
	HealFailed      HealOutcome = "failed"      // was 1101, recreate did not fix it
	HealUnreachable HealOutcome = "unreachable" // probe could not reach it; untouched
)

func healProbe() edge.VerifyOptions {
	return edge.VerifyOptions{Attempts: 2, Interval: 2 * time.Second, HTTP: netegress.Client(15 * time.Second)}
}

func (o *liveOps) Heal(ctx context.Context, token, account string, d Deployment) (HealOutcome, error) {
	h := edge.VerifyWorker(ctx, d.Origin, d.SecurePath, healProbe())
	if h.OK {
		return HealOK, nil
	}
	if !h.Threw {
		// Network blip or some non-1101 status — recreating would not fix it and
		// could delete a Worker that is actually fine. Leave it alone.
		return HealUnreachable, nil
	}
	// Throwing 1101: Update re-uploads and verifyAndHeal delete+recreates (up to
	// twice), keeping KV. A nil error means it is serving again.
	if err := o.Update(ctx, token, account, d); err != nil {
		return HealFailed, err
	}
	return HealHealed, nil
}

func (o *liveOps) Restore(ctx context.Context, token, account string, d Deployment) error {
	c, err := o.client(ctx, token, accountOf(d, account))
	if err != nil {
		return err
	}
	_, err = edge.Deploy(ctx, c, edge.DeploySpec{
		Name: d.Name, Target: "workers", SecurePath: d.SecurePath,
		Bundle: edge.Bundle(), Update: true, Force: true,
	})
	return err
}

func (o *liveOps) Destroy(ctx context.Context, token, account string, d Deployment, keepKV bool) error {
	c, err := o.client(ctx, token, accountOf(d, account))
	if err != nil {
		return err
	}
	return edge.Destroy(ctx, c, d.Name, "workers", keepKV)
}

func (o *liveOps) AttachDomain(ctx context.Context, token, account string, d Deployment, host string) error {
	c, err := o.client(ctx, token, accountOf(d, account))
	if err != nil {
		return err
	}
	zoneID, _, err := c.FindZone(ctx, host)
	if err != nil {
		return err
	}
	return c.AttachDomain(ctx, d.Name, host, zoneID)
}

func (o *liveOps) Status(ctx context.Context, d Deployment) (*edge.WorkerStatus, error) {
	return o.worker(d).Status(ctx, "") // Bearer is set; no password login needed
}

func (o *liveOps) GetConfig(ctx context.Context, d Deployment) (map[string]any, error) {
	return o.worker(d).GetConfigRaw(ctx)
}

func (o *liveOps) PutConfig(ctx context.Context, d Deployment, cfg map[string]any) (map[string]any, error) {
	return o.worker(d).PutConfigRaw(ctx, cfg)
}

func (o *liveOps) RefreshCleanIPs(ctx context.Context, d Deployment) (*edge.CleanIPStore, error) {
	return o.worker(d).RefreshCleanIPs(ctx)
}

func (o *liveOps) ProbeCleanIP(ctx context.Context, d Deployment, target string) (*edge.CleanIPProbe, error) {
	return o.worker(d).ProbeCleanIP(ctx, target)
}

func (o *liveOps) RefreshExternal(ctx context.Context, d Deployment) (int, error) {
	return o.worker(d).RefreshExternal(ctx)
}

func (o *liveOps) RotatePath(ctx context.Context, d Deployment) (string, error) {
	return o.worker(d).RotatePath(ctx, "") // Bearer is set
}

func (o *liveOps) Warp(ctx context.Context, d Deployment) (int, error) {
	// Registration must run here on the bot host (a Worker cannot reach
	// Cloudflare's WARP API), then the accounts are pushed into the Worker.
	accounts, err := edge.RegisterWarpAccounts(ctx, nil)
	if err != nil {
		return 0, err
	}
	summaries, err := o.worker(d).StoreWarp(ctx, accounts)
	if err != nil {
		return 0, err
	}
	return len(summaries), nil
}

func (o *liveOps) WarpConf(ctx context.Context, d Deployment) (string, string, error) {
	return o.worker(d).WarpConf(ctx)
}
