package edgebot

import (
	"fmt"
	"strings"
	"testing"
)

// With an operator exit pool every Worker's exit is operator-managed: users must
// not be able to set their own backend / proxy IP / NAT64 / chain (re-seeding
// would silently undo it, and strict mode never uses them), and the operator's
// backend addresses and shared credentials must never be shown to users.

func managedHarness(t *testing.T) (*Router, *Store, *fakeOps) {
	t.Helper()
	r, store, ops := harness(t, 1)
	ops.managed = true
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")
	return r, store, ops
}

func TestManaged_AdvancedMenuHidesExitControls(t *testing.T) {
	r, _, _ := managedHarness(t)
	var data []string
	for _, row := range r.advancedButtons(2, "myedge") {
		for _, b := range row {
			data = append(data, b.Data)
		}
	}
	joined := strings.Join(data, " ")
	for _, banned := range []string{"w:in:proxyip:", "w:in:backend:"} {
		if strings.Contains(joined, banned) {
			t.Errorf("managed menu still offers %s: %v", banned, data)
		}
	}
	for _, kept := range []string{"w:in:cdnhost:", "w:in:extsub:"} {
		if !strings.Contains(joined, kept) {
			t.Errorf("managed menu lost %s: %v", kept, data)
		}
	}
}

func TestManaged_ExitCommandsAreOperatorManaged(t *testing.T) {
	r, _, ops := managedHarness(t)
	before := fmt.Sprint(ops.config["myedge"])
	for _, cmd := range []string{"/proxyip 1.2.3.4:443", "/nat64 64:ff9b::/96", "/chain socks5://x.example:1080", "/backend off"} {
		res := send(r, 2, cmd)
		if !strings.Contains(firstText(res), "اپراتور") {
			t.Errorf("%s: want the operator-managed notice, got %q", cmd, firstText(res))
		}
	}
	if after := fmt.Sprint(ops.config["myedge"]); after != before {
		t.Errorf("config changed by a locked command:\nbefore %s\nafter  %s", before, after)
	}
}

func TestUnmanaged_ExitCommandsStillWork(t *testing.T) {
	r, store, ops := harness(t, 1)
	_ = store.Decide(2, StatusApproved)
	_ = store.SetCreds(2, "tok", "acct")
	send(r, 2, "/deploy myedge")
	send(r, 2, "/backend off")
	be, _ := ops.config["myedge"]["backend"].(map[string]any)
	if be == nil || be["enabled"] != false {
		t.Fatalf("without a pool the user keeps control of the backend: %v", ops.config["myedge"]["backend"])
	}
}

func TestStatusNeverShowsTheBackendAddress(t *testing.T) {
	r, _, ops := managedHarness(t)
	ops.statusBackend = "wss://be3.secret-operator.example/forgeedge"
	res := send(r, 2, "/status")
	if strings.Contains(firstText(res), "secret-operator") {
		t.Fatalf("status leaked the backend address: %q", firstText(res))
	}
	if !strings.Contains(firstText(res), "بک‌اند") {
		t.Errorf("status lost its backend line: %q", firstText(res))
	}
}

func TestConfigDumpRedactsSharedSecrets(t *testing.T) {
	r, _, ops := managedHarness(t)
	c := ops.config["myedge"]
	c["vlessUUID"] = "b125ccb0-secret-uuid"
	c["trojanPassword"] = "tj-secret-password"
	c["backend"] = map[string]any{
		"url": "wss://be3.secret-operator.example/fe", "token": "be-token-secret",
		"urls": []any{"wss://be3.secret-operator.example/fe", "wss://be4.secret-operator.example/fe"},
	}
	c["proxyIPs"] = []any{"203.0.113.9:15443"}
	c["chainProxy"] = "socks5://user:chain-secret@x.example:1080"
	res := send(r, 2, "/config")
	for _, secret := range []string{"b125ccb0-secret-uuid", "tj-secret-password", "secret-operator", "be-token-secret", "203.0.113.9", "chain-secret"} {
		if strings.Contains(firstText(res), secret) {
			t.Errorf("config dump leaked %q", secret)
		}
	}
}
