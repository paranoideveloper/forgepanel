package edgebot

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// The token deep link must ask for exactly what a bot-deployed Worker uses. D1
// is never bound, so a token that can edit D1 databases is broader than needed.
func TestCFTokenURLAsksForLeastPrivilege(t *testing.T) {
	u, err := url.Parse(cfTokenURL())
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "dash.cloudflare.com" || u.Path != "/profile/api-tokens" {
		t.Fatalf("unexpected link %s", u)
	}
	var perms []struct{ Key, Type string }
	if err := json.Unmarshal([]byte(u.Query().Get("permissionGroupKeys")), &perms); err != nil {
		t.Fatalf("permissionGroupKeys is not JSON: %v", err)
	}
	var got []string
	for _, p := range perms {
		got = append(got, p.Key+":"+p.Type)
	}
	sort.Strings(got)
	want := []string{
		"account_analytics:read",
		"account_settings:read",
		"workers_kv_storage:edit",
		"workers_scripts:edit",
		"workers_subdomain:edit",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("permissions = %v, want %v", got, want)
	}
	if strings.Contains(strings.ToLower(u.RawQuery), "d1") {
		t.Errorf("link still mentions d1: %s", u.RawQuery)
	}
}
