package edgebot

import (
	"reflect"
	"testing"
)

func TestParseRelays(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"  ", nil},
		{"1.2.3.4:15443", []string{"1.2.3.4:15443"}},
		{"a:1, b:2 , c:3", []string{"a:1", "b:2", "c:3"}},
		{"a:1\tb:2\nc:3", []string{"a:1", "b:2", "c:3"}},
		{",,a:1,,", []string{"a:1"}},
	}
	for _, c := range cases {
		got := ParseRelays(c.in)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseRelays(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestApplyRelays(t *testing.T) {
	t.Run("no relays leaves config untouched", func(t *testing.T) {
		cfg := map[string]any{"proxyIPMode": "nat64", "proxyIPs": []any{}}
		out := applyRelays(cfg, nil)
		if out["proxyIPMode"] != "nat64" {
			t.Errorf("mode changed: %v", out["proxyIPMode"])
		}
	})

	t.Run("relays switch to proxyip mode with the given hosts", func(t *testing.T) {
		cfg := map[string]any{"proxyIPMode": "nat64", "proxyIPs": []any{}, "vlessUUID": "keep-me"}
		out := applyRelays(cfg, []string{"1.1.1.1:15443", "2.2.2.2:15443"})
		if out["proxyIPMode"] != "proxyip" {
			t.Fatalf("mode = %v, want proxyip", out["proxyIPMode"])
		}
		if !reflect.DeepEqual(out["proxyIPs"], []any{"1.1.1.1:15443", "2.2.2.2:15443"}) {
			t.Fatalf("proxyIPs = %#v", out["proxyIPs"])
		}
		if out["vlessUUID"] != "keep-me" {
			t.Errorf("unrelated field clobbered: %v", out["vlessUUID"])
		}
	})

	t.Run("nil config is safe", func(t *testing.T) {
		if applyRelays(nil, []string{"x:1"}) != nil {
			t.Error("expected nil passthrough")
		}
	})
}

var testSeed = BackendSeed{
	URLs:   []string{"wss://be3.example/fe", "wss://be4.example/fe"},
	UUID:   "shared-uuid",
	Trojan: "shared-tj",
	Strict: true,
}

func TestApplyBackend(t *testing.T) {
	t.Run("no-op without a pool or without a uuid", func(t *testing.T) {
		cfg := map[string]any{"vlessUUID": "orig"}
		if out, _ := applyBackend(cfg, BackendSeed{UUID: "u"}); out["vlessUUID"] != "orig" {
			t.Fatal("missing pool should be a no-op")
		}
		if out, _ := applyBackend(cfg, BackendSeed{URLs: []string{"wss://x/fe"}}); out["vlessUUID"] != "orig" {
			t.Fatal("missing uuid should be a no-op")
		}
	})

	t.Run("seeds the pool, strict, native, sticky — keeping unrelated fields", func(t *testing.T) {
		cfg := map[string]any{"vlessUUID": "orig", "trojanPassword": "orig-tj", "backend": map[string]any{"token": "keep"}}
		out, changed := applyBackend(cfg, testSeed)
		if !changed {
			t.Error("identity changed but was not reported")
		}
		if out["vlessUUID"] != "shared-uuid" || out["trojanPassword"] != "shared-tj" {
			t.Fatalf("identity = %v / %v", out["vlessUUID"], out["trojanPassword"])
		}
		be := out["backend"].(map[string]any)
		if be["enabled"] != true || be["strategy"] != "sticky" || be["nativeRelay"] != true {
			t.Fatalf("backend = %#v", be)
		}
		if be["fallbackToEdge"] != false {
			t.Error("strict pool must never fall back to a Cloudflare exit")
		}
		if !reflect.DeepEqual(be["urls"], []any{"wss://be3.example/fe", "wss://be4.example/fe"}) || be["url"] != "wss://be3.example/fe" {
			t.Errorf("pool = %#v / url = %v", be["urls"], be["url"])
		}
		if be["token"] != "keep" {
			t.Error("existing backend field clobbered")
		}
	})

	t.Run("re-seeding an already-seeded worker reports no identity change", func(t *testing.T) {
		cfg, _ := applyBackend(map[string]any{}, testSeed)
		if _, changed := applyBackend(cfg, testSeed); changed {
			t.Error("same identity reported as changed — users would be told to re-import for nothing")
		}
	})

	t.Run("a non-strict seed keeps the edge fallback", func(t *testing.T) {
		s := testSeed
		s.Strict = false
		out, _ := applyBackend(map[string]any{}, s)
		if out["backend"].(map[string]any)["fallbackToEdge"] != true {
			t.Error("non-strict seed should allow edge fallback")
		}
	})
}
