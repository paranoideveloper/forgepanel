package edgebot

import "strings"

// relays.go carries the operator's default proxyIP relays — the SNI-routing
// hosts a freshly deployed Worker should fall back to when a destination is
// Cloudflare-hosted (a Worker cannot connect() to a Cloudflare IP directly).
//
// The list is configured per operator via the FORGEEDGE_RELAYS environment
// variable and is deliberately NOT compiled into the public source: an operator
// points their own Workers at their own relays without publishing those hosts.
// When the list is empty the Worker keeps its built-in default (public NAT64),
// which needs no server at all.

// ParseRelays splits a FORGEEDGE_RELAYS value into a clean host:port list.
// Entries may be separated by commas or whitespace; blanks are dropped.
func ParseRelays(env string) []string {
	fields := strings.FieldsFunc(env, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// applyRelays returns a copy-in-place of cfg switched to proxyIP mode pointed at
// relays. It is a pure transform so the deploy-time seeding is unit-testable
// without a live Worker. With no relays it leaves cfg untouched (the Worker's
// own default stands). The Worker's retry races every entry and keeps whichever
// answers first, so ordering is not significant.
func applyRelays(cfg map[string]any, relays []string) map[string]any {
	if len(relays) == 0 || cfg == nil {
		return cfg
	}
	cfg["proxyIPMode"] = "proxyip"
	// JSON round-trips as []any; store the same shape the Worker emits so a
	// later read-modify-write by another command sees a consistent type.
	list := make([]any, len(relays))
	for i, r := range relays {
		list[i] = r
	}
	cfg["proxyIPs"] = list
	return cfg
}

// BackendSeed is the operator's exit pool, forced onto every Worker the bot
// manages so that all of their traffic leaves through the operator's servers.
type BackendSeed struct {
	// URLs is one wss:// endpoint per server (a Cloudflare Tunnel hostname each);
	// the Worker pins each client to one and fails over to the next.
	URLs []string
	// UUID and Trojan are the shared identity every backend in the pool accepts.
	// Backend mode is a verbatim byte pump, so each backend validates the
	// client's own credentials: without one shared identity, a pool cannot serve
	// every Worker (and Trojan silently fails while VLESS works).
	UUID   string
	Trojan string
	// Strict turns the edge fallback off: if every server is unreachable the
	// connection fails rather than exiting from a Cloudflare IP.
	Strict bool
}

// Active reports whether there is a pool to seed.
func (s BackendSeed) Active() bool { return len(s.URLs) > 0 && s.UUID != "" }

// applyBackend points a config at the pool with the shared identity — sticky
// per-client selection, the runtime's native relay, and (when strict) no edge
// fallback. It reports whether the client identity actually changed, which is
// the only case in which users must re-import their configs. Unrelated fields,
// including other backend keys such as token, are kept.
func applyBackend(cfg map[string]any, s BackendSeed) (map[string]any, bool) {
	if !s.Active() || cfg == nil {
		return cfg, false
	}
	changed := cfg["vlessUUID"] != s.UUID
	cfg["vlessUUID"] = s.UUID
	if s.Trojan != "" {
		if cfg["trojanPassword"] != s.Trojan {
			changed = true
		}
		cfg["trojanPassword"] = s.Trojan
	}
	be, ok := cfg["backend"].(map[string]any)
	if !ok {
		be = map[string]any{}
	}
	urls := make([]any, len(s.URLs))
	for i, u := range s.URLs {
		urls[i] = u
	}
	be["enabled"] = true
	be["url"] = s.URLs[0] // what a Worker predating the pool reads
	be["urls"] = urls
	be["strategy"] = "sticky"
	be["nativeRelay"] = true
	be["fallbackToEdge"] = !s.Strict
	cfg["backend"] = be
	return cfg, changed
}
