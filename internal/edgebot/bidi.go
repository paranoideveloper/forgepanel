package edgebot

import (
	"crypto/rand"
	"net/url"
)

// bidi.go keeps Persian (right-to-left) messages readable when they contain
// left-to-right runs — URLs, /commands, IPs, versions. Telegram picks a message's
// base direction from its first strong character (Persian ⇒ RTL), then the
// Unicode bidi algorithm reorders embedded LTR runs, which without isolation
// scrambles spacing and punctuation. Wrapping each LTR run in an isolate fixes it.

const (
	lri = "⁦" // Left-to-Right Isolate — open an LTR run inside RTL text
	pdi = "⁩" // Pop Directional Isolate — close it
	rlm = "‏" // Right-to-Left Mark — force a line's base direction to RTL
)

// ltr isolates a left-to-right run (a command, an IP, a version) so it renders
// intact inside an RTL message. NOTE: do not wrap a bare URL that should stay
// auto-linkable — put those on their own line instead (see cfTokenURL usage).
func ltr(s string) string {
	if s == "" {
		return s
	}
	return lri + s + pdi
}

// cfTokenName is a short, unique-ish suggested name for the Cloudflare token.
func cfTokenName() string {
	const alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "forgeedge"
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// cfTokenURL builds the Cloudflare "create API token" deep link with every
// permission ForgeEdge needs already selected — the user only clicks Create.
// The permission JSON is percent-encoded so the whole thing stays one clean,
// auto-linkable URL in Telegram (raw { } " , would break the link detection).
//
// Least privilege: only what the bot actually uses. A bot-deployed Worker has a
// KV binding and nothing else, so there is no D1 permission. Tokens made from
// an older link that still carry it keep working; they are just broader.
func cfTokenURL() string {
	perms := `[{"key":"workers_scripts","type":"edit"},` +
		`{"key":"workers_kv_storage","type":"edit"},` +
		`{"key":"account_settings","type":"read"},` +
		`{"key":"workers_subdomain","type":"edit"},` +
		`{"key":"account_analytics","type":"read"}]`
	return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=" +
		url.QueryEscape(perms) + "&accountId=*&zoneId=all&name=" + cfTokenName()
}
