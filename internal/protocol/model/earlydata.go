package model

import (
	"net/url"
	"strconv"
	"strings"
)

// LinkPath is the transport path as share links and Xray client configs must
// carry it. For WebSocket with early data it appends `ed=<n>`: Xray-core only
// learns about 0-RTT from that query parameter (it strips it before dialing and
// ignores v2fly's maxEarlyData/earlyDataHeaderName), and the v2rayN link format
// has no other field for it. Without this, every new connection from those
// clients pays an extra round trip even though the server supports 0-RTT.
//
// Only the standard Sec-WebSocket-Protocol header can be expressed this way; a
// node using a custom early-data header keeps its plain path.
func (t Transport) LinkPath() string {
	if t.Network != NetWS || t.EarlyData <= 0 {
		return t.Path
	}
	if t.EDHeader != "" && !strings.EqualFold(t.EDHeader, "Sec-WebSocket-Protocol") {
		return t.Path
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	base, query, hasQuery := strings.Cut(path, "?")
	if hasQuery {
		if q, err := url.ParseQuery(query); err == nil && q.Has("ed") {
			return path
		}
		return base + "?" + query + "&ed=" + strconv.Itoa(t.EarlyData)
	}
	return path + "?ed=" + strconv.Itoa(t.EarlyData)
}
