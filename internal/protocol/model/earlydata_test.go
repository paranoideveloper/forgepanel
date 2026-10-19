package model

import "testing"

func TestLinkPath(t *testing.T) {
	cases := []struct {
		name string
		in   Transport
		want string
	}{
		{"ws with early data appends ed", Transport{Network: NetWS, Path: "/vl/abc", EarlyData: 2560}, "/vl/abc?ed=2560"},
		{"explicit standard header still appends", Transport{Network: NetWS, Path: "/x", EarlyData: 2048, EDHeader: "Sec-WebSocket-Protocol"}, "/x?ed=2048"},
		{"header match is case-insensitive", Transport{Network: NetWS, Path: "/x", EarlyData: 2048, EDHeader: "sec-websocket-protocol"}, "/x?ed=2048"},
		{"existing query gets &ed", Transport{Network: NetWS, Path: "/x?a=1", EarlyData: 2048}, "/x?a=1&ed=2048"},
		{"never appended twice", Transport{Network: NetWS, Path: "/x?ed=999", EarlyData: 2048}, "/x?ed=999"},
		{"empty path becomes / with ed", Transport{Network: NetWS, EarlyData: 2048}, "/?ed=2048"},
		{"no early data leaves path alone", Transport{Network: NetWS, Path: "/x"}, "/x"},
		{"a custom header cannot be expressed as ed", Transport{Network: NetWS, Path: "/x", EarlyData: 2048, EDHeader: "X-Early"}, "/x"},
		{"httpupgrade is untouched", Transport{Network: NetHTTPUpgrade, Path: "/x", EarlyData: 2048}, "/x"},
		{"empty path without early data stays empty", Transport{Network: NetWS}, ""},
	}
	for _, c := range cases {
		if got := c.in.LinkPath(); got != c.want {
			t.Errorf("%s: LinkPath() = %q, want %q", c.name, got, c.want)
		}
	}
}
