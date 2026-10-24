package main

import (
	"strings"
	"testing"
)

// The scanner itself is tested in internal/cleanscan against local TLS
// listeners; this covers the forgectl entry point.
func TestCleanIPNeedsTheScanVerb(t *testing.T) {
	for _, args := range [][]string{nil, {"--sni", "edge.example.com"}, {"probe"}} {
		err := cmdCleanIP(args)
		if err == nil || !strings.Contains(err.Error(), "forgectl cleanip scan") {
			t.Errorf("%v: want the usage line, got %v", args, err)
		}
	}
}

func TestCleanIPScanValidatesBeforeScanning(t *testing.T) {
	if err := cmdCleanIP([]string{"scan", "-h"}); err != nil {
		t.Errorf("-h must print the flags, not fail: %v", err)
	}
	// Each of these is refused at parse time, so nothing is ever dialled.
	for _, args := range [][]string{
		{"scan"},
		{"scan", "--sni", "192.0.2.1"},
		{"scan", "--sni", "edge.example.com", "--port", "80"},
		{"scan", "--sni", "edge.example.com", "--put"},
	} {
		if err := cmdCleanIP(args); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
