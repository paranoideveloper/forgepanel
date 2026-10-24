package cleanscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/forgepanel/forgepanel/internal/edge"
	"github.com/forgepanel/forgepanel/internal/netegress"
)

// put.go is --put: writing the survivors into the Worker's cleanIPs.

// PutResult is what --put changed in the Worker's cleanIPs.
type PutResult struct {
	Origin string `json:"origin"`
	Via    string `json:"via"`
	Before int    `json:"before"`
	Added  int    `json:"added"`
	Total  int    `json:"total"`
}

// putCleanIPs is a read-modify-write of the Worker's live config, like every
// other config edit: fetch it, change cleanIPs, write it back, and let the
// Worker validate the result. Existing entries are kept unless --replace.
func putCleanIPs(ctx context.Context, o options, h hooks, survivors []Survivor) (*PutResult, error) {
	via := survivors[0].IP
	wc := edge.NewWorkerClient(o.origin, o.securePath)
	wc.HTTP = h.http
	if wc.HTTP == nil {
		u, _ := url.Parse(o.origin)
		wc.HTTP = viaClient(u.Hostname(), via, o.ports, nil)
	}
	if o.pushToken != "" {
		wc.Bearer = o.pushToken
	} else if err := wc.Login(ctx, o.password); err != nil {
		return nil, err
	}
	cfg, err := wc.GetConfigRaw(ctx)
	if err != nil {
		return nil, err
	}
	before := stringList(cfg["cleanIPs"])
	ips := make([]string, len(survivors))
	for i, s := range survivors {
		ips[i] = s.IP
	}
	next := ips
	if !o.replace {
		next = mergeUnique(before, ips)
	}
	cfg["cleanIPs"] = next
	if _, err := wc.PutConfigRaw(ctx, cfg); err != nil {
		return nil, err
	}
	had := map[string]bool{}
	for _, s := range before {
		had[s] = true
	}
	added := 0
	for _, s := range next {
		if !had[s] {
			added++
		}
	}
	return &PutResult{Origin: o.origin, Via: via, Before: len(before), Added: added, Total: len(next)}, nil
}

// viaClient reaches host through ip — the clean-IP trick itself. Only the TCP
// destination changes: the URL, the SNI and the certificate check all stay on
// the Worker's real name, so a DNS-poisoned or IP-blocked hostname is reached
// through an address the scan just proved works, with nothing trusted that the
// normal path would not trust. A dial to anything else (an egress proxy) is
// left alone. roots is nil outside tests.
func viaClient(host, ip string, ports []int, roots *x509.CertPool) *http.Client {
	t := netegress.Transport()
	if roots != nil {
		t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	scanned := map[string]bool{}
	for _, p := range ports {
		scanned[strconv.Itoa(p)] = true
	}
	var d net.Dialer
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, port, err := net.SplitHostPort(addr)
		if err == nil && strings.EqualFold(h, host) {
			if !scanned[port] {
				port = strconv.Itoa(ports[0])
			}
			addr = net.JoinHostPort(ip, port)
		}
		return d.DialContext(ctx, network, addr)
	}
	c := netegress.Client(30 * time.Second)
	c.Transport = t
	return c
}

func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func mergeUnique(base, add []string) []string {
	out := append([]string(nil), base...)
	seen := map[string]bool{}
	for _, s := range base {
		seen[s] = true
	}
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
