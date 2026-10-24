package cleanscan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- a private PKI, so the scan runs with verification ON -------------------

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cleanscan test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) leaf(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveTLS answers TLS 1.3 handshakes with cert until the test ends.
func serveTLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// servePlainTCP accepts and hangs up: reachable, but never a TLS server.
func servePlainTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// routeDial sends "ip:port" to a local listener; anything unrouted is refused.
// slow adds dial latency so ranking is deterministic.
func routeDial(routes map[string]string, slow map[string]time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		to, ok := routes[addr]
		if !ok {
			return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
		}
		if d := slow[addr]; d > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(d):
			}
		}
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
}

const sni = "edge.example.com"

// edgeFixture: on 443, .1 and .2 are good (.2 slower), .3 presents a valid
// certificate for the WRONG name, .4 is TCP-only, .5 and .6 refuse.
func edgeFixture(t *testing.T) hooks {
	ca := newCA(t)
	good := serveTLS(t, ca.leaf(t, sni))
	wrong := serveTLS(t, ca.leaf(t, "other.example.net"))
	plain := servePlainTCP(t)
	return hooks{
		roots: ca.pool,
		dial: routeDial(map[string]string{
			"192.0.2.1:443": good, "192.0.2.2:443": good, "192.0.2.3:443": wrong, "192.0.2.4:443": plain,
			"192.0.2.1:2053": good,
		}, map[string]time.Duration{"192.0.2.2:443": 40 * time.Millisecond}),
	}
}

// fixtureArgs scans exactly 192.0.2.1-6: a /29 is small enough to be enumerated.
var fixtureArgs = []string{"--sni", sni, "--cidr", "192.0.2.0/29", "--samples", "6", "--probes", "2", "--keep", "0"}

func runWith(t *testing.T, h hooks, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runCLI(context.Background(), "forgeedge-scan", args, &out, &errOut, h)
	return out.String(), errOut.String(), err
}

func lines(s string) []string { return strings.Fields(s) }

func TestScanKeepsOnlyVerifiedHandshakesBestFirst(t *testing.T) {
	out, errOut, err := runWith(t, edgeFixture(t), fixtureArgs...)
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, errOut)
	}
	if got, want := lines(out), []string{"192.0.2.1", "192.0.2.2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("stdout = %v, want %v (wrong-name cert, TCP-only and refused must all be out)\n%s", got, want, errOut)
	}
	if !strings.Contains(errOut, "port 443: 4 reachable over TCP, 2 completed a verified handshake") {
		t.Errorf("summary missing: %s", errOut)
	}
}

func TestScanVerifiesAgainstTheSystemRootsByDefault(t *testing.T) {
	h := edgeFixture(t)
	h.roots = nil // a private CA is not trusted: nothing may pass
	_, _, err := runWith(t, h, fixtureArgs...)
	if err == nil || !strings.Contains(err.Error(), "no address") {
		t.Fatalf("an untrusted certificate passed the scan: %v", err)
	}
}

func TestScanWithSeveralPortsKeepsAddressesThatPassOnAll(t *testing.T) {
	out, errOut, err := runWith(t, edgeFixture(t), append(fixtureArgs, "--port", "443,2053")...)
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, errOut)
	}
	if got := lines(out); !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("stdout = %v, want only the address that works on both ports", got)
	}
	if !strings.Contains(errOut, "port 2053: 1 reachable") {
		t.Errorf("per-port summary missing: %s", errOut)
	}
}

func TestScanJSON(t *testing.T) {
	out, _, err := runWith(t, edgeFixture(t), append(fixtureArgs, "--json")...)
	if err != nil {
		t.Fatal(err)
	}
	var res Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("--json is not JSON: %v\n%s", err, out)
	}
	if res.SNI != sni || res.Sampled != 6 || len(res.Survivors) != 2 || len(res.Reports) != 1 || res.Survivors[0].IP != "192.0.2.1" {
		t.Fatalf("result = %+v", res)
	}
}

func TestScanKeepLimitsTheList(t *testing.T) {
	args := append(append([]string(nil), fixtureArgs...), "--keep", "1")
	out, _, err := runWith(t, edgeFixture(t), args...)
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(out); !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("stdout = %v", got)
	}
}

func TestParseArgs(t *testing.T) {
	parse := func(args ...string) (options, error) { return parseArgs("t", args, io.Discard) }

	o, err := parse("--sni", sni)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(o.ports, []int{443}) || o.samples != 256 || o.concurrency != 64 || o.probes != 3 || o.keep != 10 || o.put {
		t.Fatalf("defaults = %+v", o)
	}

	if o, _ := parse("--sni", "https://Edge.Example.com/x"); o.sni != sni {
		t.Errorf("a pasted URL should reduce to its host, got %q", o.sni)
	}
	if o, _ := parse("--sni", sni, "--port", "443, 2053,443"); !reflect.DeepEqual(o.ports, []int{443, 2053}) {
		t.Errorf("ports = %v", o.ports)
	}
	o, err = parse("--panel", "https://edge.example.com/abc234/panel")
	if err != nil || o.origin != "https://edge.example.com" || o.securePath != "abc234" || o.sni != sni {
		t.Errorf("--panel: %+v %v", o, err)
	}

	t.Setenv("FORGEEDGE_PUSH_TOKEN", "")
	t.Setenv("FORGEEDGE_PASSWORD", "")
	for _, bad := range [][]string{
		{},
		{"--sni", "192.0.2.1"},
		{"--sni", "not a host"},
		{"--sni", sni, "--port", "80"},
		{"--sni", sni, "--port", "8080"},
		{"--sni", sni, "--samples", "0"},
		{"--sni", sni, "--samples", "5000"},
		{"--sni", sni, "--concurrency", "1000"},
		{"--sni", sni, "--probes", "0"},
		{"--sni", sni, "--keep", "-1"},
		{"--sni", sni, "extra"},
		{"--panel", "http://edge.example.com/abc234/panel"},
		{"--panel", "https://edge.example.com/a/b/c"},
		{"--origin", "https://edge.example.com/path"},
		{"--sni", sni, "--put"},
		{"--panel", "https://edge.example.com/abc234/panel", "--put"},
	} {
		if _, err := parse(bad...); err == nil {
			t.Errorf("%v: accepted", bad)
		}
	}

	t.Setenv("FORGEEDGE_PUSH_TOKEN", "from-env")
	o, err = parse("--panel", "https://edge.example.com/abc234/panel", "--put")
	if err != nil || o.pushToken != "from-env" {
		t.Errorf("the push token should come from the environment: %+v %v", o, err)
	}

	if _, err := parse("-h"); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
	if err := runCLI(context.Background(), "t", []string{"-h"}, io.Discard, io.Discard, hooks{}); err != nil {
		t.Errorf("-h must not be an error: %v", err)
	}
}

// --- --put against a stand-in Worker ----------------------------------------

type fakeWorker struct {
	mu       sync.Mutex
	cfg      map[string]any
	puts     []map[string]any
	bearer   string // accepted Authorization bearer
	password string // accepted panel password; login sets a session cookie
}

func (f *fakeWorker) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": status == 200, "status": status, "message": nil, "body": body})
	}
	if r.URL.Path == "/sp/api/login" && r.Method == http.MethodPost {
		var b struct{ Password string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if f.password == "" || b.Password != f.password {
			reply(401, nil)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "fe_session", Value: "s1", Path: "/"})
		reply(200, map[string]any{})
		return
	}
	authed := (f.bearer != "" && r.Header.Get("Authorization") == "Bearer "+f.bearer) ||
		(f.password != "" && strings.Contains(r.Header.Get("Cookie"), "fe_session=s1"))
	if !authed {
		reply(401, nil)
		return
	}
	if r.URL.Path != "/sp/api/config" {
		reply(404, nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		reply(200, f.cfg)
	case http.MethodPut:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.puts = append(f.puts, body)
		f.cfg = body
		reply(200, body)
	}
}

func startWorker(t *testing.T, f *fakeWorker) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	return srv
}

func TestPutMergesIntoTheLiveConfig(t *testing.T) {
	f := &fakeWorker{bearer: "push-tok", cfg: map[string]any{
		"cleanIPs": []any{"198.51.100.7", "192.0.2.2"}, "ports": []any{443.0}, "fingerprint": "chrome",
	}}
	srv := startWorker(t, f)
	h := edgeFixture(t)
	h.http = srv.Client()

	_, errOut, err := runWith(t, h, append(fixtureArgs, "--put", "--origin", srv.URL, "--secure-path", "sp", "--push-token", "push-tok")...)
	if err != nil {
		t.Fatalf("put: %v\n%s", err, errOut)
	}
	if len(f.puts) != 1 {
		t.Fatalf("PUTs = %d, want 1", len(f.puts))
	}
	put := f.puts[0]
	if got, want := stringList(put["cleanIPs"]), []string{"198.51.100.7", "192.0.2.2", "192.0.2.1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cleanIPs = %v, want %v (existing kept, duplicates dropped, new appended)", got, want)
	}
	if put["fingerprint"] != "chrome" || !reflect.DeepEqual(put["ports"], []any{443.0}) {
		t.Errorf("other fields were not carried through the read-modify-write: %v", put)
	}
	if !strings.Contains(errOut, "1 new, 3 clean IPs in total") {
		t.Errorf("report: %s", errOut)
	}
}

func TestPutReplaceWithPasswordLogin(t *testing.T) {
	f := &fakeWorker{password: "panel-pass", cfg: map[string]any{"cleanIPs": []any{"198.51.100.7"}}}
	srv := startWorker(t, f)
	h := edgeFixture(t)
	h.http = srv.Client()

	_, errOut, err := runWith(t, h, append(fixtureArgs, "--put", "--replace", "--origin", srv.URL, "--secure-path", "sp", "--password", "panel-pass")...)
	if err != nil {
		t.Fatalf("put: %v\n%s", err, errOut)
	}
	if len(f.puts) != 1 {
		t.Fatalf("PUTs = %d", len(f.puts))
	}
	if got := stringList(f.puts[0]["cleanIPs"]); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Fatalf("--replace cleanIPs = %v", got)
	}
}

func TestPutWithAWrongCredentialWritesNothing(t *testing.T) {
	f := &fakeWorker{bearer: "push-tok", cfg: map[string]any{"cleanIPs": []any{}}}
	srv := startWorker(t, f)
	h := edgeFixture(t)
	h.http = srv.Client()
	out, _, err := runWith(t, h, append(fixtureArgs, "--put", "--origin", srv.URL, "--secure-path", "sp", "--push-token", "wrong")...)
	if err == nil || len(f.puts) != 0 {
		t.Fatalf("err=%v puts=%d", err, len(f.puts))
	}
	if len(lines(out)) != 2 {
		t.Errorf("the list must still be printed when the write fails: %q", out)
	}
}

// viaClient must reach the Worker through the survivor while the URL, SNI and
// certificate check stay on the real name.
func TestViaClientDialsTheSurvivorButVerifiesTheRealName(t *testing.T) {
	var gotHost string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate()) // the test server's certificate names example.com

	c := viaClient("example.com", "127.0.0.1", []int{port}, pool)
	resp, err := c.Get("https://example.com/")
	if err != nil {
		t.Fatalf("via the survivor: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" || gotHost != "example.com" {
		t.Fatalf("body=%q host=%q", body, gotHost)
	}

	if _, err := viaClient("example.com", "127.0.0.1", []int{port}, nil).Get("https://example.com/"); err == nil {
		t.Fatal("an untrusted certificate was accepted through the survivor")
	}
}
