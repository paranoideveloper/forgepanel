// Package cleanscan is the clean-IP scan a user runs on their own device, from
// inside the network that censors them.
//
// The Worker can only probe from the Cloudflare location it runs in, which
// says nothing about what an Iranian ISP lets through. This runs the tested
// two-phase engine in internal/dns from the user's side instead: a TCP connect
// across a sample of Cloudflare's ranges, then repeated TLS 1.3 handshakes
// carrying the Worker's own hostname, with the certificate VERIFIED — so a
// block page or an intercepting middlebox can never pass as a clean address.
// The survivors are printed one per line, which pastes straight into the
// panel's clean-IP field or the bot's clean-IP input; with --put they are also
// written into the Worker's cleanIPs, dialled through the best survivor so the
// write works even where the Worker's hostname is blocked by DNS.
//
// It is the engine behind both `forgectl cleanip scan` and the standalone
// forgeedge-scan binary, which builds for every platform (forgectl does not
// build for Windows). It opens no listener and executes nothing remote.
package cleanscan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/forgepanel/forgepanel/internal/dns"
)

// httpsPorts are the Cloudflare edge ports that speak TLS. The scan is a TLS
// handshake, so a plain-HTTP port could never pass.
var httpsPorts = map[int]bool{443: true, 2053: true, 2083: true, 2087: true, 2096: true, 8443: true}

// Bounds that keep one run modest: the point is a handful of working
// addresses, not a sweep of Cloudflare's space.
const (
	maxSamples     = 4096
	maxConcurrency = 256
	maxProbes      = 10
)

type options struct {
	sni         string
	ports       []int
	cidrs       []string
	samples     int
	concurrency int
	probes      int
	keep        int
	asJSON      bool

	put        bool
	replace    bool
	origin     string
	securePath string
	pushToken  string
	password   string
}

// hooks are the seams tests use; production leaves every field zero.
type hooks struct {
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	roots *x509.CertPool
	http  *http.Client // replaces the through-a-survivor client for --put
}

// Survivor is one address that completed a verified handshake on every
// scanned port, with its averages across them.
type Survivor struct {
	IP       string  `json:"ip"`
	AvgRTTMs int64   `json:"avg_rtt_ms"`
	LossPct  float64 `json:"loss_pct"`
	Score    float64 `json:"score"`
}

// Result is one run, as --json prints it.
type Result struct {
	SNI       string            `json:"sni"`
	Ports     []int             `json:"ports"`
	Sampled   int               `json:"sampled"`
	Survivors []Survivor        `json:"survivors"`
	Written   *PutResult        `json:"written,omitempty"`
	Reports   []*dns.ScanReport `json:"reports"`
}

// Main runs the scanner as the command called name. -h prints the usage and
// returns nil; every other failure is returned for the caller to report.
func Main(ctx context.Context, name string, args []string, stdout, stderr io.Writer) error {
	return runCLI(ctx, name, args, stdout, stderr, hooks{})
}

func runCLI(ctx context.Context, name string, args []string, stdout, stderr io.Writer, h hooks) error {
	o, err := parseArgs(name, args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	return run(ctx, o, h, stdout, stderr)
}

const usageHead = `Usage: %s --sni <your-worker-host> [flags]

Finds Cloudflare edge addresses that work from THIS network: each must accept a
TCP connection and complete TLS 1.3 handshakes for your Worker's hostname with
a valid certificate. Run it on the device (and the internet connection) you use
the configs on. The best addresses are printed one per line; paste them into
the panel's clean-IP field or the bot's clean-IP input, or add --put.

`

func parseArgs(name string, args []string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		o                   options
		ports, cidrs, panel string
	)
	fs.StringVar(&o.sni, "sni", "", "your Worker's hostname (default: the host of --panel/--origin)")
	fs.StringVar(&ports, "port", "443", "edge port(s) to test, comma-separated, from 443 2053 2083 2087 2096 8443; with several, an address must pass on all")
	fs.StringVar(&cidrs, "cidr", "", "IPv4 ranges to sample, comma-separated (default: Cloudflare's published ranges)")
	fs.IntVar(&o.samples, "samples", 256, "how many addresses to test (max 4096)")
	fs.IntVar(&o.concurrency, "concurrency", 64, "probes in flight at once (max 256)")
	fs.IntVar(&o.probes, "probes", 3, "TLS handshakes per reachable address, for latency and loss (max 10)")
	fs.IntVar(&o.keep, "keep", 10, "how many of the best addresses to print and write (0 = all)")
	fs.BoolVar(&o.asJSON, "json", false, "print the full result as JSON")
	fs.BoolVar(&o.put, "put", false, "also write the addresses into the Worker's cleanIPs")
	fs.BoolVar(&o.replace, "replace", false, "with --put, replace cleanIPs instead of adding to it")
	fs.StringVar(&panel, "panel", "", "your Worker's panel URL, https://<host>/<secure-path>/panel (sets --origin and --secure-path)")
	fs.StringVar(&o.origin, "origin", "", "the Worker's origin, e.g. https://edge.example.workers.dev")
	fs.StringVar(&o.securePath, "secure-path", "", "the Worker's secure path, with --origin")
	fs.StringVar(&o.pushToken, "push-token", "", "the Worker's feed push token (or set FORGEEDGE_PUSH_TOKEN)")
	fs.StringVar(&o.password, "password", "", "the Worker's panel password (or set FORGEEDGE_PASSWORD)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, usageHead, name)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q (flags only; see -h)", fs.Arg(0))
	}

	if panel != "" {
		origin, path, err := splitPanelURL(panel)
		if err != nil {
			return o, err
		}
		o.origin, o.securePath = origin, path
	}
	if o.origin != "" {
		u, err := url.Parse(strings.TrimSpace(o.origin))
		if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" {
			return o, fmt.Errorf("--origin must be https://<host> with no path, got %q", o.origin)
		}
		o.origin = "https://" + u.Host
		if o.sni == "" {
			o.sni = u.Hostname()
		}
	}

	sni, err := cleanSNI(o.sni)
	if err != nil {
		return o, err
	}
	o.sni = sni
	if o.ports, err = parsePorts(ports); err != nil {
		return o, err
	}
	for _, c := range strings.Split(cidrs, ",") {
		if c = strings.TrimSpace(c); c != "" {
			o.cidrs = append(o.cidrs, c)
		}
	}
	switch {
	case o.samples < 1 || o.samples > maxSamples:
		return o, fmt.Errorf("--samples must be 1-%d", maxSamples)
	case o.concurrency < 1 || o.concurrency > maxConcurrency:
		return o, fmt.Errorf("--concurrency must be 1-%d", maxConcurrency)
	case o.probes < 1 || o.probes > maxProbes:
		return o, fmt.Errorf("--probes must be 1-%d", maxProbes)
	case o.keep < 0:
		return o, errors.New("--keep must be 0 or more")
	}

	if o.put {
		if o.pushToken == "" {
			o.pushToken = strings.TrimSpace(os.Getenv("FORGEEDGE_PUSH_TOKEN"))
		}
		if o.password == "" {
			o.password = os.Getenv("FORGEEDGE_PASSWORD")
		}
		o.securePath = strings.Trim(strings.TrimSpace(o.securePath), "/")
		switch {
		case o.origin == "" || o.securePath == "":
			return o, errors.New("--put needs the Worker: --panel <panel URL>, or --origin and --secure-path")
		case o.pushToken == "" && o.password == "":
			return o, errors.New("--put needs a credential: --push-token / FORGEEDGE_PUSH_TOKEN, or --password / FORGEEDGE_PASSWORD")
		}
	}
	return o, nil
}

// splitPanelURL turns https://<host>/<secure-path>/panel into its origin and
// secure path.
func splitPanelURL(raw string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", "", fmt.Errorf("--panel must be the https:// panel URL, got %q", raw)
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) == 0 || segs[0] == "" || len(segs) > 2 || (len(segs) == 2 && segs[1] != "panel") {
		return "", "", fmt.Errorf("--panel must look like https://<host>/<secure-path>/panel, got %q", raw)
	}
	return "https://" + u.Host, segs[0], nil
}

// cleanSNI accepts a bare hostname or a pasted URL and returns the hostname.
// An IP is refused: the edge only completes a handshake for a name it serves.
func cleanSNI(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("--sni is required: your Worker's hostname, e.g. --sni edge.example.workers.dev (or pass --panel)")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("--sni %q is not a hostname", s)
		}
		s = u.Hostname()
	}
	s = dns.NormalizeDomain(s)
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("--sni must be your Worker's hostname, not an IP (%s)", s)
	}
	if err := dns.ValidateFQDN(s); err != nil {
		return "", fmt.Errorf("--sni %q is not a valid hostname", s)
	}
	return s, nil
}

func parsePorts(s string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := strconv.Atoi(f)
		if err != nil || !httpsPorts[p] {
			return nil, fmt.Errorf("--port %q: use Cloudflare's TLS ports 443 2053 2083 2087 2096 8443", f)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--port needs at least one port")
	}
	return out, nil
}

func run(ctx context.Context, o options, h hooks, stdout, stderr io.Writer) error {
	// One sample for every port, so "passed on all ports" compares like with like.
	targets, err := dns.SampleIPs(o.cidrs, o.samples)
	if err != nil {
		return err
	}
	ports := "port"
	if len(o.ports) > 1 {
		ports = "ports"
	}
	fmt.Fprintf(stderr, "scanning %d Cloudflare addresses for %s on %s %s (TLS 1.3, certificate verified)…\n",
		len(targets), o.sni, ports, joinInts(o.ports))

	res := Result{SNI: o.sni, Ports: o.ports, Sampled: len(targets)}
	for _, port := range o.ports {
		rep, err := dns.Scan(ctx, dns.ScanConfig{
			SNI: o.sni, Port: port, Addresses: targets,
			Concurrency: o.concurrency, Probes: o.probes,
			DialContext: h.dial, RootCAs: h.roots,
			// InsecureSkipVerify stays false: a handshake only counts when the
			// edge proves it is the Worker's host.
		})
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return errors.New("scan interrupted; nothing was written")
		}
		res.Reports = append(res.Reports, rep)
		fmt.Fprintf(stderr, "port %d: %d reachable over TCP, %d completed a verified handshake\n", port, rep.TCPPassed, rep.TLSPassed)
	}
	res.Survivors = rank(res.Reports, o.keep)
	if len(res.Survivors) == 0 {
		if o.asJSON {
			_ = writeJSON(stdout, res)
		}
		return errors.New("no address completed a verified handshake on every port; try other ports (--port 2053,8443), more --samples, or another --cidr")
	}

	if !o.asJSON {
		printSurvivors(stdout, stderr, res)
	}
	var putErr error
	if o.put {
		res.Written, putErr = putCleanIPs(ctx, o, h, res.Survivors)
		if putErr == nil {
			fmt.Fprintf(stderr, "wrote to %s (via %s): %d new, %d clean IPs in total — refresh the subscription in your app\n",
				res.Written.Origin, res.Written.Via, res.Written.Added, res.Written.Total)
		}
	}
	if o.asJSON {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	}
	return putErr
}

// rank keeps the addresses that passed on every scanned port, best average
// score first, then by IP for a stable order.
func rank(reports []*dns.ScanReport, keep int) []Survivor {
	type agg struct {
		n           int
		rtt         int64
		loss, score float64
	}
	byIP := map[string]*agg{}
	for _, r := range reports {
		for _, w := range r.Working() {
			a := byIP[w.IP]
			if a == nil {
				a = &agg{}
				byIP[w.IP] = a
			}
			a.n++
			a.rtt += w.AvgRTTMs
			a.loss += w.LossPct
			a.score += w.Score
		}
	}
	var out []Survivor
	for ip, a := range byIP {
		if a.n != len(reports) {
			continue
		}
		n := float64(a.n)
		out = append(out, Survivor{IP: ip, AvgRTTMs: a.rtt / int64(a.n), LossPct: a.loss / n, Score: a.score / n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score < out[j].Score
		}
		return out[i].IP < out[j].IP
	})
	if keep > 0 && len(out) > keep {
		out = out[:keep]
	}
	return out
}

// printSurvivors puts the details on stderr and only the addresses on stdout,
// so `… > ips.txt` or a pipe gets exactly the pasteable list.
func printSurvivors(stdout, stderr io.Writer, res Result) {
	scope := "on that port"
	if len(res.Ports) > 1 {
		scope = "on every port"
	}
	fmt.Fprintf(stderr, "\n%d best addresses that passed %s (average handshake, loss):\n", len(res.Survivors), scope)
	for _, s := range res.Survivors {
		fmt.Fprintf(stderr, "  %-15s  %5d ms  %3.0f%% loss\n", s.IP, s.AvgRTTMs, s.LossPct)
	}
	fmt.Fprintln(stderr, "\nPaste these into the panel's clean-IP field (one per line) or the bot's clean-IP input:")
	for _, s := range res.Survivors {
		fmt.Fprintln(stdout, s.IP)
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func joinInts(ns []int) string {
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}
