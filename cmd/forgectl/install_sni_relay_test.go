package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	sniRelayScript = "../../scripts/install-sni-relay.sh"
	sniRelayUnit   = "../../packaging/systemd/forgeedge-sni-relay.service"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSNIRelayInstallerIsValidShell(t *testing.T) {
	if out, err := exec.Command("bash", "-n", sniRelayScript).CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v: %s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck not installed")
	}
	if out, err := exec.Command("shellcheck", sniRelayScript).CombinedOutput(); err != nil {
		t.Fatalf("shellcheck: %s", out)
	}
}

// A pinned version, a checksum for every architecture it maps, and the check
// happens before tar ever reads the download.
func TestSNIRelayInstallerPinsAndVerifiesGost(t *testing.T) {
	s := readFile(t, sniRelayScript)
	if !regexp.MustCompile(`(?m)^GOST_VERSION="\d+\.\d+\.\d+"$`).MatchString(s) {
		t.Error("gost version is not pinned to an exact release")
	}
	for _, arch := range []string{"amd64", "arm64", "armv7"} {
		if !regexp.MustCompile(`\[` + arch + `\]="[0-9a-f]{64}"`).MatchString(s) {
			t.Errorf("no sha256 pinned for %s", arch)
		}
	}
	if !strings.Contains(s, "sha256sum -c") {
		t.Error("the download is never checked with sha256sum -c")
	}
	verify, untar := strings.Index(s, `verify_tarball "$TGZ"`), strings.Index(s, `tar -xzf "$TGZ"`)
	if verify < 0 || untar < 0 || verify > untar {
		t.Error("the tarball must be verified before it is unpacked")
	}
}

// The installer writes the unit from a heredoc; it must be the packaged file.
func TestSNIRelayUnitMatchesThePackagedOne(t *testing.T) {
	s := readFile(t, sniRelayScript)
	start := strings.Index(s, "cat <<'UNIT'\n")
	end := strings.Index(s, "\nUNIT\n")
	if start < 0 || end < start {
		t.Fatal("unit heredoc not found in the installer")
	}
	embedded := s[start+len("cat <<'UNIT'\n") : end+1]
	if embedded != readFile(t, sniRelayUnit) {
		t.Fatal("the installer's unit drifted from packaging/systemd/forgeedge-sni-relay.service")
	}
}

func TestSNIRelayUnitIsUnprivilegedAndFenced(t *testing.T) {
	u := readFile(t, sniRelayUnit)
	user := regexp.MustCompile(`(?m)^User=(\S+)$`).FindStringSubmatch(u)
	if user == nil || user[1] == "root" || user[1] == "0" {
		t.Fatalf("the relay must run as a non-root User=, got %v", user)
	}
	for _, want := range []string{
		"DynamicUser=yes", "NoNewPrivileges=true",
		"ExecStart=/usr/local/lib/forgeedge-sni-relay/gost -C /etc/forgeedge-sni-relay/relay.yaml",
		"SyslogIdentifier=forgeedge-sni-relay",
	} {
		if !strings.Contains(u, want+"\n") {
			t.Errorf("unit lacks %s", want)
		}
	}
	deny := regexp.MustCompile(`(?m)^IPAddressDeny=(.+)$`).FindStringSubmatch(u)
	if deny == nil {
		t.Fatal("no IPAddressDeny=: the relay could reach loopback and private networks")
	}
	for _, want := range []string{"localhost", "link-local", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		if !strings.Contains(deny[1], want) {
			t.Errorf("IPAddressDeny lacks %s", want)
		}
	}
}

// dryRun runs the installer with fake uname and ip on PATH, so the
// architecture map and the address handling are exercised on any machine.
func dryRun(t *testing.T, machine, ipOut string, args ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("uname", "echo "+machine+"\n")
	write("ip", "cat <<'EOF'\n"+ipOut+"EOF\n")
	cmd := exec.Command("bash", append([]string{sniRelayScript, "--dry-run"}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const fakePublicIP = "2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0\n" +
	"2: eth0    inet6 2001:db8::10/64 scope global\n"

func TestSNIRelayInstallerMapsEveryArchitecture(t *testing.T) {
	s := readFile(t, sniRelayScript)
	for machine, arch := range map[string]string{"x86_64": "amd64", "aarch64": "arm64", "armv7l": "armv7"} {
		out, err := dryRun(t, machine, fakePublicIP)
		if err != nil {
			t.Fatalf("%s: %v\n%s", machine, err, out)
		}
		if !strings.Contains(out, "gost_") || !strings.Contains(out, "_linux_"+arch+".tar.gz") {
			t.Errorf("%s should map to %s:\n%s", machine, arch, out)
		}
		sha := regexp.MustCompile(`\[` + arch + `\]="([0-9a-f]{64})"`).FindStringSubmatch(s)
		if sha == nil || !strings.Contains(out, sha[1]) {
			t.Errorf("%s: the dry run does not use the pinned %s checksum", machine, arch)
		}
	}
	if out, err := dryRun(t, "mips", fakePublicIP); err == nil || !strings.Contains(out, "unsupported architecture") {
		t.Errorf("an unmapped architecture must fail loudly, got %v:\n%s", err, out)
	}
}

func TestSNIRelayInstallerPrintsTheProxyIPEntry(t *testing.T) {
	out, err := dryRun(t, "x86_64", fakePublicIP)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"type: sni", "whitelist: true", `- "*:443"`, `- "*:80"`, `addr: ":15443"`,
		"if $programname == 'forgeedge-sni-relay' then stop",
		"    203.0.113.10:15443\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	self := regexp.MustCompile(`(?m)^IPAddressDeny=(.+)$`).FindStringSubmatch(out)
	if self == nil || !strings.Contains(self[1], "203.0.113.10") || !strings.Contains(self[1], "2001:db8::10") {
		t.Errorf("the drop-in must deny the machine's own addresses: %v", self)
	}

	out, err = dryRun(t, "x86_64", fakePublicIP, "--port", "2053", "--host", "2001:db8::1")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, `addr: ":2053"`) || !strings.Contains(out, "    [2001:db8::1]:2053\n") ||
		!strings.Contains(out, "2001:db8::1\n") {
		t.Errorf("--port/--host not applied:\n%s", out)
	}

	// Behind NAT the machine only knows a private address: say so, never print it.
	out, err = dryRun(t, "x86_64", "2: eth0    inet 10.0.0.5/24 scope global eth0\n")
	if err != nil || !strings.Contains(out, "--host") || strings.Contains(out, "10.0.0.5:15443") {
		t.Errorf("a NAT'd machine should be told to pass --host: %v\n%s", err, out)
	}
}

func TestSNIRelayInstallerRefusesBadInput(t *testing.T) {
	bogus := filepath.Join(t.TempDir(), "gost.tar.gz")
	if err := os.WriteFile(bogus, []byte("not gost"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"checksum mismatch": {"--tarball", bogus},
		"--port must be":    {"--port", "70000"},
		"--host must be":    {"--host", "a;rm -rf /"},
		"needs a value":     {"--port"},
		"unknown option":    {"--bogus"},
	}
	for want, args := range cases {
		out, err := dryRun(t, "x86_64", fakePublicIP, args...)
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("%v: want failure %q, got %v:\n%s", args, want, err, out)
		}
	}
}
