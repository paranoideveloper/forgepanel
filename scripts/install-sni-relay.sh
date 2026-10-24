#!/usr/bin/env bash
#
# Install an SNI relay for ForgeEdge's proxyIP mode.
#
# WHY. A Cloudflare Worker cannot connect() to an address on Cloudflare's own
# network, so every destination hosted there is out of reach through the edge.
# In proxyip mode the Worker retries such a connection through a relay on a
# machine that is NOT on Cloudflare: the relay reads the server name from the
# TLS ClientHello (or the Host header of plain HTTP) and forwards the raw stream
# there. It terminates nothing and needs no certificate.
#
# WHAT THIS GUARANTEES.
#
#   * gost is pinned to one release, and the tarball is checked against the
#     sha256 that release publishes in its checksums.txt BEFORE it is unpacked;
#     a mismatch installs nothing;
#   * the relay runs under systemd as an unprivileged dynamic user;
#   * it forwards only to ports 80 and 443, and never to this machine, its
#     loopback or its private networks, so it is neither an SSRF hole nor able
#     to loop into itself;
#   * gost's one-line-per-connection log stays out of /var/log/syslog.
#
# Usage:
#   sudo scripts/install-sni-relay.sh [--port 15443] [--host <public ip or name>]
#   sudo scripts/install-sni-relay.sh --tarball gost_3.2.6_linux_amd64.tar.gz  # offline
#   scripts/install-sni-relay.sh --dry-run [--port …] [--host …] [--tarball …]
#   sudo scripts/install-sni-relay.sh --uninstall
#
# It prints the host:port to paste into the Worker's proxyIPs.
#
set -euo pipefail

GOST_VERSION="3.2.6"
# From https://github.com/go-gost/gost/releases/download/v3.2.6/checksums.txt
declare -A GOST_SHA256=(
  [amd64]="b39037b0380ea001fb3c0c28441c2e10bfc694f90682739a65b53e55dce5238b"
  [arm64]="f674c8f4a033dc1dfd4f0d5e9602fbe5b0d0f81307bf3794f44b5b5d6d622eae"
  [armv7]="d0a2c0c3c8ac9ef0a7f8fc0fb1f75d1b5dec98c17d5d8680380d270f6358176e"
)

NAME="forgeedge-sni-relay"
LIB_DIR="/usr/local/lib/${NAME}"
CONF_DIR="/etc/${NAME}"
UNIT="/etc/systemd/system/${NAME}.service"
DROPIN_DIR="/etc/systemd/system/${NAME}.service.d"
RSYSLOG_RULE="/etc/rsyslog.d/00-${NAME}.conf"

PORT=15443
HOST=""
TARBALL=""
DRY_RUN=0
UNINSTALL=0

say() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install-sni-relay.sh [--port N] [--host ADDR] [--tarball FILE] [--dry-run]
       install-sni-relay.sh --uninstall

  --port N        listen port (default 15443)
  --host ADDR     this server's public IP or name, for the printed proxyIPs
                  entry (default: its first public interface address)
  --tarball FILE  install from a local gost release tarball (still verified)
  --dry-run       print what would be installed and change nothing
  --uninstall     stop the relay and remove everything this script installed
EOF
}

need_value() { [ -n "${2:-}" ] || die "$1 needs a value (see --help)"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --port) need_value "$1" "${2:-}"; PORT="$2"; shift 2 ;;
    --port=*) PORT="${1#*=}"; shift ;;
    --host) need_value "$1" "${2:-}"; HOST="$2"; shift 2 ;;
    --host=*) HOST="${1#*=}"; shift ;;
    --tarball) need_value "$1" "${2:-}"; TARBALL="$2"; shift 2 ;;
    --tarball=*) TARBALL="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

# --- validation (everything below is written into config files) ------------

case "$PORT" in
  ''|*[!0-9]*) die "--port must be a number, got '${PORT}'" ;;
esac
PORT=$((10#$PORT))
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  die "--port must be 1-65535, got ${PORT}"
fi

HOST="${HOST#[}"
HOST="${HOST%]}"
if [ -n "$HOST" ] && ! [[ "$HOST" =~ ^[A-Za-z0-9.:-]+$ ]]; then
  die "--host must be an IP address or a host name, got '${HOST}'"
fi

# uname -m → the gost release's architecture name. armv8l is a 32-bit userland
# on a 64-bit CPU, which runs the armv7 build.
arch_of() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    armv7l|armv7|armv8l) echo armv7 ;;
    *) return 1 ;;
  esac
}

# --- this machine's addresses ------------------------------------------------

own_addresses() {
  command -v ip >/dev/null 2>&1 || return 0
  ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sort -u
}

is_private4() {
  case "$1" in
    10.*|127.*|169.254.*|192.168.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
  esac
  return 1
}

# public_host is what the Worker should dial: --host, else the first public
# IPv4 on an interface, else the first global IPv6. Empty when the machine sits
# behind NAT and only knows its private address.
public_host() {
  if [ -n "$HOST" ]; then
    echo "$HOST"
    return
  fi
  local a
  for a in $(own_addresses); do
    case "$a" in *:*) continue ;; esac
    if ! is_private4 "$a"; then
      echo "$a"
      return
    fi
  done
  for a in $(own_addresses); do
    case "$a" in
      fc*|fd*|fe80:*) continue ;;
      *:*) echo "$a"; return ;;
    esac
  done
}

# relay_entry formats host:port the way proxyIPs expects (IPv6 in brackets).
relay_entry() {
  case "$1" in
    *:*) echo "[$1]:${PORT}" ;;
    *) echo "$1:${PORT}" ;;
  esac
}

# --- the files ---------------------------------------------------------------

write_config() {
  cat <<EOF
# Written by install-sni-relay.sh. Re-run it to change the port.
services:
  - name: ${NAME}
    addr: ":${PORT}"
    resolver: public-dns
    bypass: web-ports-only
    handler:
      type: sni
    listener:
      type: tcp
bypasses:
  # The Worker only ever relays HTTPS (443) and plain HTTP (80). Refusing every
  # other port stops the relay being an open proxy to arbitrary services, and a
  # request naming the relay's own port from looping back into it.
  - name: web-ports-only
    whitelist: true
    matchers:
      - "*:80"
      - "*:443"
resolvers:
  # The unit denies loopback, so the system's 127.0.0.53 stub resolver is out of
  # reach; resolve directly instead.
  - name: public-dns
    nameservers:
      - addr: "udp://1.1.1.1:53"
      - addr: "udp://8.8.8.8:53"
      - addr: "udp://[2606:4700:4700::1111]:53"
log:
  level: error
  format: text
  output: stderr
EOF
}

# Kept byte-identical to packaging/systemd/forgeedge-sni-relay.service; a test
# compares the two.
write_unit() {
  cat <<'UNIT'
[Unit]
Description=ForgeEdge SNI relay (gost) — lets a Worker reach Cloudflare-hosted sites
After=network-online.target
Wants=network-online.target

# Installed by scripts/install-sni-relay.sh, which keeps a byte-identical copy;
# see deploy/cloudflare/forgeedge/docs/PROXYIP_RELAY.md. The listen port and the
# forwarding rules live in /etc/forgeedge-sni-relay/relay.yaml, and the
# machine's own addresses are denied by a drop-in the installer writes.

[Service]
Type=simple
ExecStart=/usr/local/lib/forgeedge-sni-relay/gost -C /etc/forgeedge-sni-relay/relay.yaml
Restart=always
RestartSec=3
LimitNOFILE=65536

# Unprivileged: a systemd-managed dynamic user with no shell and no home. The
# one capability is there only so a relay on a port below 1024 can bind.
DynamicUser=yes
User=forgeedge-relay
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true

# The relay dials whatever a ClientHello (or a plain-HTTP Host header) names.
# Without this it reaches this machine's loopback services and private
# networks, and a request naming the relay itself loops until the box runs out
# of file descriptors. Checked per packet by the kernel, after DNS, so a name
# that resolves to a private address is refused too.
IPAddressDeny=localhost link-local multicast 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 fc00::/7

# gost writes a line for every failed or refused connection. Tag it so the
# rsyslog rule can keep it out of /var/log/syslog, and cap the journal rate.
SyslogIdentifier=forgeedge-sni-relay
LogRateLimitIntervalSec=30s
LogRateLimitBurst=200

[Install]
WantedBy=multi-user.target
UNIT
}

# The drop-in adds this machine's public addresses to the deny list. It must
# never contain an empty IPAddressDeny= line: in systemd that RESETS the list,
# which would silently drop the loopback and private-network protection.
write_dropin() {
  local -a addrs
  mapfile -t addrs < <(own_addresses)
  # --host joins the list only as an address literal; a name is not valid here.
  if [[ "$HOST" =~ ^[0-9]+(\.[0-9]+){3}$ || "$HOST" == *:* ]]; then
    addrs+=("$HOST")
  fi
  echo "# Written by install-sni-relay.sh: this machine's own addresses, so a"
  echo "# request naming the relay itself is refused instead of looping."
  echo "[Service]"
  if [ "${#addrs[@]}" -gt 0 ]; then
    echo "IPAddressDeny=${addrs[*]}"
  fi
}

write_rsyslog() {
  echo "# Written by install-sni-relay.sh: gost logs one line per connection."
  echo "if \$programname == '${NAME}' then stop"
}

# --- actions -----------------------------------------------------------------

verify_tarball() {
  local file="$1" want="$2"
  [ -f "$file" ] || die "no such file: ${file}"
  if ! echo "${want}  ${file}" | sha256sum -c --status -; then
    die "checksum mismatch for $(basename "$file"): expected sha256 ${want} (gost v${GOST_VERSION}, ${ARCH}). Refusing to install."
  fi
  say "sha256 verified: $(basename "$file")"
}

print_result() {
  local host entry
  host="$(public_host)"
  echo
  if [ -n "$host" ]; then
    entry="$(relay_entry "$host")"
    echo "Paste this into the Worker's proxyIPs (with proxyIPMode: proxyip):"
    echo
    echo "    ${entry}"
    echo
    echo "Check it from ANOTHER machine — this one is refused by design:"
    echo "    echo | openssl s_client -connect ${entry} -servername www.cloudflare.com 2>/dev/null | grep 'CN ='"
  else
    echo "No public address found on this machine's interfaces (it is probably"
    echo "behind NAT). Re-run with --host <public-ip> so it is denied to the relay"
    echo "too, then paste <public-ip>:${PORT} into the Worker's proxyIPs."
  fi
}

open_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw allow "${PORT}/tcp" comment "${NAME}" >/dev/null
    say "ufw: allowed ${PORT}/tcp"
  fi
}

do_uninstall() {
  if [ "$DRY_RUN" = 1 ]; then
    say "would remove: ${UNIT} ${DROPIN_DIR} ${CONF_DIR} ${LIB_DIR} ${RSYSLOG_RULE}"
    exit 0
  fi
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
  local port=""
  if [ -f "${CONF_DIR}/relay.yaml" ]; then
    port="$(sed -n 's/^ *addr: ":\([0-9]*\)"$/\1/p' "${CONF_DIR}/relay.yaml" | head -1)"
  fi
  systemctl disable --now "$NAME" >/dev/null 2>&1 || true
  rm -f "$UNIT" "$RSYSLOG_RULE"
  rm -rf "$DROPIN_DIR" "$CONF_DIR" "$LIB_DIR"
  systemctl daemon-reload
  systemctl try-restart rsyslog >/dev/null 2>&1 || true
  if [ -n "$port" ] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw delete allow "${port}/tcp" >/dev/null 2>&1 || true
  fi
  say "removed the SNI relay"
  exit 0
}

if [ "$UNINSTALL" = 1 ]; then
  do_uninstall
fi

ARCH="$(arch_of)" || die "unsupported architecture $(uname -m): gost builds are pinned for amd64, arm64 and armv7"
SHA="${GOST_SHA256[$ARCH]}"
ASSET="gost_${GOST_VERSION}_linux_${ARCH}.tar.gz"
URL="https://github.com/go-gost/gost/releases/download/v${GOST_VERSION}/${ASSET}"

if [ "$DRY_RUN" = 1 ]; then
  say "gost v${GOST_VERSION} for ${ARCH}: ${ASSET}"
  say "sha256 ${SHA}"
  say "from ${URL}"
  if [ -n "$TARBALL" ]; then
    verify_tarball "$TARBALL" "$SHA"
  fi
  say "would write ${CONF_DIR}/relay.yaml:"
  write_config
  say "would write ${UNIT} and ${DROPIN_DIR}/10-own-addresses.conf:"
  write_dropin
  say "would write ${RSYSLOG_RULE}:"
  write_rsyslog
  print_result
  exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root (sudo), or try --dry-run"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -n "$TARBALL" ]; then
  TGZ="$TARBALL"
else
  command -v curl >/dev/null 2>&1 || die "curl is required (or pass --tarball)"
  TGZ="${WORK}/${ASSET}"
  say "downloading gost v${GOST_VERSION} (${ARCH})"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TGZ" "$URL" || die "download failed: ${URL}"
fi
# Verified before tar ever reads it.
verify_tarball "$TGZ" "$SHA"
tar -xzf "$TGZ" -C "$WORK" gost || die "the tarball has no gost binary"

install -d -m 0755 "$LIB_DIR" "$CONF_DIR" "$DROPIN_DIR"
install -m 0755 "${WORK}/gost" "${LIB_DIR}/gost"
write_config > "${CONF_DIR}/relay.yaml"
chmod 0644 "${CONF_DIR}/relay.yaml"
write_unit > "$UNIT"
write_dropin > "${DROPIN_DIR}/10-own-addresses.conf"
if [ -d /etc/rsyslog.d ]; then
  write_rsyslog > "$RSYSLOG_RULE"
  systemctl try-restart rsyslog >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl enable "$NAME" >/dev/null 2>&1 || die "systemctl enable ${NAME} failed"
systemctl restart "$NAME" || true
sleep 1
systemctl is-active --quiet "$NAME" || die "the relay did not start — see: journalctl -u ${NAME} -n 50"
open_firewall

say "SNI relay running on port ${PORT} (gost v${GOST_VERSION}, unprivileged)"
print_result
