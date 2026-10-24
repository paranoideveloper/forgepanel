# Reaching Cloudflare-hosted destinations (proxyIP relay)

A Cloudflare Worker's `connect()` to a **Cloudflare-owned IP is refused**. Since a
large slice of the web sits behind Cloudflare, those destinations are unreachable
*through the edge* unless the Worker relays them via a host that is **not** on
Cloudflare's network.

ForgeEdge has two escape hatches (policy in `src/protocols/retry.ts`, sockets in
`src/protocols/outbound.ts`). They are used when a direct connection fails before
returning a byte (refused, a failed write, a read error, or zero bytes), and up
front, with no direct dial, for destinations known to be on Cloudflare: the
Worker's own host, `*.workers.dev`, `*.pages.dev` and literals in Cloudflare's
ranges. Traffic to everything else that connects is untouched. The retry races
every candidate at once and keeps whichever answers first.

- **`nat64`** (the default) — dial an IPv6 literal that a public NAT64 gateway
  translates back to the real IPv4. Zero infrastructure. Any single public gateway
  is unreliable, so the Worker fans the destination across every prefix in
  `nat64Prefixes` and keeps the first that returns bytes; a dead gateway costs one
  short deadline instead of a long hang. Which gateways answer depends on the
  Worker's edge location.
- **`proxyip`** — relay through a host you run. This is the reliable option.

## The reliable option: an SNI-routing relay

Run a small SNI proxy on any non-Cloudflare box with a public IP and an open port.
It peeks the TLS ClientHello's SNI and forwards the raw stream to `<SNI>:443`. It
terminates nothing, so it needs no certificate.

`scripts/install-sni-relay.sh` sets one up with
[gost](https://github.com/go-gost/gost) v3:

```sh
sudo scripts/install-sni-relay.sh                  # listens on :15443
sudo scripts/install-sni-relay.sh --port 2053 --host 203.0.113.10
scripts/install-sni-relay.sh --dry-run             # show the plan, change nothing
sudo scripts/install-sni-relay.sh --uninstall
```

It ends by printing the entry to paste, e.g. `203.0.113.10:15443`.

What it installs, and why:

- **A pinned gost release, checksum-verified.** The version and the sha256 of each
  tarball (amd64, arm64, armv7) are written into the script, taken from the
  release's own `checksums.txt`. A mismatch installs nothing. `--tarball <file>`
  installs from a copy you downloaded yourself; it is verified the same way.
- **An unprivileged service.** `packaging/systemd/forgeedge-sni-relay.service`
  runs gost as a systemd dynamic user. Its only capability is the one that lets
  a relay bind a port below 1024.
- **Web ports only.** gost's `sni` handler also accepts plain HTTP and dials
  whatever the `Host:` header names, port included. On its own that makes the
  relay an open proxy to any service, and a request naming the relay itself
  loops until the machine runs out of file descriptors. The config whitelists
  `*:80` and `*:443`, which is all the Worker ever needs: TLS to 443, plain HTTP
  to 80.
- **Never this machine or its private networks.** The unit's `IPAddressDeny=`
  refuses loopback, link-local and the private ranges, and a drop-in adds the
  machine's own addresses. The kernel checks this per packet after DNS, so a
  hostname that resolves to a private address is refused too. Because loopback is
  denied, the relay resolves names through public DNS instead of the
  `127.0.0.53` stub. Behind NAT, pass `--host <public-ip>` so the public address
  is denied as well.
- **Quiet logs.** gost writes a line for every failed or refused connection. The
  unit tags it `forgeedge-sni-relay` and rate-limits it, and
  `/etc/rsyslog.d/00-forgeedge-sni-relay.conf` keeps it out of `/var/log/syslog`,
  which an internet-facing relay would otherwise fill.
- If `ufw` is active, the port is allowed.

Verify it from **another** machine (the relay refuses its own host by design). It
should print the destination's real certificate:

```sh
echo | openssl s_client -connect 203.0.113.10:15443 -servername www.cloudflare.com 2>/dev/null | grep 'CN ='
```

Then point the Worker at it, in the panel (Proxy IP mode `proxyip`, one relay per
line), with the bot's proxy IP button, or directly in KV `forgeedge:config`:

```json
{ "proxyIPMode": "proxyip", "proxyIPs": ["203.0.113.10:15443"] }
```

A bot operator can seed every Worker the bot deploys with `FORGEEDGE_RELAYS`
(comma-separated `host:port`, see `cmd/forgeedge-bot/main.go`). Several relays are
raced like NAT64 gateways, so one going down costs nothing.

The Worker connects to `203.0.113.10:15443`, sends the client's ClientHello, and
the relay forwards it to the real destination. `Worker → relay` and `relay → CF`
are both ordinary connections; only `Worker → CF-IP` is the refused one.

> The default ships `proxyIPMode: 'nat64'` with `proxyIPs: []`. A relay is
> operator infrastructure, not something to hardcode for everyone.
