// Command forgeedge-bot is a standalone Telegram bot that deploys and manages
// ForgeEdge Cloudflare Workers over chat. It is separate from the panel — its
// own process, its own encrypted state — but reuses the panel's internal/edge
// engine, so a Worker it deploys is identical to one the panel deploys.
//
// Configuration is three environment variables:
//
//	FORGEEDGE_BOT_TOKEN   the @BotFather token (required)
//	FORGEEDGE_BOT_OWNER   your Telegram numeric id — the root approver (required)
//	FORGEEDGE_BOT_DATA    state directory (default /var/lib/forgeedge-bot)
//	FORGEEDGE_RELAYS      optional comma/space-separated host:port SNI relays;
//	                      every Worker this bot deploys is pointed at them so
//	                      Cloudflare-hosted destinations are reachable. Empty
//	                      leaves the Worker's built-in default (public NAT64).
//	FORGEEDGE_GATE_CHANNEL optional Telegram channel (e.g. @yourchannel); when
//	                      set, only its members may use the bot and leaving it
//	                      cuts access and takes their Workers down. The bot must
//	                      be an ADMIN of the channel to read membership.
//	FORGEEDGE_BACKEND_URLS optional exit pool: comma/space-separated wss://
//	                      endpoints, one per server (e.g. a Cloudflare Tunnel
//	                      hostname each). Each Worker pins every client to one
//	                      server and fails over to the next. Set with
//	                      FORGEEDGE_SHARED_UUID to route ALL traffic of every
//	                      deployed Worker out through those servers.
//	FORGEEDGE_BACKEND_URL  the older single-endpoint form of the above.
//	FORGEEDGE_BACKEND_STRICT "0" to let Workers fall back to a Cloudflare exit when
//	                      every server is down; the default (strict) never does.
//	FORGEEDGE_SHARED_UUID  the one VLESS UUID the shared backend accepts; forced
//	                      onto every Worker so a single backend serves them all.
//	FORGEEDGE_SHARED_TROJAN the one Trojan password the shared backend accepts;
//	                      forced onto every Worker so Trojan (not just VLESS) exits
//	                      through the shared backend. Leave empty to advertise
//	                      VLESS only through the backend.
//
// Each approved user brings their own Cloudflare credentials with /cf and
// manages only their own Workers.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/forgepanel/forgepanel/internal/edgebot"
	"github.com/forgepanel/forgepanel/internal/version"
)

func main() {
	if versionRequested(os.Args[1:]) {
		fmt.Println(version.String("forgeedge-bot"))
		return
	}

	token := strings.TrimSpace(os.Getenv("FORGEEDGE_BOT_TOKEN"))
	if token == "" {
		fatal("set FORGEEDGE_BOT_TOKEN to your @BotFather bot token")
	}
	owner, err := strconv.ParseInt(strings.TrimSpace(os.Getenv("FORGEEDGE_BOT_OWNER")), 10, 64)
	if err != nil || owner == 0 {
		fatal("set FORGEEDGE_BOT_OWNER to your Telegram numeric id (get it from @userinfobot)")
	}

	dataDir := strings.TrimSpace(os.Getenv("FORGEEDGE_BOT_DATA"))
	if dataDir == "" {
		dataDir = "/var/lib/forgeedge-bot"
	}
	store, err := edgebot.Open(dataDir, owner)
	if err != nil {
		fatal(err.Error())
	}

	// The exit pool: FORGEEDGE_BACKEND_URLS (one wss:// endpoint per server), or
	// the older single FORGEEDGE_BACKEND_URL. Strict by default — every Worker's
	// traffic exits only through the operator's servers, never a Cloudflare IP.
	pool := edgebot.ParseRelays(os.Getenv("FORGEEDGE_BACKEND_URLS"))
	if len(pool) == 0 {
		pool = edgebot.ParseRelays(os.Getenv("FORGEEDGE_BACKEND_URL"))
	}
	strict := true
	switch strings.ToLower(strings.TrimSpace(os.Getenv("FORGEEDGE_BACKEND_STRICT"))) {
	case "0", "false", "no", "off":
		strict = false
	}
	ops := edgebot.NewOpsFull(edgebot.OpsConfig{
		Relays: edgebot.ParseRelays(os.Getenv("FORGEEDGE_RELAYS")),
		Backend: edgebot.BackendSeed{
			URLs:   pool,
			UUID:   strings.TrimSpace(os.Getenv("FORGEEDGE_SHARED_UUID")),
			Trojan: strings.TrimSpace(os.Getenv("FORGEEDGE_SHARED_TROJAN")),
			Strict: strict,
		},
	})

	// "forgeedge-bot rollout": the owner's "update every Worker" as a one-shot
	// command, for running from a shell beside the live bot (it only reads the
	// state file). The report goes to stdout, not Telegram.
	if len(os.Args) > 1 && os.Args[1] == "rollout" {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		fmt.Println(edgebot.Rollout(ctx, store, ops))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "heal" {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		fmt.Println(edgebot.HealReport(ctx, store, ops))
		return
	}

	bot := edgebot.New(token, store, ops)
	bot.SetGateChannel(os.Getenv("FORGEEDGE_GATE_CHANNEL"))
	// Auto-heal sweep interval in minutes (default 20; 0 disables). A stuck
	// isolate (Cloudflare error 1101) cannot repair itself, so an external probe
	// recreates it. Keep it modest — one probe per Worker per sweep.
	if v := strings.TrimSpace(os.Getenv("FORGEEDGE_HEAL_MINUTES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			bot.SetHealthEvery(time.Duration(n) * time.Minute)
		}
	}

	// "forgeedge-bot unban-members": approve every blocked user who is in the
	// gate channel and restore their Workers. It WRITES the state file, so run
	// it only while the service is stopped.
	if len(os.Args) > 1 && os.Args[1] == "unban-members" {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		fmt.Println(bot.UnbanMembers(ctx))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := bot.Run(ctx); err != nil && ctx.Err() == nil {
		fatal(err.Error())
	}
}

func versionRequested(args []string) bool {
	for _, a := range args {
		switch a {
		case "-v", "--version", "version":
			return true
		}
	}
	return false
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "forgeedge-bot: "+msg)
	os.Exit(2)
}
