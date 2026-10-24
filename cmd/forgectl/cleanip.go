package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/forgepanel/forgepanel/internal/cleanscan"
)

// cmdCleanIP is `forgectl cleanip scan`: find Cloudflare edge addresses that
// work from the network this runs on, and optionally write them into a
// Worker's cleanIPs (see internal/cleanscan). The same scanner ships as the
// standalone forgeedge-scan binary for the platforms forgectl does not build on.
func cmdCleanIP(args []string) error {
	if len(args) == 0 || args[0] != "scan" {
		return fmt.Errorf("usage: forgectl cleanip scan --sni <worker-host> [flags]  (forgectl cleanip scan -h lists them)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return cleanscan.Main(ctx, "forgectl cleanip scan", args[1:], os.Stdout, os.Stderr)
}
