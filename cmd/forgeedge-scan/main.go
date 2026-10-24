// Command forgeedge-scan finds Cloudflare edge addresses that work from the
// network it runs on — the user's own device and connection, inside the
// network that censors them — for their ForgeEdge Worker, and can write them
// into the Worker's cleanIPs. It is `forgectl cleanip scan` as a small
// standalone binary that builds for Windows, macOS, Linux and Android:
//
//	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o forgeedge-scan.exe ./cmd/forgeedge-scan
//
// Run `forgeedge-scan -h` for the flags.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/forgepanel/forgepanel/internal/cleanscan"
	"github.com/forgepanel/forgepanel/internal/edge"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "scan" { // the forgectl spelling works too
		args = args[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := cleanscan.Main(ctx, "forgeedge-scan", args, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "forgeedge-scan:", err)
		if e, ok := edge.AsError(err); ok && e.Remediation != "" {
			fmt.Fprintln(os.Stderr, "  →", e.Remediation)
		}
		os.Exit(1)
	}
}
