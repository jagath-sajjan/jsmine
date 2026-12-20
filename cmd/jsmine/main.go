// Command jsmine mines JavaScript files for attack surface using static
// analysis only. It is intended for authorized security testing only.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/jagath-sajjan/jsmine/internal/cli"
)

// Build metadata injected via -ldflags at build time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := cli.Execute(ctx, os.Args[1:], cli.Options{
		BuildInfo: cli.BuildInfo{
			Version: version,
			Commit:  commit,
			Date:    date,
		},
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
	os.Exit(code)
}
