// Command jsmine mines JavaScript files for attack surface using static
// analysis only. It is intended for authorized security testing only.
package main

import (
	"fmt"
	"io"
	"os"
)

// Build metadata injected via -ldflags at build time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

const usageText = `jsmine - static JavaScript attack-surface miner

WARNING: For authorized security testing only. Only scan targets you have
explicit permission to test.

Usage:
  jsmine version        Print build version information
  jsmine -h, --help     Show this help message
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, version, commit, date))
}

func run(args []string, stdout, stderr io.Writer, ver, rev, buildDate string) int {
	if len(args) == 0 {
		_, err := io.WriteString(stderr, usageText)
		if err != nil {
			return exitError
		}
		return exitUsage
	}

	switch args[0] {
	case "version", "--version", "-v":
		if len(args) > 1 {
			_, _ = fmt.Fprintf(stderr, "jsmine: unexpected argument %q for version command\n", args[1])
			return exitUsage
		}
		if _, err := fmt.Fprintf(stdout, "jsmine %s (commit: %s, built: %s)\n", ver, rev, buildDate); err != nil {
			_, _ = fmt.Fprintf(stderr, "jsmine: write output: %v\n", err)
			return exitError
		}
		return exitOK
	case "help", "--help", "-h":
		if _, err := io.WriteString(stdout, usageText); err != nil {
			_, _ = fmt.Fprintf(stderr, "jsmine: write output: %v\n", err)
			return exitError
		}
		return exitOK
	default:
		_, _ = fmt.Fprintf(stderr, "jsmine: unknown command %q\n\n%s", args[0], usageText)
		return exitUsage
	}
}
