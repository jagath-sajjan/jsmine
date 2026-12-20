package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/cli"
)

func TestMainExecuteSmoke(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		wantCode       int
		wantStdoutPart string
		wantStderrPart string
	}{
		{
			name:           "version",
			args:           []string{"version"},
			wantCode:       cli.ExitOK,
			wantStdoutPart: "jsmine dev (commit: none, built: unknown)",
		},
		{
			name:           "help includes authorized notice",
			args:           []string{"--help"},
			wantCode:       cli.ExitOK,
			wantStdoutPart: "authorized security testing only",
		},
		{
			name:           "unknown command",
			args:           []string{"bogus"},
			wantCode:       cli.ExitUsage,
			wantStderrPart: "unknown command",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := cli.Execute(context.Background(), tc.args, cli.Options{
				BuildInfo: cli.BuildInfo{Version: version, Commit: commit, Date: date},
				Stdin:     strings.NewReader(""),
				Stdout:    &stdout,
				Stderr:    &stderr,
			})
			if got != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr=%q)", got, tc.wantCode, stderr.String())
			}
			if tc.wantStdoutPart != "" && !strings.Contains(stdout.String(), tc.wantStdoutPart) {
				t.Errorf("stdout %q missing %q", stdout.String(), tc.wantStdoutPart)
			}
			if tc.wantStderrPart != "" && !strings.Contains(stderr.String(), tc.wantStderrPart) {
				t.Errorf("stderr %q missing %q", stderr.String(), tc.wantStderrPart)
			}
		})
	}
}
