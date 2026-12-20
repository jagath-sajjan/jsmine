package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		wantCode       int
		wantStdoutPart string
		wantStderrPart string
		wantEmptyOut   bool
		wantEmptyErr   bool
	}{
		{
			name:           "version subcommand",
			args:           []string{"version"},
			wantCode:       exitOK,
			wantStdoutPart: "jsmine 1.2.3 (commit: abc1234, built: 2026-12-20T00:00:00Z)\n",
			wantEmptyErr:   true,
		},
		{
			name:           "version flag",
			args:           []string{"--version"},
			wantCode:       exitOK,
			wantStdoutPart: "jsmine 1.2.3 (commit: abc1234, built: 2026-12-20T00:00:00Z)\n",
			wantEmptyErr:   true,
		},
		{
			name:           "short version flag",
			args:           []string{"-v"},
			wantCode:       exitOK,
			wantStdoutPart: "jsmine 1.2.3",
			wantEmptyErr:   true,
		},
		{
			name:           "version unexpected arg",
			args:           []string{"version", "extra"},
			wantCode:       exitUsage,
			wantEmptyOut:   true,
			wantStderrPart: "unexpected argument",
		},
		{
			name:           "help flag includes authorized notice",
			args:           []string{"--help"},
			wantCode:       exitOK,
			wantStdoutPart: "authorized security testing only",
			wantEmptyErr:   true,
		},
		{
			name:           "no args returns usage error",
			args:           nil,
			wantCode:       exitUsage,
			wantEmptyOut:   true,
			wantStderrPart: "authorized security testing only",
		},
		{
			name:           "unknown command returns usage error",
			args:           []string{"bogus"},
			wantCode:       exitUsage,
			wantEmptyOut:   true,
			wantStderrPart: `unknown command "bogus"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(tc.args, &stdout, &stderr, "1.2.3", "abc1234", "2026-12-20T00:00:00Z")
			if got != tc.wantCode {
				t.Fatalf("run(%v) exit code = %d, want %d (stderr=%q)", tc.args, got, tc.wantCode, stderr.String())
			}
			if tc.wantEmptyOut && stdout.Len() != 0 {
				t.Errorf("expected empty stdout, got %q", stdout.String())
			}
			if tc.wantStdoutPart != "" && !strings.Contains(stdout.String(), tc.wantStdoutPart) {
				t.Errorf("stdout %q does not contain %q", stdout.String(), tc.wantStdoutPart)
			}
			if tc.wantEmptyErr && stderr.Len() != 0 {
				t.Errorf("expected empty stderr, got %q", stderr.String())
			}
			if tc.wantStderrPart != "" && !strings.Contains(stderr.String(), tc.wantStderrPart) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), tc.wantStderrPart)
			}
		})
	}
}
