package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/output"
)

type fakeScanner struct {
	findings []output.Finding
	err      error
}

func (f fakeScanner) Scan(_ context.Context, _ ScanRequest) ([]output.Finding, error) {
	return f.findings, f.err
}

func TestExecuteCommands(t *testing.T) {
	missingCfg := filepath.Join(t.TempDir(), "missing.yaml")
	noEnv := func(string) (string, bool) { return "", false }

	fakeFindings := []output.Finding{
		{
			Type:       output.FindingTypeSecret,
			Severity:   output.SeverityHigh,
			Confidence: 90,
			Value:      "AKIAIOSFODNN7EXAMPLE",
			SourceURL:  "https://example.com/app.js",
			Line:       12,
			Column:     4,
			RuleID:     "secret-aws-example",
		},
		{
			Type:       "endpoint",
			Severity:   output.SeverityInfo,
			Confidence: 50,
			Value:      "/api/v1/health",
			SourceURL:  "https://example.com/app.js",
			Line:       20,
		},
	}

	tests := []struct {
		name           string
		args           []string
		stdin          string
		scanner        Scanner
		wantCode       int
		wantStdout     string
		wantStdoutJSON string
		wantStderrPart string
		notInStdout    string
	}{
		{
			name:       "version command",
			args:       []string{"version"},
			wantCode:   ExitOK,
			wantStdout: "jsmine 1.2.3 (commit: abcdef, built: 2026-12-20)\n",
		},
		{
			name:       "root help includes authorized notice",
			args:       []string{"--help"},
			wantCode:   ExitOK,
			wantStdout: "authorized security testing only",
		},
		{
			name:           "no subcommand returns usage error",
			args:           nil,
			wantCode:       ExitUsage,
			wantStderrPart: "subcommand is required",
		},
		{
			name:           "rules stub runs cleanly",
			args:           []string{"rules"},
			wantCode:       ExitOK,
			wantStderrPart: "not implemented yet",
		},
		{
			name:       "completion bash",
			args:       []string{"completion", "bash"},
			wantCode:   ExitOK,
			wantStdout: "bash completion",
		},
		{
			name:           "completion unsupported shell",
			args:           []string{"completion", "tcsh"},
			wantCode:       ExitUsage,
			wantStderrPart: "unsupported shell",
		},
		{
			name:           "scan without targets returns usage error",
			args:           []string{"scan"},
			stdin:          "",
			wantCode:       ExitUsage,
			wantStderrPart: "no targets provided",
		},
		{
			name:           "scan with stub collector produces valid empty json",
			args:           []string{"scan", "-u", "https://example.com", "-f", "json"},
			wantCode:       ExitOK,
			wantStdoutJSON: "[]",
			wantStderrPart: "stub scan complete",
		},
		{
			name:           "scan with piped stdin targets",
			args:           []string{"scan", "-f", "json", "-q"},
			stdin:          "# comment\nhttps://example.com/a.js\n",
			wantCode:       ExitOK,
			wantStdoutJSON: "[]",
		},
		{
			name:        "scan redacts secrets by default",
			args:        []string{"scan", "-u", "https://example.com", "-f", "json"},
			scanner:     fakeScanner{findings: fakeFindings},
			wantCode:    ExitOK,
			wantStdout:  "AKIA...MPLE",
			notInStdout: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:       "scan no-redact exposes full secret",
			args:       []string{"scan", "-u", "https://example.com", "-f", "json", "--no-redact"},
			scanner:    fakeScanner{findings: fakeFindings},
			wantCode:   ExitOK,
			wantStdout: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:        "scan min-confidence filters findings",
			args:        []string{"scan", "-u", "https://example.com", "-f", "jsonl", "--min-confidence", "80"},
			scanner:     fakeScanner{findings: fakeFindings},
			wantCode:    ExitOK,
			wantStdout:  "AKIA...MPLE",
			notInStdout: "/api/v1/health",
		},
		{
			name:           "scan fail-on returns exit code 3 when matched",
			args:           []string{"scan", "-u", "https://example.com", "-f", "text", "--fail-on", "high"},
			scanner:        fakeScanner{findings: fakeFindings},
			wantCode:       ExitFindings,
			wantStdout:     "[HIGH] [secret] AKIA...MPLE",
			wantStderrPart: "findings present",
		},
		{
			name:       "scan fail-on returns 0 when below threshold",
			args:       []string{"scan", "-u", "https://example.com", "-f", "text", "--fail-on", "critical"},
			scanner:    fakeScanner{findings: fakeFindings},
			wantCode:   ExitOK,
			wantStdout: "[HIGH] [secret] AKIA...MPLE",
		},
		{
			name:           "scan invalid format returns usage error",
			args:           []string{"scan", "-u", "https://example.com", "-f", "xml"},
			wantCode:       ExitUsage,
			wantStderrPart: "invalid format",
		},
		{
			name:           "scan unknown flag returns usage error",
			args:           []string{"scan", "--nope"},
			wantCode:       ExitUsage,
			wantStderrPart: "unknown flag",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(context.Background(), tc.args, Options{
				BuildInfo:   BuildInfo{Version: "1.2.3", Commit: "abcdef", Date: "2026-12-20"},
				Stdin:       strings.NewReader(tc.stdin),
				Stdout:      &stdout,
				Stderr:      &stderr,
				ConfigPaths: []string{missingCfg},
				LookupEnv:   noEnv,
				Scanner:     tc.scanner,
			})
			if code != tc.wantCode {
				t.Fatalf("Execute(%v) = %d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Errorf("stdout %q missing %q", stdout.String(), tc.wantStdout)
			}
			if tc.notInStdout != "" && strings.Contains(stdout.String(), tc.notInStdout) {
				t.Errorf("stdout %q unexpectedly contains %q", stdout.String(), tc.notInStdout)
			}
			if tc.wantStdoutJSON != "" {
				var parsed any
				if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
					t.Fatalf("stdout is not valid JSON: %v (%q)", err, stdout.String())
				}
				if strings.TrimSpace(stdout.String()) != tc.wantStdoutJSON {
					t.Errorf("stdout JSON = %q, want %q", strings.TrimSpace(stdout.String()), tc.wantStdoutJSON)
				}
			}
			if tc.wantStderrPart != "" && !strings.Contains(stderr.String(), tc.wantStderrPart) {
				t.Errorf("stderr %q missing %q", stderr.String(), tc.wantStderrPart)
			}
		})
	}
}

func TestScanListAndOutputFile(t *testing.T) {
	dir := t.TempDir()
	listFile := filepath.Join(dir, "targets.txt")
	outFile := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(listFile, []byte("# targets\nhttps://example.com/a.js\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"scan", "-l", listFile, "-o", outFile, "-f", "json", "-q"}, Options{
		Stdin:       strings.NewReader(""),
		Stdout:      &stdout,
		Stderr:      &stderr,
		ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
		LookupEnv:   func(string) (string, bool) { return "", false },
	})
	if code != ExitOK {
		t.Fatalf("Execute failed: code=%d stderr=%q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected empty stdout when -o is used, got %q", stdout.String())
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "[]" {
		t.Errorf("output file = %q, want []", string(data))
	}
}
