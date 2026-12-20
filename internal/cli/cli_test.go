package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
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
			name:       "rules list prints built-in rules",
			args:       []string{"rules", "list"},
			wantCode:   ExitOK,
			wantStdout: "aws-access-key-id",
		},
		{
			name:        "rules test matches aws example key redacted",
			args:        []string{"rules", "test", "aws-access-key-id", "AKIAIOSFODNN7EXAMPLE"},
			wantCode:    ExitOK,
			wantStdout:  "AKIA...MPLE",
			notInStdout: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:       "rules validate succeeds on rules dir",
			args:       []string{"rules", "validate", filepath.Join("..", "..", "rules")},
			wantCode:   ExitOK,
			wantStdout: "ok:",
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
			name:           "scan with empty scanner produces valid empty json",
			args:           []string{"scan", "-u", "https://example.com", "-f", "json"},
			scanner:        fakeScanner{},
			wantCode:       ExitOK,
			wantStdoutJSON: "[]",
		},
		{
			name:           "scan with piped stdin targets",
			args:           []string{"scan", "-f", "json", "-q"},
			stdin:          "# comment\nhttps://example.com/a.js\n",
			scanner:        fakeScanner{},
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
		Scanner:     fakeScanner{},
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

type recordingAnalyzer struct {
	gotAssets int
}

func (a *recordingAnalyzer) Analyze(_ context.Context, collected *collect.Result, _ ScanRequest) ([]output.Finding, error) {
	a.gotAssets = len(collected.Assets)
	return nil, nil
}

func TestScanCollectEndToEndLocalhost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><script src="/app.js"></script></head></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`console.log("hi");`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	analyzer := &recordingAnalyzer{}
	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"scan", "-u", srv.URL, "-f", "json", "--depth", "1", "--rate", "100", "--maps-dir", t.TempDir()}, Options{
		Stdin:       strings.NewReader(""),
		Stdout:      &stdout,
		Stderr:      &stderr,
		ConfigPaths: []string{filepath.Join(t.TempDir(), "missing.yaml")},
		LookupEnv:   func(string) (string, bool) { return "", false },
		Analyzer:    analyzer,
	})
	if code != ExitOK {
		t.Fatalf("Execute failed: code=%d stderr=%q", code, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "[]" {
		t.Errorf("stdout = %q, want []", stdout.String())
	}
	if analyzer.gotAssets != 1 {
		t.Errorf("analyzer received %d assets, want 1", analyzer.gotAssets)
	}
	if !strings.Contains(stderr.String(), "collection complete") {
		t.Errorf("expected collection summary in stderr, got %q", stderr.String())
	}
}

func TestScanRecoversSourceMapAndReinjects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><script src="/bundle.js"></script></head></html>`))
	})
	mux.HandleFunc("/bundle.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("console.log('min');\n//# sourceMappingURL=bundle.js.map"))
	})
	mux.HandleFunc("/bundle.js.map", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"sources":["webpack:///src/admin/api.ts"],"sourcesContent":["export const ep = '/api/secret';"]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	analyzer := &recordingAnalyzer{}
	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"scan", "-u", srv.URL, "-f", "json", "--rate", "100", "--maps-dir", t.TempDir()}, Options{
		Stdin:       strings.NewReader(""),
		Stdout:      &stdout,
		Stderr:      &stderr,
		ConfigPaths: []string{filepath.Join(t.TempDir(), "missing.yaml")},
		LookupEnv:   func(string) (string, bool) { return "", false },
		Analyzer:    analyzer,
	})
	if code != ExitOK {
		t.Fatalf("Execute failed: code=%d stderr=%q", code, stderr.String())
	}
	if analyzer.gotAssets != 2 {
		t.Errorf("expected bundle.js + recovered api.ts (2 assets), got %d", analyzer.gotAssets)
	}
	var findings []output.Finding
	if err := json.Unmarshal(stdout.Bytes(), &findings); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, stdout.String())
	}
	var sawMap bool
	for _, f := range findings {
		if f.RuleID == "sourcemap-exposed" && f.Severity == output.SeverityMedium {
			sawMap = true
		}
	}
	if !sawMap {
		t.Errorf("expected sourcemap-exposed medium finding, got %+v", findings)
	}
}
