package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja/ast"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/jsast"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/rules"
	"github.com/jagath-sajjan/jsmine/internal/secrets"
	"github.com/jagath-sajjan/jsmine/internal/sourcemap"
)

func TestHardeningDeeplyNestedJSAndPathologicalRegexInput(t *testing.T) {
	// 1. Deeply nested parentheses must never stack-overflow or panic.
	deepJS := strings.Repeat("(", 1200) + "1" + strings.Repeat(")", 1200)
	parsed := jsast.Parse(context.Background(), "deep.js", []byte(deepJS), jsast.ParseOptions{
		Timeout:  2 * time.Second,
		MaxBytes: 1 << 20,
	})
	if !parsed.Fallback && parsed.Program != nil {
		jsast.Walk(parsed.Program, 64, func(_ ast.Node, _ int) bool { return true })
	}

	// 2. Pathological RE2 input across all 31 default secret rules must finish rapidly.
	ruleList, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("a", 120_000) + "!" + strings.Repeat("AKIA", 20_000)
	start := time.Now()
	_, err = secrets.Scan(context.Background(), []collect.Asset{
		{URL: "https://example.com/pathological.js", Content: []byte(huge)},
	}, ruleList, secrets.Options{Limits: limits.Default()})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("pathological input took too long (%s); expected RE2 linear time", elapsed)
	}
}

func TestHardeningSecretRedactionAcrossAllFormats(t *testing.T) {
	rawSecret := "AKIAIOSFODNN7EXAMPLE"
	findings := []output.Finding{
		{
			Type:       output.FindingTypeSecret,
			Severity:   output.SeverityHigh,
			Confidence: 90,
			Value:      rawSecret,
			SourceURL:  "https://example.com/app.js",
			Line:       1,
			Column:     1,
			Context:    `const aws = "` + rawSecret + `";`,
			RuleID:     "aws-access-key-id",
		},
	}
	for _, format := range []string{"text", "json", "jsonl", "md", "sarif"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			if err := output.Write(&buf, findings, output.Options{Format: format, NoRedact: false, Version: "0.1.0"}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(buf.String(), rawSecret) {
				t.Fatalf("raw secret leaked in %s format: %s", format, buf.String())
			}
		})
	}
}

func TestHardeningPerFileIsolationAndPartialFlush(t *testing.T) {
	ruleList, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	assets := []collect.Asset{
		{URL: "https://example.com/good.js", Content: []byte(`fetch("/api/v1/ok");`)},
		{URL: "https://example.com/broken.js", Content: []byte(`{{{ broken syntax fetch("/api/v1/broken");`)},
	}

	// Normal run isolates broken.js into fallback and keeps good.js findings.
	logger := NewLogger(&bytes.Buffer{}, true, false)
	findings, st := analyzeAssetsConcurrently(context.Background(), assets, ruleList, 2, limits.Default(), logger)
	if st.Parsed != 2 {
		t.Fatalf("expected 2 parsed assets, got %+v", st)
	}
	if st.Fallbacks != 1 {
		t.Fatalf("expected 1 fallback parse, got %+v", st)
	}
	if len(findings) == 0 {
		t.Fatalf("expected findings despite broken.js")
	}

	// Cancelled context returns immediately with partial/empty flush and no error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, stCancel := analyzeAssetsConcurrently(ctx, assets, ruleList, 2, limits.Default(), logger)
	if !stCancel.Cancelled {
		t.Errorf("expected Cancelled=true when context already cancelled")
	}
}

func TestHardeningSourceMapTraversalRejected(t *testing.T) {
	bad := []string{
		"../../etc/passwd",
		`..\..\windows\win.ini`,
		"/etc/passwd",
		"src/a\x00b.js",
		"webpack:///../../../etc/shadow",
	}
	for _, p := range bad {
		if got, err := sourcemap.SanitizeSourcePath(p); err == nil {
			t.Errorf("expected rejection for %q, got %q", p, got)
		}
	}
}

func TestCLIOnlyEndpointsPipeClean(t *testing.T) {
	fake := fakeScanner{
		findings: []output.Finding{
			{Type: "endpoint", Method: "POST", Severity: output.SeverityInfo, Confidence: 90, Value: "/api/v1/login", SourceURL: "https://example.com/a.js"},
			{Type: output.FindingTypeSecret, Severity: output.SeverityHigh, Confidence: 90, Value: "AKIAIOSFODNN7EXAMPLE", SourceURL: "https://example.com/a.js"},
			{Type: "framework", Severity: output.SeverityInfo, Confidence: 85, Value: "React", SourceURL: "https://example.com/"},
		},
	}
	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{
		"scan", "-u", "https://example.com", "-f", "text", "--only", "endpoints", "-q",
	}, Options{
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
		Scanner: fake,
	})
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if stdout.String() != "POST /api/v1/login\n" {
		t.Fatalf("expected bare piped line, got %q", stdout.String())
	}
}

func TestCLISeverityFilterAndFailOnInteraction(t *testing.T) {
	fake := fakeScanner{
		findings: []output.Finding{
			{Type: output.FindingTypeSecret, Severity: output.SeverityHigh, Confidence: 40, Value: "AKIAIOSFODNN7EXAMPLE", SourceURL: "https://example.com/a.js"},
		},
	}
	var stdout, stderr bytes.Buffer
	// Filtered out by --min-confidence 60, so --fail-on high must exit 0.
	code := Execute(context.Background(), []string{
		"scan", "-u", "https://example.com", "-f", "json", "--min-confidence", "60", "--fail-on", "high", "-q",
	}, Options{
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
		Scanner: fake,
	})
	if code != ExitOK {
		t.Fatalf("expected exit 0 when finding filtered by min-confidence, got %d (%s)", code, stderr.String())
	}
	// With --severity low, high finding is excluded so --fail-on low exits 0.
	stdout.Reset()
	code = Execute(context.Background(), []string{
		"scan", "-u", "https://example.com", "-f", "json", "--severity", "low", "--fail-on", "low", "-q",
	}, Options{
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
		Scanner: fake,
	})
	if code != ExitOK {
		t.Fatalf("expected exit 0 when severity filter excludes high finding, got %d", code)
	}
}
