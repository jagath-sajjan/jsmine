package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "short 4", in: "abcd", want: "****"},
		{name: "medium 8", in: "abcdefgh", want: "a****h"},
		{name: "medium 12", in: "abcdefghijkl", want: "ab****kl"},
		{name: "aws example key", in: "AKIAIOSFODNN7EXAMPLE", want: "AKIA...MPLE"},
		{name: "unicode safe", in: "αβγδεζηθικλμνξοπρς", want: "αβγδ...οπρς"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if got != tc.want {
				t.Fatalf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestWriteFormats(t *testing.T) {
	sample := []Finding{
		{
			Type:       "endpoint",
			Severity:   SeverityLow,
			Confidence: 80,
			Value:      "/api/v1/users",
			SourceURL:  "https://example.com/app.js",
			Line:       10,
			Column:     5,
			RuleID:     "endpoint-fetch",
		},
		{
			Type:       FindingTypeSecret,
			Severity:   SeverityHigh,
			Confidence: 95,
			Value:      "AKIAIOSFODNN7EXAMPLE",
			SourceURL:  "https://example.com/config.js",
			Line:       3,
			Column:     12,
			Context:    `const key = "AKIAIOSFODNN7EXAMPLE";`,
			RuleID:     "secret-aws-example",
		},
	}

	t.Run("json empty is array not null", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, nil, Options{Format: "json"}); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(buf.String()) != "[]" {
			t.Fatalf("got %q, want []", buf.String())
		}
	})

	t.Run("json sorts deterministically and redacts secret and context", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, sample, Options{Format: "json"}); err != nil {
			t.Fatal(err)
		}
		var got []Finding
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatalf("invalid json: %v (%s)", err, buf.String())
		}
		if len(got) != 2 {
			t.Fatalf("got %d findings, want 2", len(got))
		}
		if got[0].Type != FindingTypeSecret {
			t.Fatalf("expected high severity secret first, got %+v", got[0])
		}
		if strings.Contains(buf.String(), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("secret leaked in default redacted output: %s", buf.String())
		}
		if got[0].Value != "AKIA...MPLE" {
			t.Errorf("redacted value = %q, want AKIA...MPLE", got[0].Value)
		}
		if !strings.Contains(got[0].Context, "AKIA...MPLE") {
			t.Errorf("expected redacted value in context, got %q", got[0].Context)
		}
	})

	t.Run("json no-redact shows full secret", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, sample, Options{Format: "json", NoRedact: true}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("expected full secret with NoRedact, got %s", buf.String())
		}
	})

	t.Run("jsonl emits one object per line", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, sample, Options{Format: "jsonl"}); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("got %d lines, want 2", len(lines))
		}
		for i, line := range lines {
			var f Finding
			if err := json.Unmarshal([]byte(line), &f); err != nil {
				t.Fatalf("line %d invalid json: %v", i, err)
			}
		}
	})

	t.Run("text without color has no ANSI codes", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, sample, Options{Format: "text", Color: false}); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("unexpected ANSI escape in non-color output: %q", out)
		}
		if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("secret leaked in text output: %q", out)
		}
		if !strings.Contains(out, "[HIGH] [secret] AKIA...MPLE") {
			t.Errorf("unexpected text output: %q", out)
		}
	})

	t.Run("text with color includes ANSI codes", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, sample, Options{Format: "text", Color: true}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "\x1b[31mHIGH\x1b[0m") {
			t.Errorf("expected colored HIGH label, got %q", buf.String())
		}
	})

	t.Run("markdown escapes pipes and handles empty", func(t *testing.T) {
		var empty bytes.Buffer
		if err := Write(&empty, nil, Options{Format: "md"}); err != nil {
			t.Fatal(err)
		}
		if empty.String() != "No findings.\n" {
			t.Errorf("unexpected empty markdown: %q", empty.String())
		}

		var buf bytes.Buffer
		pipeSample := []Finding{{
			Type:       "endpoint",
			Severity:   SeverityMedium,
			Confidence: 70,
			Value:      "/a|b",
			SourceURL:  "https://example.com/a.js",
			Line:       1,
		}}
		if err := Write(&buf, pipeSample, Options{Format: "md"}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "`/a\\|b`") {
			t.Errorf("expected escaped pipe in markdown: %q", buf.String())
		}
	})

	t.Run("unsupported format returns error", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, sample, Options{Format: "xml"}); err == nil {
			t.Fatal("expected error for unsupported format")
		}
	})
}

func TestFilterAndSeverityThreshold(t *testing.T) {
	findings := []Finding{
		{Severity: SeverityLow, Confidence: 40},
		{Severity: SeverityHigh, Confidence: 90},
	}
	filtered := FilterByConfidence(findings, 50)
	if len(filtered) != 1 || filtered[0].Severity != SeverityHigh {
		t.Fatalf("unexpected filtered slice: %+v", filtered)
	}
	if !HasSeverityAtOrAbove(findings, SeverityMedium) {
		t.Error("expected medium threshold to match high finding")
	}
	if HasSeverityAtOrAbove(findings, SeverityCritical) {
		t.Error("did not expect critical threshold to match high finding")
	}
}

func TestShouldColorNonTTY(t *testing.T) {
	var buf bytes.Buffer
	if ShouldColor(&buf, false, func(string) (string, bool) { return "", false }) {
		t.Error("expected ShouldColor=false for non-TTY buffer")
	}
}

func TestWriteTextEndpointPipeFormat(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, []Finding{
		{Type: "endpoint", Method: "POST", Severity: SeverityInfo, Confidence: 92, Value: "/api/v1/login", SourceURL: "https://example.com/a.js"},
	}, Options{Format: "text", Color: false})
	if err != nil {
		t.Fatal(err)
	}
	if buf.String() != "POST /api/v1/login\n" {
		t.Fatalf("got %q, want %q", buf.String(), "POST /api/v1/login\n")
	}
}

func TestWriteSARIFAndRichMarkdownAndFilters(t *testing.T) {
	sample := []Finding{
		{
			Type:       FindingTypeSecret,
			Severity:   SeverityHigh,
			Confidence: 92,
			Value:      "AKIAIOSFODNN7EXAMPLE",
			SourceURL:  "https://example.com/app.js",
			Line:       4,
			Column:     10,
			Context:    `const k = "AKIAIOSFODNN7EXAMPLE";`,
			RuleID:     "aws-access-key-id",
		},
		{
			Type:       "endpoint",
			Method:     "GET",
			Severity:   SeverityInfo,
			Confidence: 88,
			Value:      "/api/v1/me",
			SourceURL:  "https://example.com/app.js",
			Line:       8,
			RuleID:     "endpoint-fetch",
		},
	}

	var sarifBuf bytes.Buffer
	if err := Write(&sarifBuf, sample, Options{Format: "sarif", Version: "0.1.0"}); err != nil {
		t.Fatal(err)
	}
	sarifStr := sarifBuf.String()
	if strings.Contains(sarifStr, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked in SARIF output: %s", sarifStr)
	}
	var doc map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("SARIF version = %v, want 2.1.0", doc["version"])
	}

	var mdBuf bytes.Buffer
	if err := Write(&mdBuf, sample, Options{Format: "md"}); err != nil {
		t.Fatal(err)
	}
	md := mdBuf.String()
	if !strings.Contains(md, "## Summary") || !strings.Contains(md, "## HIGH (1)") || !strings.Contains(md, "## INFO (1)") {
		t.Errorf("markdown missing summary/severity sections:\n%s", md)
	}
	if strings.Contains(md, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked in markdown output:\n%s", md)
	}

	onlyEps := FilterByTypes(sample, []string{"endpoint"})
	if len(onlyEps) != 1 || onlyEps[0].Type != "endpoint" {
		t.Fatalf("FilterByTypes unexpected: %+v", onlyEps)
	}
	onlyHigh := FilterBySeverities(sample, []string{"high"})
	if len(onlyHigh) != 1 || onlyHigh[0].Severity != SeverityHigh {
		t.Fatalf("FilterBySeverities unexpected: %+v", onlyHigh)
	}
}
