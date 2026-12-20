package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEmbedded(t *testing.T) {
	list, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded failed: %v", err)
	}
	if len(list) < 25 {
		t.Fatalf("expected >= 25 default rules, got %d", len(list))
	}
	seen := make(map[string]bool)
	for _, r := range list {
		if seen[r.ID] {
			t.Fatalf("duplicate embedded rule id %q", r.ID)
		}
		seen[r.ID] = true
		if len(r.Patterns) == 0 && len(r.ASTMatchers) == 0 {
			t.Errorf("rule %q has neither patterns nor ast matchers", r.ID)
		}
		if len(r.Patterns) > 0 && r.Patterns[0].Compiled() == nil {
			t.Errorf("rule %q missing compiled pattern", r.ID)
		}
	}
}

func TestParseYAMLValidationErrorsIncludeFileAndLine(t *testing.T) {
	tests := []struct {
		name     string
		yaml     string
		wantPart string
	}{
		{
			name:     "empty file",
			yaml:     "   \n",
			wantPart: "empty rule file",
		},
		{
			name: "missing required name",
			yaml: `
id: sample-rule
type: secret
severity: low
confidence: 50
description: test
patterns:
  - regex: "foo"`,
			wantPart: "missing required field 'name'",
		},
		{
			name: "unknown field rejected",
			yaml: `
id: sample-rule
name: Sample
type: secret
severity: low
confidence: 50
description: test
bogus_key: 123
patterns:
  - regex: "foo"`,
			wantPart: "bogus_key",
		},
		{
			name: "invalid RE2 regex (backreference)",
			yaml: `
id: sample-rule
name: Sample
type: secret
severity: low
confidence: 50
description: test
patterns:
  - regex: "(a)\\1"`,
			wantPart: "invalid RE2 regex",
		},
		{
			name: "capture group out of range",
			yaml: `
id: sample-rule
name: Sample
type: secret
severity: low
confidence: 50
description: test
patterns:
  - regex: "abc"
    group: 2`,
			wantPart: "group 2 out of range",
		},
		{
			name: "invalid severity",
			yaml: `
id: sample-rule
name: Sample
type: secret
severity: catastrophic
confidence: 50
description: test
patterns:
  - regex: "abc"`,
			wantPart: "invalid severity",
		},
		{
			name: "invalid type",
			yaml: `
id: sample-rule
name: Sample
type: magic
severity: low
confidence: 50
description: test
patterns:
  - regex: "abc"`,
			wantPart: "invalid type",
		},
		{
			name: "duplicate rule IDs in same file",
			yaml: `
rules:
  - id: dup-rule
    name: One
    type: secret
    severity: low
    confidence: 50
    description: first
    patterns:
      - regex: "aaa"
  - id: dup-rule
    name: Two
    type: secret
    severity: low
    confidence: 50
    description: second
    patterns:
      - regex: "bbb"`,
			wantPart: "duplicate rule id",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML("custom.yaml", []byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantPart)
			}
			msg := err.Error()
			if !strings.Contains(msg, "custom.yaml:") {
				t.Errorf("error %q missing file:line prefix", msg)
			}
			if !strings.Contains(msg, tc.wantPart) {
				t.Errorf("error %q missing %q", msg, tc.wantPart)
			}
		})
	}
}

func TestLoadAllUserOverride(t *testing.T) {
	dir := t.TempDir()
	custom := `
id: stripe-publishable-key
name: Stripe Publishable Key Override
type: secret
severity: low
confidence: 42
description: Custom override test.
patterns:
  - regex: '\b(pk_live_[0-9a-zA-Z]{24,})\b'
    group: 1
`
	if err := os.WriteFile(filepath.Join(dir, "override.yaml"), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := LoadAll([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	r, err := FindByID(list, "stripe-publishable-key")
	if err != nil {
		t.Fatal(err)
	}
	if r.Severity != "low" || r.Confidence != 42 {
		t.Fatalf("override not applied: %+v", r)
	}
}
