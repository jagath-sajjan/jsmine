package tui

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jagath-sajjan/jsmine/internal/diff"
	"github.com/jagath-sajjan/jsmine/internal/output"
)

func keyRunes(r string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(r)}
}

func TestModelTabsNavigationSortFilterRedactCopyOpen(t *testing.T) {
	var copied, opened string
	findings := []output.Finding{
		{Type: "endpoint", Method: "POST", Severity: output.SeverityLow, Confidence: 90, Value: "/api/admin/reset", SourceURL: "https://example.com/a.js", Line: 5, RuleID: "endpoint-fetch"},
		{Type: "endpoint", Method: "GET", Severity: output.SeverityInfo, Confidence: 95, Value: "/api/public/ping", SourceURL: "https://example.com/b.js", Line: 2, RuleID: "endpoint-axios"},
		{Type: output.FindingTypeSecret, Severity: output.SeverityHigh, Confidence: 92, Value: "AKIAIOSFODNN7EXAMPLE", SourceURL: "https://example.com/a.js", Line: 9, Context: `const k = "AKIAIOSFODNN7EXAMPLE";`, RuleID: "aws-access-key-id"},
		{Type: "sink", Severity: output.SeverityMedium, Confidence: 68, Certainty: "lead", Value: "el.innerHTML", SourceURL: "https://example.com/a.js", Line: 11, RuleID: "sink-inner-html"},
		{Type: "flag", Severity: output.SeverityInfo, Confidence: 70, Certainty: "lead", Value: "isAdmin -> /admin", SourceURL: "https://example.com/a.js", Line: 14, RuleID: "flag-gated-branch"},
		{Type: "dep", Severity: output.SeverityHigh, Confidence: 70, Certainty: "lead", Value: "lodash@4.17.15 (CVE-2021-23337)", SourceURL: "https://example.com/v.js", RuleID: "vulnerable-dependency"},
	}

	m := NewModel(Options{
		Mode:     "SCAN",
		Target:   "https://example.com",
		NoColor:  true,
		Findings: findings,
		Changes:  []diff.Change{{Category: "new_endpoint", Interest: "high", InterestScore: 85, Summary: "POST /api/admin/reset", URL: "https://example.com/a.js", IsNew: true}},
		CopyFunc: func(s string) error { copied = s; return nil },
		OpenFunc: func(s string) error { opened = s; return nil },
	})

	update := func(msg tea.Msg) {
		nm, _ := m.Update(msg)
		m = nm.(Model)
	}

	// Default tab is Endpoints sorted by severity (LOW admin before INFO public).
	if m.activeTab != TabEndpoints {
		t.Fatalf("expected initial TabEndpoints, got %v", m.activeTab)
	}
	update(keyRunes("j"))
	if m.cursor != 1 {
		t.Fatalf("expected cursor 1 after j, got %d", m.cursor)
	}
	update(keyRunes("k"))
	if m.cursor != 0 {
		t.Fatalf("expected cursor 0 after k, got %d", m.cursor)
	}

	// Cycle sort to confidence (95 public moves ahead of 90 admin).
	update(keyRunes("s"))
	if m.sortMode != SortConfidence {
		t.Fatalf("expected SortConfidence, got %v", m.sortMode)
	}
	vis := m.visibleFindings(TabEndpoints)
	if vis[0].Value != "/api/public/ping" {
		t.Fatalf("expected highest confidence endpoint first, got %+v", vis)
	}

	// Jump to Secrets tab via '2'; secret MUST be redacted in view and copy.
	update(keyRunes("2"))
	if m.activeTab != TabSecrets {
		t.Fatalf("expected TabSecrets, got %v", m.activeTab)
	}
	view := m.View()
	if strings.Contains(view, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked in default redacted TUI view:\n%s", view)
	}
	if strings.Contains(view, "\x1b[") {
		t.Fatalf("unexpected ANSI escape codes with NoColor=true:\n%q", view)
	}
	update(keyRunes("y"))
	if copied != "AKIA...MPLE" {
		t.Fatalf("expected redacted copy value, got %q", copied)
	}
	update(keyRunes("o"))
	if opened != "https://example.com/a.js" {
		t.Fatalf("expected opened location, got %q", opened)
	}

	// Toggle redaction off with 'r'.
	update(keyRunes("r"))
	if m.redact {
		t.Fatal("expected redact=false after 'r'")
	}
	if !strings.Contains(m.View(), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("expected raw secret after toggling redaction off")
	}

	// Filter mode '/admin' + Enter.
	update(keyRunes("1"))
	update(keyRunes("/"))
	for _, ch := range "admin" {
		update(keyRunes(string(ch)))
	}
	update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(m.visibleFindings(TabEndpoints)) != 1 {
		t.Fatalf("expected 1 filtered endpoint, got %+v", m.visibleFindings(TabEndpoints))
	}
	update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.filter != "" || len(m.visibleFindings(TabEndpoints)) != 2 {
		t.Fatalf("expected filter cleared on esc, got %q", m.filter)
	}

	// Check Diff tab via '6'.
	update(keyRunes("6"))
	if m.activeTab != TabDiff || !strings.Contains(m.View(), "POST /api/admin/reset") {
		t.Fatalf("unexpected Diff tab view:\n%s", m.View())
	}

	// Live progress + done messages.
	update(ProgressMsg("42%"))
	update(ScanDoneMsg{})
	if !m.done || m.progress != "complete" {
		t.Fatalf("unexpected done state: done=%v progress=%q", m.done, m.progress)
	}

	// Quit command emitted on 'q'.
	_, cmd := m.Update(keyRunes("q"))
	if cmd == nil {
		t.Fatal("expected tea.Quit command on 'q'")
	}
}

func TestRunDegradesGracefullyWhenNotTTY(t *testing.T) {
	var out bytes.Buffer
	err := Run(context.Background(), strings.NewReader(""), &out, Options{Target: "https://example.com"}, nil)
	if !errors.Is(err, ErrNotTTY) {
		t.Fatalf("expected ErrNotTTY on non-TTY streams, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout output on ErrNotTTY, got %q", out.String())
	}
}
