package diff

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jagath-sajjan/jsmine/internal/store"
)

func TestCompareAllCategoriesAndInterestRanking(t *testing.T) {
	t1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	oldSnap := store.Snapshot{
		ID:        "s1",
		Target:    "https://example.com",
		Timestamp: t1,
		Assets: []store.AssetRecord{
			{URL: "https://example.com/same.js", Hash: "aaa"},
			{URL: "https://example.com/changed.js", Hash: "oldhash"},
			{URL: "https://example.com/removed.js", Hash: "remhash"},
		},
		Endpoints: []store.EndpointRecord{
			{Method: "GET", URL: "/api/v1/users", Params: []string{"page"}, Severity: "info"},
			{Method: "GET", URL: "/api/v1/old", Severity: "info"},
		},
		Secrets: []store.SecretRecord{
			{RuleID: "google-api-key", Severity: "low", ValueHash: "sec_existing"},
		},
	}

	newSnap := store.Snapshot{
		ID:        "s2",
		Target:    "https://example.com",
		Timestamp: t2,
		Assets: []store.AssetRecord{
			{URL: "https://example.com/same.js", Hash: "aaa"},
			{URL: "https://example.com/changed.js", Hash: "newhash"},
			{URL: "https://example.com/added.js", Hash: "addhash"},
		},
		Endpoints: []store.EndpointRecord{
			{Method: "GET", URL: "/api/v1/users", Params: []string{"page", "include_roles"}, Severity: "info"},
			{Method: "POST", URL: "/api/admin/impersonate", Severity: "low"},
			{Method: "GET", URL: "/api/public/ping", Severity: "info"},
		},
		Secrets: []store.SecretRecord{
			{RuleID: "google-api-key", Severity: "high", ValueHash: "sec_existing"},
			{RuleID: "stripe-secret-key", Severity: "critical", ValueHash: "sec_new_critical"},
		},
	}

	res := Compare(oldSnap, newSnap)
	if len(res.Changes) < 8 {
		t.Fatalf("expected all change categories, got %+v", res.Changes)
	}
	// Highest interest change must be the new critical secret.
	if res.Changes[0].Category != "new_secret" || res.Changes[0].Interest != "high" {
		t.Fatalf("expected critical new_secret ranked first, got %+v", res.Changes[0])
	}

	var adminIdx, publicIdx = -1, -1
	for i, ch := range res.Changes {
		if ch.Category == "new_endpoint" && strings.Contains(ch.URL, "/admin/") {
			adminIdx = i
		}
		if ch.Category == "new_endpoint" && strings.Contains(ch.URL, "/public/") {
			publicIdx = i
		}
	}
	if adminIdx == -1 || publicIdx == -1 || adminIdx >= publicIdx {
		t.Fatalf("expected /admin endpoint ranked higher than /public (admin=%d public=%d)", adminIdx, publicIdx)
	}

	// Verify text, md, and pipe-friendly new-endpoints output.
	var textBuf bytes.Buffer
	if err := Write(&textBuf, res, WriteOptions{Format: "text"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "[NEW]") {
		t.Errorf("expected [NEW] markers in text diff:\n%s", textBuf.String())
	}

	var mdBuf bytes.Buffer
	if err := Write(&mdBuf, res, WriteOptions{Format: "md"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdBuf.String(), "**NEW**") {
		t.Errorf("expected **NEW** markers in md diff:\n%s", mdBuf.String())
	}

	var pipeBuf bytes.Buffer
	if err := Write(&pipeBuf, res, WriteOptions{OnlyNewEndpoints: true}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(pipeBuf.String()), "\n")
	if len(lines) != 2 || lines[0] != "POST /api/admin/impersonate" {
		t.Fatalf("unexpected piped new endpoints: %q", pipeBuf.String())
	}
}
