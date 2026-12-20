package deps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
)

func TestLoadSignaturesAndAdvisories(t *testing.T) {
	sigs, err := LoadSignatures()
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) < 12 {
		t.Fatalf("expected >= 12 signatures, got %d", len(sigs))
	}
	db, err := LoadAdvisories()
	if err != nil {
		t.Fatal(err)
	}
	if db.DataDate == "" || len(db.Advisories) < 10 {
		t.Fatalf("unexpected advisory DB: date=%q count=%d", db.DataDate, len(db.Advisories))
	}
}

func TestSemverRanges(t *testing.T) {
	tests := []struct {
		ver  string
		expr string
		want bool
	}{
		{"3.4.1", "<3.5.0", true},
		{"3.5.0", "<3.5.0", false},
		{"0.21.1", ">=0.8.1 <1.6.0", true},
		{"1.6.0", ">=0.8.1 <1.6.0", false},
		{"0.7.0", ">=0.8.1 <1.6.0", false},
		{"4.17.21", "<4.17.21", false},
		{"4.17.20", "<4.17.21", true},
		{"1.2.3-beta.1", "<1.2.3", true},
	}
	for _, tc := range tests {
		if got := MatchesRange(tc.ver, tc.expr); got != tc.want {
			t.Errorf("MatchesRange(%q, %q) = %v, want %v", tc.ver, tc.expr, got, tc.want)
		}
	}
}

func TestFingerprintAndOfflineAdvisories(t *testing.T) {
	assets := []collect.Asset{
		{
			URL:     "https://example.com/vendor.js",
			Content: []byte(`/*! jQuery v3.4.1 | (c) JS Foundation */`),
		},
		{
			URL:     "https://example.com/axios.js",
			Content: []byte(`axios.VERSION = "0.21.1";`),
		},
		{
			URL:     "https://example.com/app.js.map::node_modules/.pnpm/lodash@4.17.15/node_modules/lodash/index.js",
			Content: []byte(`module.exports = {};`),
		},
		{
			URL:     "https://example.com/pkg.json",
			Content: []byte(`{"name": "handlebars", "version": "4.5.3"}`),
		},
		{
			URL:     "https://example.com/safe-jquery.js",
			Content: []byte(`/*! jQuery v3.7.1 */`),
		},
	}

	findings, err := Scan(context.Background(), assets, Options{})
	if err != nil {
		t.Fatal(err)
	}

	sawVuln := make(map[string]bool)
	for _, f := range findings {
		if f.RuleID == "vulnerable-dependency" {
			sawVuln[f.Value] = true
			if f.Certainty != "lead" {
				t.Errorf("expected certainty=lead on vulnerable-dependency, got %q", f.Certainty)
			}
			if !strings.Contains(f.Context, "version-match is a lead, not proof of exploitability") {
				t.Errorf("missing honest disclaimer in context: %q", f.Context)
			}
		}
	}

	for _, want := range []string{
		"jquery@3.4.1 (CVE-2020-11022)",
		"axios@0.21.1 (CVE-2021-3749)",
		"lodash@4.17.15 (CVE-2021-23337)",
		"handlebars@4.5.3 (CVE-2021-23369)",
	} {
		if !sawVuln[want] {
			t.Errorf("missing expected advisory finding %q; got %+v", want, sawVuln)
		}
	}

	for k := range sawVuln {
		if strings.HasPrefix(k, "jquery@3.7.1") {
			t.Errorf("did not expect patched jquery@3.7.1 to be flagged: %s", k)
		}
	}
}

func TestOSVOnlineLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"vulns": [{
				"id": "GHSA-test-0001",
				"summary": "Synthetic OSV test advisory",
				"references": [{"url": "https://osv.dev/vulnerability/GHSA-test-0001"}],
				"affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.8.0"}]}]}]
			}]
		}`))
	}))
	defer srv.Close()

	findings, err := Scan(context.Background(), []collect.Asset{
		{URL: "https://example.com/jq.js", Content: []byte(`/*! jQuery v3.7.1 */`)},
	}, Options{
		OSVOnline: true,
		OSVURL:    srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range findings {
		if f.RuleID == "vulnerable-dependency" && strings.Contains(f.Value, "GHSA-test-0001") {
			found = true
			if !strings.Contains(f.Context, "fixed=3.8.0") {
				t.Errorf("expected fixed=3.8.0 in context, got %q", f.Context)
			}
		}
	}
	if !found {
		t.Fatalf("expected OSV advisory GHSA-test-0001, got %+v", findings)
	}
}
