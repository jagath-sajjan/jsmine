package flags

import (
	"context"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

func TestFlagsVulnerableAndSafePairs(t *testing.T) {
	allRules, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		js       string
		wantRule string
		wantVal  string
		wantHit  bool
	}{
		{
			name:     "role comparison admin flagged as lead",
			js:       `if (user.role === "admin") { showPanel(); }`,
			wantRule: "flag-role-comparison",
			wantHit:  true,
		},
		{
			name:     "role comparison viewer safe",
			js:       `if (user.role === "viewer") { showPanel(); }`,
			wantRule: "flag-role-comparison",
			wantHit:  false,
		},
		{
			name:     "gated branch infers hidden route",
			js:       `if (isAdmin) { router.push("/admin/panel"); }`,
			wantRule: "flag-gated-branch",
			wantVal:  "/admin/panel",
			wantHit:  true,
		},
		{
			name:     "hasPermission call flagged",
			js:       `if (hasPermission("billing:write")) { enable(); }`,
			wantRule: "flag-permission-call",
			wantHit:  true,
		},
		{
			name:     "feature flag SDK usage",
			js:       `const show = ldClient.variation("new-admin-ui", false);`,
			wantRule: "flag-sdk-client",
			wantHit:  true,
		},
		{
			name:     "localStorage role read flagged",
			js:       `const isAdmin = localStorage.getItem("user_role");`,
			wantRule: "flag-storage-authz",
			wantHit:  true,
		},
		{
			name:     "localStorage theme read ignored",
			js:       `const theme = localStorage.getItem("theme");`,
			wantRule: "flag-storage-authz",
			wantHit:  false,
		},
		{
			name:     "debug toggle flagged",
			js:       `const debugMode = true;`,
			wantRule: "flag-debug-param",
			wantHit:  true,
		},
		{
			name:     "debug param flagged",
			js:       `const u = "/app?debug=1";`,
			wantRule: "flag-debug-param",
			wantHit:  true,
		},
		{
			name:     "staging hostname flagged",
			js:       `const host = "https://staging.api.example.com/v1";`,
			wantRule: "flag-internal-host",
			wantHit:  true,
		},
		{
			name:     "normal public hostname ignored",
			js:       `const host = "https://api.example.com/v1";`,
			wantRule: "flag-internal-host",
			wantHit:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := Scan(context.Background(), []collect.Asset{
				{URL: "https://example.com/app.js", Content: []byte(tc.js)},
			}, allRules, limits.Default())
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, f := range findings {
				if f.RuleID == tc.wantRule {
					if f.Certainty != "lead" {
						t.Errorf("expected certainty=lead for %s, got %q", f.RuleID, f.Certainty)
					}
					if tc.wantVal != "" && !strings.Contains(f.Value, tc.wantVal) {
						continue
					}
					found = true
					break
				}
			}
			if found != tc.wantHit {
				t.Fatalf("rule %q found=%v, want %v (findings=%+v)", tc.wantRule, found, tc.wantHit, findings)
			}
		})
	}
}
