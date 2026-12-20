package scope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateAllowed(t *testing.T) {
	rulesText := strings.Join([]string{
		"# Sample scope",
		"",
		"example.com",
		"*.example.com",
		"api.partner.example:8443",
		"https://portal.example/app",
		"bücher.example",
		"192.0.2.10",
		"[2001:db8::1]",
		"!admin.example.com",
		"!*.internal.example.com",
		"!example.com/logout",
		"!https://portal.example/app/secret",
	}, "\n")

	rules, err := ParseReader(strings.NewReader(rulesText))
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}
	gate := New(rules)

	tests := []struct {
		name       string
		url        string
		wantAllow  bool
		wantReason string
	}{
		{name: "exact host https", url: "https://example.com/main.js", wantAllow: true},
		{name: "exact host http", url: "http://example.com/main.js", wantAllow: true},
		{name: "uppercase host", url: "HTTPS://EXAMPLE.COM/app.js", wantAllow: true},
		{name: "trailing dot FQDN", url: "https://example.com./app.js", wantAllow: true},
		{name: "default https port stripped", url: "https://example.com:443/app.js", wantAllow: true},
		{name: "default http port stripped", url: "http://example.com:80/app.js", wantAllow: true},
		{name: "subdomain matches wildcard", url: "https://app.example.com/bundle.js", wantAllow: true},
		{name: "nested subdomain matches wildcard", url: "https://a.b.example.com/bundle.js", wantAllow: true},
		{name: "explicit port match", url: "https://api.partner.example:8443/v1.js", wantAllow: true},
		{name: "explicit port mismatch", url: "https://api.partner.example:9443/v1.js", wantAllow: false, wantReason: "not in scope"},
		{name: "path prefix exact", url: "https://portal.example/app", wantAllow: true},
		{name: "path prefix child", url: "https://portal.example/app/main.js", wantAllow: true},
		{name: "path prefix boundary prevents bypass", url: "https://portal.example/app2/main.js", wantAllow: false, wantReason: "not in scope"},
		{name: "path traversal normalized", url: "https://portal.example/app/../other.js", wantAllow: false, wantReason: "not in scope"},
		{name: "scheme restriction enforced", url: "http://portal.example/app/main.js", wantAllow: false, wantReason: "not in scope"},
		{name: "IDNA unicode host matches", url: "https://bücher.example/index.js", wantAllow: true},
		{name: "IDNA punycode host matches", url: "https://xn--bcher-kva.example/index.js", wantAllow: true},
		{name: "IPv4 exact match", url: "https://192.0.2.10/a.js", wantAllow: true},
		{name: "IPv4-mapped IPv6 unmaps to IPv4", url: "https://[::ffff:192.0.2.10]/a.js", wantAllow: true},
		{name: "IPv6 exact match", url: "https://[2001:db8::1]/a.js", wantAllow: true},

		// Negations
		{name: "negated exact host", url: "https://admin.example.com/a.js", wantAllow: false, wantReason: "excluded"},
		{name: "negated wildcard subdomain", url: "https://db.internal.example.com/a.js", wantAllow: false, wantReason: "excluded"},
		{name: "negated path exact", url: "https://example.com/logout", wantAllow: false, wantReason: "excluded"},
		{name: "negated path child", url: "https://example.com/logout/confirm", wantAllow: false, wantReason: "excluded"},
		{name: "negated path boundary ok", url: "https://example.com/logout2", wantAllow: true},
		{name: "negated path via traversal", url: "https://example.com/a/../logout", wantAllow: false, wantReason: "excluded"},
		{name: "negated nested path", url: "https://portal.example/app/secret/key.js", wantAllow: false, wantReason: "excluded"},

		// Tricky / adversarial bypass attempts
		{name: "suffix spoof example.com.evil.com", url: "https://example.com.evil.com/a.js", wantAllow: false, wantReason: "not in scope"},
		{name: "prefix spoof notexample.com", url: "https://notexample.com/a.js", wantAllow: false, wantReason: "not in scope"},
		{name: "path spoof evil.com/example.com", url: "https://evil.com/example.com/a.js", wantAllow: false, wantReason: "not in scope"},
		{name: "userinfo trick a@evil.com", url: "https://a@evil.com/a.js", wantAllow: false, wantReason: "userinfo"},
		{name: "userinfo spoof example.com@evil.com", url: "https://example.com@evil.com/a.js", wantAllow: false, wantReason: "userinfo"},
		{name: "userinfo spoof against allowed host", url: "https://user:pass@example.com/a.js", wantAllow: false, wantReason: "userinfo"},
		{name: "backslash authority confusion", url: `https://evil.com\@example.com/a.js`, wantAllow: false, wantReason: "backslash"},
		{name: "percent-encoded host dot", url: "https://example%2ecom/a.js", wantAllow: false, wantReason: "percent-encoding"},
		{name: "decimal IP form", url: "http://3221225994/a.js", wantAllow: false, wantReason: "ambiguous numeric"},
		{name: "decimal loopback IP", url: "http://2130706433/a.js", wantAllow: false, wantReason: "ambiguous numeric"},
		{name: "hex IP form", url: "http://0x7f000001/a.js", wantAllow: false, wantReason: "ambiguous numeric"},
		{name: "octal IP form", url: "http://0177.0.0.1/a.js", wantAllow: false, wantReason: "ambiguous numeric"},
		{name: "shortened IPv4 form", url: "http://127.1/a.js", wantAllow: false, wantReason: "ambiguous numeric"},
		{name: "mixed hex IPv4 form", url: "http://0xc0.0.2.10/a.js", wantAllow: false, wantReason: "ambiguous numeric"},
		{name: "double trailing dot", url: "https://example.com../a.js", wantAllow: false, wantReason: "consecutive trailing dots"},
		{name: "file scheme rejected", url: "file:///etc/passwd", wantAllow: false, wantReason: "unsupported URL scheme"},
		{name: "javascript scheme rejected", url: "javascript:alert(1)", wantAllow: false, wantReason: "unsupported URL scheme"},
		{name: "empty URL", url: "", wantAllow: false, wantReason: "empty URL"},
		{name: "whitespace in URL", url: "https://example.com/a b.js", wantAllow: false, wantReason: "whitespace"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, reason := gate.Allowed(tc.url)
			if allowed != tc.wantAllow {
				t.Fatalf("Allowed(%q) = (%v, %q), want %v", tc.url, allowed, reason, tc.wantAllow)
			}
			if reason == "" {
				t.Fatalf("Allowed(%q) returned empty reason", tc.url)
			}
			if tc.wantReason != "" && !strings.Contains(reason, tc.wantReason) {
				t.Errorf("Allowed(%q) reason = %q, want substring %q", tc.url, reason, tc.wantReason)
			}
		})
	}
}

func TestWildcardDoesNotMatchApex(t *testing.T) {
	rules, err := ParseReader(strings.NewReader("*.example.com\n"))
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}
	gate := New(rules)
	if allowed, reason := gate.Allowed("https://example.com/"); allowed {
		t.Fatalf("expected apex example.com not to match *.example.com, got allowed (%s)", reason)
	}
	if allowed, reason := gate.Allowed("https://sub.example.com/"); !allowed {
		t.Fatalf("expected sub.example.com to match *.example.com, got denied (%s)", reason)
	}
}

func TestParseRuleErrors(t *testing.T) {
	tests := []string{
		"",
		"!",
		"ftp://example.com",
		"example.com@evil.com",
		`example.com\evil`,
		"*example.com",
		"foo.*.example.com",
		"*.192.0.2.1",
		"example.com?foo=bar",
		"2130706433",
		"0177.0.0.1",
		"example.com:abc",
		"example.com:000",
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			if r, err := ParseRule(raw); err == nil {
				t.Fatalf("ParseRule(%q) expected error, got %+v", raw, r)
			}
		})
	}
}

func TestBuildGateAndScopeFile(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "scope.txt")
	if err := os.WriteFile(scopePath, []byte("*.allowed.example\n!secret.allowed.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// When scope file has allow rules, out-of-scope targets are NOT auto-added.
	g, err := BuildGate([]string{"https://evil.example/"}, []string{"extra.example"}, scopePath)
	if err != nil {
		t.Fatalf("BuildGate failed: %v", err)
	}
	if ok, _ := g.Allowed("https://evil.example/"); ok {
		t.Errorf("expected evil.example to be blocked when scope file defines allow rules")
	}
	if ok, _ := g.Allowed("https://app.allowed.example/"); !ok {
		t.Errorf("expected app.allowed.example to be allowed")
	}
	if ok, _ := g.Allowed("https://secret.allowed.example/"); ok {
		t.Errorf("expected secret.allowed.example to be denied by negation")
	}
	if ok, _ := g.Allowed("https://extra.example/"); !ok {
		t.Errorf("expected extra.example from --include-host to be allowed")
	}

	// When no scope file is given, default scope is target hosts + include hosts.
	defaultGate, err := BuildGate([]string{"https://target.example/index.html"}, []string{"cdn.target.example"}, "")
	if err != nil {
		t.Fatalf("BuildGate default failed: %v", err)
	}
	if ok, _ := defaultGate.Allowed("https://target.example/app.js"); !ok {
		t.Errorf("expected target.example to be allowed")
	}
	if ok, _ := defaultGate.Allowed("https://cdn.target.example/app.js"); !ok {
		t.Errorf("expected cdn.target.example to be allowed")
	}
	if ok, _ := defaultGate.Allowed("https://other.example/app.js"); ok {
		t.Errorf("expected other.example to be blocked")
	}

	// Negation-only scope file still allows target hosts minus negated hosts.
	negPath := filepath.Join(dir, "neg.txt")
	if err := os.WriteFile(negPath, []byte("!logout.target.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	negGate, err := BuildGate([]string{"https://target.example/", "https://logout.target.example/"}, nil, negPath)
	if err != nil {
		t.Fatalf("BuildGate negation-only failed: %v", err)
	}
	if ok, _ := negGate.Allowed("https://target.example/"); !ok {
		t.Errorf("expected target.example to be allowed")
	}
	if ok, _ := negGate.Allowed("https://logout.target.example/"); ok {
		t.Errorf("expected logout.target.example to be denied")
	}
}
