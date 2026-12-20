package scope

import "testing"

func FuzzParseRuleAndAllowed(f *testing.F) {
	seeds := []struct {
		rule string
		url  string
	}{
		{"example.com", "https://example.com/app.js"},
		{"*.example.com", "https://example.com.evil.com/a.js"},
		{"!admin.example.com", "https://admin.example.com/"},
		{"https://example.com/api", "https://example.com/api/../other"},
		{"example.com", "https://example.com@evil.com/"},
		{"example.com", "http://2130706433/"},
		{"example.com", "http://0177.0.0.1/"},
		{"bücher.example", "https://xn--bcher-kva.example/"},
	}
	for _, s := range seeds {
		f.Add(s.rule, s.url)
	}
	f.Fuzz(func(t *testing.T, rawRule, rawURL string) {
		r, err := ParseRule(rawRule)
		if err != nil {
			return
		}
		g := New([]Rule{r})
		allowed, reason := g.Allowed(rawURL)
		if reason == "" {
			t.Fatalf("empty reason for Allowed(%q) with rule %q", rawURL, rawRule)
		}
		// Hard invariant: userinfo URLs must never be allowed.
		if allowed && (len(rawURL) > 0 && containsRawAtInAuthority(rawURL)) {
			t.Fatalf("URL with userinfo allowed: rule=%q url=%q", rawRule, rawURL)
		}
	})
}

func containsRawAtInAuthority(raw string) bool {
	for i := 0; i < len(raw)-2; i++ {
		if raw[i] == ':' && raw[i+1] == '/' && raw[i+2] == '/' {
			for j := i + 3; j < len(raw); j++ {
				if raw[j] == '/' || raw[j] == '?' || raw[j] == '#' {
					return false
				}
				if raw[j] == '@' {
					return true
				}
			}
			return false
		}
	}
	return false
}
