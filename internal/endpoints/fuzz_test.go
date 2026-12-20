package endpoints

import "testing"

func FuzzNormalizeAndResolve(f *testing.F) {
	seeds := []struct {
		ep   string
		base string
	}{
		{"/api/v1/users/:id?active=true#top", "https://api.example.com/v1"},
		{"//evil.com/path", "https://api.example.com"},
		{"/api//v2///items/${id}", "https://api.example.com/api"},
		{"application/json", "https://api.example.com"},
		{"https://api.example.com:8443/graphql?q=1", ""},
	}
	for _, s := range seeds {
		f.Add(s.ep, s.base)
	}
	f.Fuzz(func(_ *testing.T, ep, base string) {
		cleaned, _ := normalizeEndpoint(ep)
		_ = isNoise(cleaned, false)
		_, _ = isPlainAPIString(ep)
		_ = resolveAgainstBase(cleaned, base)
	})
}
