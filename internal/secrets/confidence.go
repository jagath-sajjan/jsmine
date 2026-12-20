package secrets

import (
	"math"
	"strings"
)

var (
	positiveContextWords = []string{
		"secret", "apikey", "api_key", "api-key", "token", "auth",
		"password", "passwd", "credential", "bearer", "private", "prod", "live",
	}
	negativeContextWords = []string{
		"mock", "fake", "dummy", "sample", "example", "placeholder",
		"fixture", "todo", "fixme", "demo", "sandbox", "docs",
	}
	placeholderSubstrings = []string{
		"your_api_key", "your-api-key", "your_key", "your_secret", "your_token",
		"replace_me", "replaceme", "change_me", "changeme", "insert_here",
		"placeholder", "xxxxxx", "000000", "12345678", "abcdef", "aaaaaaaa",
		"example", "fake", "dummy", "test_key", "my_secret",
	}
	testPathMarkers = []string{
		"/test/", "/tests/", "/__tests__/", "/__mocks__/", "/mock/", "/mocks/",
		"/fixture/", "/fixtures/", "/storybook/", ".test.js", ".spec.js", ".mock.js",
		".test.ts", ".spec.ts",
	}
)

// Entropy calculates the Shannon entropy (bits per byte) of s.
func Entropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// ScoreInput carries the signals used by ScoreConfidence.
type ScoreInput struct {
	BaseConfidence int
	Value          string
	Entropy        float64
	Context        string
	SourceURL      string
	FromSourceMap  bool
	ArchivedAt     string
}

// ScoreConfidence adjusts a rule's base confidence using entropy, nearby
// context keywords, placeholder detection, file origin, and test/mock paths.
// The returned score is clamped to [0, 100].
func ScoreConfidence(in ScoreInput) int {
	score := in.BaseConfidence

	// 1. Entropy adjustment.
	switch {
	case in.Entropy >= 4.5:
		score += 8
	case in.Entropy < 2.5:
		score -= 20
	}

	// 2. Nearby context keywords (one positive bonus, one negative penalty max).
	ctxLower := strings.ToLower(in.Context)
	for _, kw := range positiveContextWords {
		if strings.Contains(ctxLower, kw) {
			score += 5
			break
		}
	}
	for _, kw := range negativeContextWords {
		if strings.Contains(ctxLower, kw) {
			score -= 25
			break
		}
	}

	// 3. Placeholder detection on the matched value itself.
	if IsPlaceholder(in.Value) {
		score -= 35
	}

	// 4. File origin adjustments.
	if in.FromSourceMap {
		score += 5
	}
	if in.ArchivedAt != "" {
		score -= 5
	}

	// 5. Test/mock/vendor path penalties.
	lowerPath := strings.ToLower(in.SourceURL)
	for _, marker := range testPathMarkers {
		if strings.Contains(lowerPath, marker) {
			score -= 25
			break
		}
	}
	if strings.Contains(lowerPath, "node_modules/") {
		score -= 15
	}

	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

// IsPlaceholder reports whether val contains common dummy/placeholder tokens.
func IsPlaceholder(val string) bool {
	lower := strings.ToLower(val)
	for _, p := range placeholderSubstrings {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}
