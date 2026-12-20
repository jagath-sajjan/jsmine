package secrets

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

func makeFakeJWT(header, payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(header)) + "." + enc([]byte(payload)) + ".fakeSigValue12345678"
}

func TestEveryDefaultRulePositiveAndNegative(t *testing.T) {
	allRules, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}

	// Synthetic / clearly fake samples only (assembled with prefix concatenation
	// so static secret scanners do not confuse fixtures with real credentials).
	samples := map[string]struct {
		positive string
		negative string
	}{
		"aws-access-key-id": {
			positive: `const id = "AKIA" + ""; const full = "AKIAIOSFODNN7EXAMPLE";`,
			negative: `const id = "AKIA_SHORT";`,
		},
		"aws-secret-access-key": {
			positive: `const aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";`,
			negative: `const aws_secret_access_key = "too-short";`,
		},
		"google-api-key": {
			positive: `const k = "` + "AIza" + `SyD9k8f7G6h5J4k3L2m1N0p9Q8r7S6t5U4v";`,
			negative: `const k = "AIzaShort";`,
		},
		"google-oauth-client-id": {
			positive: `const cid = "123456789012-abc123def456ghi789.apps.googleusercontent.com";`,
			negative: `const cid = "example.com";`,
		},
		"google-service-account": {
			positive: `{"type": "service_account", "project_id": "demo", "private_key": "-----BEGIN ` + `PRIVATE KEY-----"}`,
			negative: `{"type": "user_account", "name": "alice"}`,
		},
		"firebase-config": {
			positive: `const cfg = { authDomain: "demo-app-123.firebaseapp.com" };`,
			negative: `const cfg = { authDomain: "example.com" };`,
		},
		"firebase-database-url": {
			positive: `const db = "https://demo-proj.firebaseio.com";`,
			negative: `const db = "https://example.com/db";`,
		},
		"azure-storage-conn-string": {
			positive: `const cs = "DefaultEndpointsProtocol=https;AccountName=demoacct;AccountKey=0123456789abcdefghijklmnopqrstuvwxyz+/==";`,
			negative: `const cs = "DefaultEndpointsProtocol=https;AccountName=demoacct;";`,
		},
		"supabase-url": {
			positive: `const url = "https://abcdefghijklmno.supabase.co";`,
			negative: `const url = "https://api.example.com";`,
		},
		"supabase-service-role-key": {
			positive: `const supabase_service_role_key = "` + makeFakeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"role":"service_role","sub":"demo"}`) + `";`,
			negative: `const supabase_anon_label = "not-a-jwt";`,
		},
		"stripe-secret-key": {
			positive: `const k = "` + "sk_live_" + `51AbCdEfGhIjKlMnOpQrStUvWxYz01234";`,
			negative: `const k = "` + "sk_test_" + `short";`,
		},
		"stripe-restricted-key": {
			positive: `const k = "` + "rk_live_" + `51AbCdEfGhIjKlMnOpQrStUvWxYz01234";`,
			negative: `const k = "rk_demo_1234";`,
		},
		"stripe-publishable-key": {
			positive: `const k = "` + "pk_live_" + `51AbCdEfGhIjKlMnOpQrStUvWxYz01234";`,
			negative: `const k = "pk_demo_1234";`,
		},
		"twilio-account-sid": {
			positive: `const sid = "` + "AC" + `1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d";`,
			negative: `const sid = "AC1234";`,
		},
		"twilio-api-key": {
			positive: `const sid = "` + "SK" + `1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d";`,
			negative: `const sid = "SK1234";`,
		},
		"sendgrid-api-key": {
			positive: `const k = "` + "SG." + `AbCdEfGhIjKlMnOpQrStUv.0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";`,
			negative: `const k = "SG.short.key";`,
		},
		"mailgun-api-key": {
			positive: `const k = "` + "key-" + `1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d";`,
			negative: `const k = "key-nothex";`,
		},
		"slack-token": {
			positive: `const t = "` + "xoxb-" + `1234567890-9876543210-AbCdEfGhIjKlMnOpQrSt";`,
			negative: `const t = "xoxb-short";`,
		},
		"slack-webhook": {
			positive: `const w = "https://hooks.slack.` + `com/services/` + `T01ABCDEF/` + `B01GHIJKL/` + `AbCdEfGhIjKlMnOpQrStUvWx";`,
			negative: `const w = "https://hooks.example.com/services/a/b/c";`,
		},
		"github-token": {
			positive: `const t = "` + "ghp_" + `1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r";`,
			negative: `const t = "ghp_short";`,
		},
		"gitlab-token": {
			positive: `const t = "` + "glpat-" + `AbCdEf1234567890_-xyZW";`,
			negative: `const t = "glpat-short";`,
		},
		"mapbox-public-token": {
			positive: `const t = "` + "pk.eyJ" + `1c2VyIjoiZGVtbyJ9.AbCdEfGhIjKlMnOpQr";`,
			negative: `const t = "pk.short";`,
		},
		"mapbox-secret-token": {
			positive: `const t = "` + "sk.eyJ" + `1c2VyIjoiZGVtbyJ9.AbCdEfGhIjKlMnOpQr";`,
			negative: `const t = "sk.short";`,
		},
		"algolia-api-key": {
			positive: `const algoliaKey = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d";`,
			negative: `const color = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d";`,
		},
		"sentry-dsn": {
			positive: `const dsn = "https://1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d@o123.ingest.sentry.io/456789";`,
			negative: `const dsn = "https://sentry.io/about";`,
		},
		"cloudinary-url": {
			positive: `const u = "cloudinary://123456789012345:AbCdEfGhIjKlMnOpQrStUv@demo-cloud";`,
			negative: `const u = "cloudinary://invalid";`,
		},
		"okta-auth0-identifier": {
			positive: `const issuer = "https://dev-12345.okta.com";`,
			negative: `const issuer = "https://login.example.com";`,
		},
		"jwt-token": {
			positive: `const jwt = "` + makeFakeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890","exp":1893456000}`) + `";`,
			negative: `const jwt = "not.a.jwt";`,
		},
		"private-key-block": {
			positive: "const k = `-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----`;",
			negative: "const k = '-----BEGIN CERTIFICATE-----';",
		},
		"basic-auth-url": {
			positive: `const u = "https://svc_reader:S3cur3T0k3n99@api.internal.test/v1";`,
			negative: `const u = "https://user:pass@example.com/v1";`,
		},
		"generic-secret-assignment": {
			positive: `const api_key = "Zr9XvL2qP8mK4xN6wT1yH5jB3cF7dG";`,
			negative: `const api_key = "aaaaaaaaaaaaaaaaaaaa";`,
		},
	}

	for _, r := range allRules {
		if r.Type != rules.TypeSecret {
			continue
		}
		pair, ok := samples[r.ID]
		if !ok {
			t.Fatalf("missing positive/negative test fixture for default rule %q", r.ID)
		}
		t.Run(r.ID, func(t *testing.T) {
			pos := ScanSample(r, "app.js", pair.positive)
			if len(pos) == 0 {
				t.Errorf("rule %q failed to match positive fixture: %q", r.ID, pair.positive)
			}
			neg := ScanSample(r, "app.js", pair.negative)
			if len(neg) != 0 {
				t.Errorf("rule %q unexpectedly matched negative fixture: %+v", r.ID, neg)
			}
		})
	}
}

func TestASTConcatenatedSecretAndDedupe(t *testing.T) {
	allRules, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	assets := []collect.Asset{
		{
			URL:     "https://example.com/a.js",
			Content: []byte(`const P = "sk_live_"; const K = P + "51AbCdEfGhIjKlMnOpQrStUvWxYz";`),
		},
		{
			URL:     "https://example.com/b.js",
			Content: []byte(`const K2 = "` + "sk_live_" + `51AbCdEfGhIjKlMnOpQrStUvWxYz";`),
		},
	}
	res, err := Scan(context.Background(), assets, allRules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var stripe *Finding
	for i := range res.Findings {
		if res.Findings[i].RuleID == "stripe-secret-key" {
			stripe = &res.Findings[i]
			break
		}
	}
	if stripe == nil {
		t.Fatalf("expected AST-concatenated stripe key to be caught, got %+v", res.Findings)
	}
	if len(stripe.Locations) != 2 {
		t.Errorf("expected 2 merged locations via SHA-256 dedupe, got %+v", stripe.Locations)
	}
}

func TestJWTAlgNoneAndExpiry(t *testing.T) {
	allRules, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	jwtNone := makeFakeJWT(`{"alg":"none","typ":"JWT"}`, `{"sub":"admin","exp":1700000000}`)
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	res, err := Scan(context.Background(), []collect.Asset{
		{URL: "https://example.com/auth.js", Content: []byte(`const t = "` + jwtNone + `";`)},
	}, allRules, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	var f *Finding
	for i := range res.Findings {
		if res.Findings[i].RuleID == "jwt-token" {
			f = &res.Findings[i]
			break
		}
	}
	if f == nil {
		t.Fatalf("expected jwt-token finding, got %+v", res.Findings)
	}
	if f.Severity != output.SeverityHigh {
		t.Errorf("expected alg:none JWT elevated to high, got %s", f.Severity)
	}
	if !strings.Contains(f.Note, "INSECURE_ALG_NONE") || !strings.Contains(f.Note, "expired=") {
		t.Errorf("unexpected JWT note: %q", f.Note)
	}
}

func TestConfidenceScoringAdjustments(t *testing.T) {
	prod := ScoreConfidence(ScoreInput{
		BaseConfidence: 80,
		Value:          "K7mN9pQ2rT5vW8xZ1bC4dF6gH3jL",
		Entropy:        4.8,
		Context:        "const prod_secret_key = ...",
		SourceURL:      "https://example.com/src/auth.ts",
		FromSourceMap:  true,
	})
	testPlaceholder := ScoreConfidence(ScoreInput{
		BaseConfidence: 80,
		Value:          "YOUR_API_KEY_EXAMPLE_000000",
		Entropy:        2.2,
		Context:        "const mock_key = ...",
		SourceURL:      "https://example.com/__tests__/auth.spec.js",
	})
	if prod <= 90 {
		t.Errorf("expected high confidence for prod source map key, got %d", prod)
	}
	if testPlaceholder >= 20 {
		t.Errorf("expected very low confidence for placeholder/test key, got %d", testPlaceholder)
	}
}

func TestFalsePositiveCorpus(t *testing.T) {
	allRules, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	corpus := `
		const uuid = "550e8400-e29b-41d4-a716-446655440000";
		const api_key = "550e8400-e29b-41d4-a716-446655440000";
		const sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
		const color = "#ff00aa";
		const doc = "https://user:pass@example.com/docs";
		const endpoint = "https://api.example.com/v1/users";
		const placeholder = "password = 'passwordpassword'";
		const lorem = "Lorem ipsum dolor sit amet, consectetur adipiscing elit.";
	`
	res, err := Scan(context.Background(), []collect.Asset{
		{URL: "https://example.com/bundle.js", Content: []byte(corpus)},
	}, allRules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings on false-positive corpus, got %+v", res.Findings)
	}
	_ = slices.Sort[[]string]
}
