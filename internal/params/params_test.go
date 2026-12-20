package params

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/output"
)

func sampleFindings() []output.Finding {
	return []output.Finding{
		{
			Type:        "endpoint",
			Method:      "POST",
			Value:       "/api/v1/users/{param}/orders/{param}",
			ResolvedURL: "https://api.example.com/v1/users/{param}/orders/{param}",
			Params:      []string{"user_id", "is_active", "note"},
			Headers:     []string{"Authorization", "X-Trace"},
			SourceURL:   "https://example.com/app.js",
			RuleID:      "endpoint-fetch",
			Confidence:  92,
		},
		{
			Type:        "endpoint",
			Method:      "GET",
			Value:       "/api/v1/search",
			ResolvedURL: "https://api.example.com/v1/search",
			Params:      []string{"user_id", "q", "page"},
			SourceURL:   "https://example.com/app.js",
			RuleID:      "endpoint-axios",
			Confidence:  90,
		},
		{
			Type:       "endpoint",
			Method:     "WS",
			Value:      "wss://ws.example.com/live",
			SourceURL:  "https://example.com/app.js",
			RuleID:     "endpoint-websocket",
			Confidence: 88,
		},
		{
			Type:       "secret",
			Severity:   "high",
			Value:      "AKIAIOSFODNN7EXAMPLE",
			SourceURL:  "https://example.com/app.js",
			RuleID:     "aws-access-key-id",
			Confidence: 88,
		},
	}
}

func TestBuildInventoryAndWordlistFrequency(t *testing.T) {
	inv := BuildInventory(sampleFindings())
	if len(inv.Endpoints) != 3 {
		t.Fatalf("got %d endpoints, want 3", len(inv.Endpoints))
	}
	if inv.Wordlist[0].Name != "user_id" || inv.Wordlist[0].Count != 2 {
		t.Fatalf("expected user_id most frequent (count 2), got %+v", inv.Wordlist)
	}

	var buf bytes.Buffer
	if err := WriteWordlist(&buf, inv); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if lines[0] != "user_id" {
		t.Fatalf("expected user_id first in wordlist, got %v", lines)
	}

	// Type inference spot checks.
	if got := InferType("user_id"); got != "integer" {
		t.Errorf("InferType(user_id) = %q, want integer", got)
	}
	if got := InferType("is_active"); got != "boolean" {
		t.Errorf("InferType(is_active) = %q, want boolean", got)
	}
	if got := InferType("note"); got != "string" {
		t.Errorf("InferType(note) = %q, want string", got)
	}
}

func TestExportOpenAPISpecValidation(t *testing.T) {
	inv := BuildInventory(sampleFindings())
	var buf bytes.Buffer
	if err := Export(&buf, inv, "openapi", "https://example.com"); err != nil {
		t.Fatal(err)
	}

	var spec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &spec); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	// Validate OpenAPI 3.0.x structural invariants.
	ver, _ := spec["openapi"].(string)
	if !strings.HasPrefix(ver, "3.0.") {
		t.Fatalf("openapi version = %q, want 3.0.x", ver)
	}
	info, ok := spec["info"].(map[string]any)
	if !ok || info["title"] == "" || info["version"] == "" {
		t.Fatalf("invalid info block: %+v", spec["info"])
	}
	servers, ok := spec["servers"].([]any)
	if !ok || len(servers) == 0 {
		t.Fatalf("expected non-empty servers array")
	}
	for _, s := range servers {
		sm := s.(map[string]any)
		u, err := url.Parse(sm["url"].(string))
		if err != nil || u.Scheme == "" || u.Host == "" {
			t.Fatalf("invalid server URL: %+v", sm)
		}
	}

	paths, ok := spec["paths"].(map[string]any)
	if !ok || len(paths) != 2 {
		t.Fatalf("expected 2 HTTP paths (excluding WS), got %+v", paths)
	}

	reBrace := regexp.MustCompile(`\{([^}]+)\}`)
	for pKey, rawItem := range paths {
		if !strings.HasPrefix(pKey, "/") {
			t.Fatalf("path %q must start with '/'", pKey)
		}
		item := rawItem.(map[string]any)
		wantPathParams := make(map[string]bool)
		for _, m := range reBrace.FindAllStringSubmatch(pKey, -1) {
			if wantPathParams[m[1]] {
				t.Fatalf("duplicate path parameter name %q in %q", m[1], pKey)
			}
			wantPathParams[m[1]] = true
		}

		for verb, rawOp := range item {
			if !validOpenAPIVerb[verb] {
				t.Fatalf("invalid HTTP verb %q under %q", verb, pKey)
			}
			op := rawOp.(map[string]any)
			responses, ok := op["responses"].(map[string]any)
			if !ok || len(responses) == 0 {
				t.Fatalf("operation %s %s missing responses", verb, pKey)
			}
			declaredPath := make(map[string]bool)
			if paramsList, ok := op["parameters"].([]any); ok {
				for _, rp := range paramsList {
					pm := rp.(map[string]any)
					inVal := pm["in"].(string)
					if inVal != "query" && inVal != "path" && inVal != "header" && inVal != "cookie" {
						t.Fatalf("invalid parameter.in %q", inVal)
					}
					if inVal == "path" {
						if pm["required"] != true {
							t.Fatalf("path parameter %q must have required=true", pm["name"])
						}
						declaredPath[pm["name"].(string)] = true
					}
				}
			}
			for name := range wantPathParams {
				if !declaredPath[name] {
					t.Fatalf("path template param %q missing from parameters of %s %s", name, verb, pKey)
				}
			}
		}
	}
}

func TestExportPostmanBurpFFUFCurl(t *testing.T) {
	inv := BuildInventory(sampleFindings())

	t.Run("postman v2.1", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Export(&buf, inv, "postman", "https://example.com"); err != nil {
			t.Fatal(err)
		}
		var col postmanCollection
		if err := json.Unmarshal(buf.Bytes(), &col); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(col.Info.Schema, "v2.1.0") || len(col.Item) != 2 {
			t.Fatalf("unexpected postman export: %+v", col)
		}
		if strings.Contains(buf.String(), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatal("secret leaked in postman export")
		}
	})

	t.Run("burp url list", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Export(&buf, inv, "burp", "https://example.com"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "https://api.example.com/v1/search\n") {
			t.Fatalf("unexpected burp export: %q", buf.String())
		}
	})

	t.Run("ffuf fuzz urls", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Export(&buf, inv, "ffuf", "https://example.com"); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if !strings.Contains(out, "/v1/users/FUZZ/orders/FUZZ") || !strings.Contains(out, "q=FUZZ") {
			t.Fatalf("unexpected ffuf export: %q", out)
		}
	})

	t.Run("curl commands", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Export(&buf, inv, "curl", "https://example.com"); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if !strings.Contains(out, "curl -sS -X POST") || !strings.Contains(out, "Authorization: REDACTED") {
			t.Fatalf("unexpected curl export: %q", out)
		}
	})

	t.Run("invalid format", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Export(&buf, inv, "graphql", ""); err == nil {
			t.Fatal("expected error for unsupported export format")
		}
	})
}
