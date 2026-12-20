package endpoints

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
)

func TestExtractSnippetsTable(t *testing.T) {
	tests := []struct {
		name       string
		js         string
		wantMethod string
		wantURL    string
		wantParams []string
		wantHdrs   []string
		wantRes    string
		wantExtr   string
	}{
		{
			name:       "fetch with method body headers",
			js:         `fetch("/api/users?dry=1", { method: "POST", headers: { Authorization: "x", "X-CSRF": "y" }, body: JSON.stringify({ name: "a" }) });`,
			wantMethod: "POST",
			wantURL:    "/api/users",
			wantParams: []string{"dry", "name"},
			wantHdrs:   []string{"Authorization", "X-CSRF"},
			wantExtr:   "ast",
		},
		{
			name:       "axios method helper",
			js:         `axios.patch("/api/items/42", { title: "t" });`,
			wantMethod: "PATCH",
			wantURL:    "/api/items/42",
			wantParams: []string{"title"},
			wantExtr:   "ast",
		},
		{
			name:       "axios config object with baseURL",
			js:         `const client = axios.create({ baseURL: "https://api.example.com/v2" }); axios({ url: "/orders", method: "DELETE", params: { force: true } });`,
			wantMethod: "DELETE",
			wantURL:    "/orders",
			wantParams: []string{"force"},
			wantRes:    "https://api.example.com/v2/orders",
			wantExtr:   "ast",
		},
		{
			name:       "xhr open",
			js:         `const xhr = new XMLHttpRequest(); xhr.open("PUT", "/api/profile");`,
			wantMethod: "PUT",
			wantURL:    "/api/profile",
			wantExtr:   "ast",
		},
		{
			name:       "jquery ajax",
			js:         `$.ajax({ url: "/api/legacy", type: "POST", data: { id: 1 }, headers: { "X-Req": "1" } });`,
			wantMethod: "POST",
			wantURL:    "/api/legacy",
			wantParams: []string{"id"},
			wantHdrs:   []string{"X-Req"},
			wantExtr:   "ast",
		},
		{
			name:       "sendBeacon",
			js:         `navigator.sendBeacon("/api/analytics", payload);`,
			wantMethod: "POST",
			wantURL:    "/api/analytics",
			wantExtr:   "ast",
		},
		{
			name:       "WebSocket",
			js:         `new WebSocket("wss://example.com/ws/chat");`,
			wantMethod: "WS",
			wantURL:    "wss://example.com/ws/chat",
			wantExtr:   "ast",
		},
		{
			name:       "EventSource",
			js:         `new EventSource("/api/events");`,
			wantMethod: "SSE",
			wantURL:    "/api/events",
			wantExtr:   "ast",
		},
		{
			name:       "dynamic import (fallback tokenizer)",
			js:         `import("./chunks/secret.js");`,
			wantMethod: "IMPORT",
			wantURL:    "./chunks/secret.js",
			wantExtr:   "heuristic",
		},
		{
			name:       "ky client",
			js:         `ky.post("/api/ky", { json: { token: "t" } });`,
			wantMethod: "POST",
			wantURL:    "/api/ky",
			wantParams: []string{"token"},
			wantExtr:   "ast",
		},
		{
			name:       "superagent client",
			js:         `superagent.get("/api/sa");`,
			wantMethod: "GET",
			wantURL:    "/api/sa",
			wantExtr:   "ast",
		},
		{
			name:       "got client",
			js:         `got.delete("/api/got");`,
			wantMethod: "DELETE",
			wantURL:    "/api/got",
			wantExtr:   "ast",
		},
		{
			name:       "graphql mutation",
			js:         "const m = gql`mutation DeleteUser($id: ID!) { deleteUser(id: $id) }`;",
			wantMethod: "GRAPHQL",
			wantURL:    "mutation:DeleteUser",
			wantExtr:   "ast",
		},
		{
			name:       "express route",
			js:         `app.get("/api/admin/:userId", handler);`,
			wantMethod: "GET",
			wantURL:    "/api/admin/{param}",
			wantExtr:   "ast",
		},
		{
			name:       "react vue angular route object",
			js:         `const routes = [{ path: "/settings/:tab", component: Settings }];`,
			wantMethod: "ROUTE",
			wantURL:    "/settings/{param}",
			wantExtr:   "ast",
		},
		{
			name:       "plain string heuristic",
			js:         `const x = "/api/v3/billing";`,
			wantMethod: "ANY",
			wantURL:    "/api/v3/billing",
			wantExtr:   "heuristic",
		},
		{
			name:       "fallback extraction on broken JS",
			js:         `const broken = {{{ fetch("/api/broken-ast");`,
			wantMethod: "GET",
			wantURL:    "/api/broken-ast",
			wantExtr:   "heuristic",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Extract(context.Background(), []collect.Asset{
				{URL: "https://example.com/test.js", Content: []byte(tc.js)},
			}, Options{})
			if err != nil {
				t.Fatalf("Extract failed: %v", err)
			}
			var matched *Endpoint
			for i := range res.Endpoints {
				if res.Endpoints[i].Method == tc.wantMethod && res.Endpoints[i].URL == tc.wantURL {
					matched = &res.Endpoints[i]
					break
				}
			}
			if matched == nil {
				t.Fatalf("missing endpoint %s %s; got %+v", tc.wantMethod, tc.wantURL, res.Endpoints)
			}
			if tc.wantExtr != "" && matched.Extraction != tc.wantExtr {
				t.Errorf("Extraction = %q, want %q", matched.Extraction, tc.wantExtr)
			}
			if tc.wantRes != "" && matched.ResolvedURL != tc.wantRes {
				t.Errorf("ResolvedURL = %q, want %q", matched.ResolvedURL, tc.wantRes)
			}
			if len(tc.wantParams) > 0 && !slices.Equal(matched.Params, tc.wantParams) {
				t.Errorf("Params = %v, want %v", matched.Params, tc.wantParams)
			}
			if len(tc.wantHdrs) > 0 && !slices.Equal(matched.Headers, tc.wantHdrs) {
				t.Errorf("Headers = %v, want %v", matched.Headers, tc.wantHdrs)
			}
		})
	}
}

func TestNoiseFilteredAndGlobalDedupe(t *testing.T) {
	assets := []collect.Asset{
		{
			URL: "https://example.com/a.js",
			Content: []byte(`
				const m = "application/json";
				const ns = "http://www.w3.org/2000/svg";
				const d = "YYYY/MM/DD";
				const e = "and/or";
				const img = "/assets/logo.png";
				const r = "/api/v1/users";
			`),
		},
		{
			URL:           "https://example.com/b.js",
			FromSourceMap: true,
			ArchivedAt:    "2024-01-01T00:00:00Z",
			Content:       []byte(`fetch("/api/v1/users?active=true", { method: "GET" });`),
		},
		{
			URL:     "https://example.com/c.js",
			Content: []byte(`fetch("/api/v1/users", { method: "GET", headers: { "X-Key": "1" } });`),
		},
	}
	res, err := Extract(context.Background(), assets, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range res.Endpoints {
		switch ep.URL {
		case "application/json", "http://www.w3.org/2000/svg", "YYYY/MM/DD", "and/or", "/assets/logo.png":
			t.Fatalf("noise was not filtered: %+v", ep)
		}
	}
	var found *Endpoint
	for i := range res.Endpoints {
		if res.Endpoints[i].Method == "GET" && res.Endpoints[i].URL == "/api/v1/users" {
			found = &res.Endpoints[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected merged GET /api/v1/users, got %+v", res.Endpoints)
	}
	if len(found.Locations) != 2 {
		t.Errorf("expected 2 merged locations, got %+v", found.Locations)
	}
	if !slices.Contains(found.Params, "active") || !slices.Contains(found.Headers, "X-Key") {
		t.Errorf("expected merged params/headers, got params=%v headers=%v", found.Params, found.Headers)
	}
	if !found.FromSourceMap || found.ArchivedAt == "" {
		t.Errorf("expected metadata propagation, got %+v", found)
	}
}

func TestGoldenBundles(t *testing.T) {
	type goldenItem struct {
		Method      string   `json:"method"`
		URL         string   `json:"url"`
		ResolvedURL string   `json:"resolved_url,omitempty"`
		Params      []string `json:"params,omitempty"`
		Headers     []string `json:"headers,omitempty"`
		Extraction  string   `json:"extraction"`
		RuleID      string   `json:"rule_id"`
	}

	cases := []struct {
		name   string
		jsFile string
		golden string
	}{
		{name: "realistic bundle", jsFile: "realistic_bundle.js", golden: "realistic_bundle.golden.json"},
		{name: "messy minified bundle", jsFile: "minified_messy.js", golden: "minified_messy.golden.json"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jsBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "endpoints", tc.jsFile))
			if err != nil {
				t.Fatal(err)
			}
			goldenBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "endpoints", tc.golden))
			if err != nil {
				t.Fatal(err)
			}
			var want []goldenItem
			if err := json.Unmarshal(goldenBytes, &want); err != nil {
				t.Fatal(err)
			}

			res, err := Extract(context.Background(), []collect.Asset{
				{URL: "https://example.com/" + tc.jsFile, Content: jsBytes},
			}, Options{})
			if err != nil {
				t.Fatal(err)
			}

			got := make([]goldenItem, 0, len(res.Endpoints))
			for _, ep := range res.Endpoints {
				got = append(got, goldenItem{
					Method:      ep.Method,
					URL:         ep.URL,
					ResolvedURL: ep.ResolvedURL,
					Params:      ep.Params,
					Headers:     ep.Headers,
					Extraction:  ep.Extraction,
					RuleID:      ep.RuleID,
				})
			}

			for _, w := range want {
				if !slices.ContainsFunc(got, func(g goldenItem) bool {
					return g.Method == w.Method &&
						g.URL == w.URL &&
						g.ResolvedURL == w.ResolvedURL &&
						slices.Equal(g.Params, w.Params) &&
						slices.Equal(g.Headers, w.Headers) &&
						g.Extraction == w.Extraction &&
						g.RuleID == w.RuleID
				}) {
					t.Errorf("golden item missing: %+v\nall got: %+v", w, got)
				}
			}
		})
	}
}
