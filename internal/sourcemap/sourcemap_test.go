package sourcemap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

func TestSanitizeSourcePath(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr string
	}{
		{name: "webpack triple slash", raw: "webpack:///./src/App.tsx", want: "src/App.tsx"},
		{name: "webpack package prefix", raw: "webpack://my-app/src/index.ts", want: "my-app/src/index.ts"},
		{name: "file scheme stripped", raw: "file:///Users/alice/app/src/api.ts", want: "Users/alice/app/src/api.ts"},
		{name: "drive letter stripped", raw: `C:\proj\src\main.js`, want: "proj/src/main.js"},
		{name: "internal cleanable relative", raw: "src/features/../utils/net.ts", want: "src/utils/net.ts"},
		{name: "query stripped", raw: "webpack:///src/foo.vue?a1b2c3", want: "src/foo.vue"},
		{name: "traversal rejected", raw: "../../etc/passwd", wantErr: "escapes"},
		{name: "windows traversal rejected", raw: `..\..\windows\system32\config`, wantErr: "escapes"},
		{name: "drive traversal rejected", raw: `C:\..\..\etc\passwd`, wantErr: "escapes"},
		{name: "bare absolute path rejected", raw: "/etc/passwd", wantErr: "absolute"},
		{name: "null byte rejected", raw: "src/bad\x00.js", wantErr: "null byte"},
		{name: "control char rejected", raw: "src/bad\n.js", wantErr: "control"},
		{name: "empty rejected", raw: "   ", wantErr: "empty"},
		{name: "very long name shortened safely", raw: "src/" + strings.Repeat("a", 300) + ".js"},
		{name: "excessive depth rejected", raw: strings.Repeat("a/", 30) + "file.js", wantErr: "depth"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SanitizeSourcePath(tc.raw)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("SanitizeSourcePath(%q) expected error containing %q, got %q", tc.raw, tc.wantErr, got)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %q missing %q", err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SanitizeSourcePath(%q) unexpected error: %v", tc.raw, err)
			}
			if strings.HasPrefix(got, "/") || strings.Contains(got, "..") || strings.ContainsRune(got, '\x00') {
				t.Fatalf("unsafe sanitized path: %q", got)
			}
			if tc.want != "" && got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if len(got) > maxTotalRelBytes+20 {
				t.Fatalf("sanitized path too long (%d bytes): %q", len(got), got)
			}
		})
	}
}

func TestParseIndexedAndXSSI(t *testing.T) {
	payload := `)]}'
{
  "version": 3,
  "sections": [
    {
      "offset": {"line": 0, "column": 0},
      "map": {
        "version": 3,
        "sourceRoot": "src",
        "sources": ["admin/panel.ts", "no-content.ts"],
        "sourcesContent": ["export const admin = true;", null]
      }
    },
    {
      "offset": {"line": 10, "column": 0},
      "map": {
        "version": 3,
        "sources": ["webpack:///node_modules/.pnpm/react@18.2.0/node_modules/react/index.js"],
        "sourcesContent": ["module.exports = {};"]
      }
    }
  ]
}`
	m, err := Parse([]byte(payload), 1<<20, 100)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(m.Entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(m.Entries))
	}
	if m.Entries[0].RawPath != "src/admin/panel.ts" || !m.Entries[0].HasContent {
		t.Errorf("unexpected entry 0: %+v", m.Entries[0])
	}
	if m.Entries[1].RawPath != "src/no-content.ts" || m.Entries[1].HasContent {
		t.Errorf("unexpected entry 1: %+v", m.Entries[1])
	}
}

func TestRecoverMaliciousMapSymlinksAndLimits(t *testing.T) {
	mapsDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "pwn.txt")

	// Create a symlink inside mapsDir pointing outside to verify symlink refusal.
	linkPath := filepath.Join(mapsDir, "linked")
	if err := os.Symlink(outsideDir, linkPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	sources := []string{
		"../../etc/passwd",
		"/etc/shadow",
		"src/bad\x00.js",
		"linked/escape.js",
		"src/dup.js",
		"src/dup.js",
		"src/admin/secret.ts",
		"file:///Users/alicecorp/proj/src/index.ts",
		"webpack:///node_modules/.pnpm/axios@1.7.2/node_modules/axios/index.js",
		"src/only-path-no-content.ts",
	}
	contents := []*string{
		ptr("root:x:0:0"),
		ptr("shadow"),
		ptr("null"),
		ptr("symlink-escape"),
		ptr("first-version"),
		ptr("second-version"),
		ptr("export const route = '/api/internal/admin';"),
		ptr("export const ok = 1;"),
		ptr("module.exports = 'axios';"),
		nil,
	}

	rawMap, _ := json.Marshal(map[string]any{
		"version":        3,
		"sources":        sources,
		"sourcesContent": contents,
	})
	dataURI := "data:application/json;charset=utf-8;base64," + base64.StdEncoding.EncodeToString(rawMap)
	assets := []collect.Asset{
		{
			URL:        "https://example.com/bundle.js",
			SourceType: "external",
			Content:    []byte("console.log(1);\n//# sourceMappingURL=" + dataURI),
		},
	}

	res, err := Recover(context.Background(), assets, Options{
		MapsDir:  mapsDir,
		NoRedact: false,
	})
	if err != nil {
		t.Fatalf("Recover failed: %v", err)
	}

	if _, err := os.Stat(outsideFile); !os.IsNotExist(err) {
		t.Fatalf("outside file should not exist")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "escape.js")); !os.IsNotExist(err) {
		t.Fatalf("symlink escape file was written outside mapsDir!")
	}
	if res.Stats.RejectedPaths < 4 {
		t.Errorf("expected at least 4 rejected paths, got %d", res.Stats.RejectedPaths)
	}
	if res.Stats.MissingContent != 1 {
		t.Errorf("expected 1 missing content entry, got %d", res.Stats.MissingContent)
	}

	// Colliding src/dup.js with different content must produce 2 recovered files.
	dupCount := 0
	for _, a := range res.Assets {
		if !a.FromSourceMap {
			t.Errorf("recovered asset missing FromSourceMap flag: %+v", a)
		}
		if strings.Contains(a.URL, "dup") {
			dupCount++
		}
	}
	if dupCount != 2 {
		t.Errorf("expected 2 collision-suffixed dup files, got %d", dupCount)
	}

	// Verify findings: sourcemap-exposed (medium), dep (axios@1.7.2), internal-path, redacted dev-path.
	var sawExposed, sawDep, sawInternal, sawDev bool
	for _, f := range res.Findings {
		switch f.RuleID {
		case "sourcemap-exposed":
			sawExposed = f.Severity == output.SeverityMedium
		case "sourcemap-dependency":
			if f.Value == "axios@1.7.2" {
				sawDep = true
			}
		case "sourcemap-internal-path":
			if strings.Contains(f.Value, "src/admin/secret.ts") {
				sawInternal = true
			}
		case "sourcemap-dev-username":
			sawDev = true
			if strings.Contains(f.Value, "alicecorp") {
				t.Errorf("developer username leaked in redacted output: %q", f.Value)
			}
		}
	}
	if !sawExposed || !sawDep || !sawInternal || !sawDev {
		t.Fatalf("missing expected findings (exposed=%v dep=%v internal=%v dev=%v): %+v",
			sawExposed, sawDep, sawInternal, sawDev, res.Findings)
	}
}

func TestThousandsOfEntriesCapped(t *testing.T) {
	const count = 3000
	sources := make([]string, count)
	contents := make([]string, count)
	for i := 0; i < count; i++ {
		sources[i] = fmt.Sprintf("src/file_%d.js", i)
		contents[i] = "x"
	}
	rawMap, _ := json.Marshal(map[string]any{
		"version":        3,
		"sources":        sources,
		"sourcesContent": contents,
	})

	lim := limits.Default()
	lim.MaxSourceMapFiles = 25

	parsed, err := Parse(rawMap, lim.MaxSourceMapBytes, lim.MaxSourceMapFiles)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(parsed.Entries) != 25 {
		t.Fatalf("expected entries capped at 25, got %d", len(parsed.Entries))
	}
}

func TestDetectViaHeaderAndDotMapProbe(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/via-header.map", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"sources":["src/hdr.ts"],"sourcesContent":["export const h = 1;"]}`))
	})
	mux.HandleFunc("/probed.js.map", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"sources":["src/probed.ts"],"sourcesContent":["export const p = 2;"]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	gate, err := scope.BuildGate([]string{srv.URL}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := fetch.New(fetch.Options{Scope: gate, Rate: 1000})
	if err != nil {
		t.Fatal(err)
	}

	hdr := make(http.Header)
	hdr.Set("X-SourceMap", "/via-header.map")

	assets := []collect.Asset{
		{URL: srv.URL + "/a.js", SourceType: "external", Header: hdr, Content: []byte("var a=1;")},
		{URL: srv.URL + "/probed.js", SourceType: "external", Content: []byte("var p=2;")},
	}

	res, err := Recover(context.Background(), assets, Options{
		Fetcher:   client,
		Scope:     gate,
		ProbeMaps: true,
		MapsDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.MapsParsed != 2 || res.Stats.FilesRecovered != 2 {
		t.Fatalf("unexpected stats: %+v", res.Stats)
	}
}

func ptr(s string) *string { return &s }
