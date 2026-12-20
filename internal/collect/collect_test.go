package collect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

func TestExtractHTMLWithBaseHref(t *testing.T) {
	pageURL, _ := url.Parse("https://example.com/app/index.html")
	htmlDoc := []byte(`
<!doctype html>
<html>
<head>
  <base href="https://example.com/static/v2/">
  <script src="main.js"></script>
  <script type="application/ld+json">{"@type":"Thing"}</script>
  <link rel="modulepreload" href="chunk-a.mjs">
  <link rel="preload" as="script" href="/abs/preload.js">
  <link rel="preload" as="style" href="/ignore.css">
</head>
<body>
  <script>console.log("inline-one");</script>
  <script type="module">import("./lazy.js");</script>
</body>
</html>`)

	ext := ExtractHTML(htmlDoc, pageURL)
	wantScripts := []string{
		"https://example.com/static/v2/main.js",
		"https://example.com/static/v2/chunk-a.mjs",
		"https://example.com/abs/preload.js",
	}
	if len(ext.ScriptURLs) != len(wantScripts) {
		t.Fatalf("ScriptURLs = %v, want %v", ext.ScriptURLs, wantScripts)
	}
	for i, w := range wantScripts {
		if ext.ScriptURLs[i] != w {
			t.Errorf("ScriptURLs[%d] = %q, want %q", i, ext.ScriptURLs[i], w)
		}
	}
	if len(ext.InlineScripts) != 2 {
		t.Fatalf("got %d inline scripts, want 2", len(ext.InlineScripts))
	}
}

func TestExtractJSRefs(t *testing.T) {
	base, _ := url.Parse("https://example.com/js/app.js")
	js := []byte(`
		import React from "react";
		import { helper } from "./util.js";
		export * from "../shared/common.mjs";
		const lazy = () => import("./chunks/admin.js");
		const tpl = import(` + "`./tpl-${id}.js`" + `);
		importScripts("./worker-lib.js", "https://example.com/extra.js");
		navigator.serviceWorker.register("/sw.js");
	`)

	refs := ExtractJSRefs(js, base)
	want := map[string]bool{
		"https://example.com/js/util.js":         true,
		"https://example.com/shared/common.mjs":  true,
		"https://example.com/js/chunks/admin.js": true,
		"https://example.com/js/worker-lib.js":   true,
		"https://example.com/extra.js":           true,
		"https://example.com/sw.js":              true,
	}
	if len(refs) != len(want) {
		t.Fatalf("refs = %v, want keys of %v", refs, want)
	}
	for _, r := range refs {
		if !want[r] {
			t.Errorf("unexpected ref %q", r)
		}
	}
}

func TestCollectorRecursionDedupeThirdPartyAndSave(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><head>
			<script src="/a.js"></script>
			<script src="/a-dup.js"></script>
			<script src="/jquery-3.7.1.min.js"></script>
		</head><body>
			<script>navigator.serviceWorker.register("/sw.js");</script>
		</body></html>`))
	})
	mux.HandleFunc("/a.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`import("./b.js"); const marker = "A";`))
	})
	// Identical content to /a.js to exercise SHA-256 deduplication.
	mux.HandleFunc("/a-dup.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`import("./b.js"); const marker = "A";`))
	})
	mux.HandleFunc("/b.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`import("./c.js"); const marker = "B";`))
	})
	mux.HandleFunc("/c.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`import("./d.js"); const marker = "C";`))
	})
	mux.HandleFunc("/d.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const marker = "D";`))
	})
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`importScripts("/wlib.js");`))
	})
	mux.HandleFunc("/wlib.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const marker = "WLIB";`))
	})
	mux.HandleFunc("/jquery-3.7.1.min.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`/*! jQuery v3.7.1 */`))
	})
	mux.HandleFunc("/asset-manifest.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"files":{"main.js":"/probed-from-manifest.js"}}`))
	})
	mux.HandleFunc("/probed-from-manifest.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const marker = "MANIFEST";`))
	})
	mux.HandleFunc("/assets/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="dir-bundle.js">dir-bundle.js</a></body></html>`))
	})
	mux.HandleFunc("/assets/dir-bundle.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const marker = "DIR";`))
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

	saveDir := t.TempDir()
	col, err := New(Options{
		Fetcher:           client,
		Scope:             gate,
		Concurrency:       4,
		Depth:             2,
		Probe:             true,
		IncludeThirdParty: false,
		SaveDir:           saveDir,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := col.Collect(context.Background(), []string{srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}

	seenURLs := make(map[string]Asset)
	for _, a := range res.Assets {
		for _, u := range a.URLs {
			seenURLs[u] = a
		}
		if a.SavedPath == "" {
			t.Errorf("expected SavedPath for %s", a.URL)
		} else if _, err := os.Stat(a.SavedPath); err != nil {
			t.Errorf("saved file missing for %s: %v", a.URL, err)
		} else if filepath.Dir(a.SavedPath) != saveDir {
			t.Errorf("saved file escaped saveDir: %s", a.SavedPath)
		}
	}

	// Deduped /a.js and /a-dup.js must share one Asset with both URLs.
	aAsset, ok := seenURLs[srv.URL+"/a.js"]
	if !ok {
		t.Fatalf("missing /a.js in collected assets")
	}
	if len(aAsset.URLs) != 2 {
		t.Errorf("expected /a.js to track 2 URLs, got %v", aAsset.URLs)
	}

	// Depth 2: a.js (0) -> b.js (1) -> c.js (2); d.js (3) must NOT be fetched.
	for _, want := range []string{"/b.js", "/c.js", "/sw.js", "/wlib.js", "/probed-from-manifest.js", "/assets/dir-bundle.js"} {
		if _, ok := seenURLs[srv.URL+want]; !ok {
			t.Errorf("expected %s to be collected", want)
		}
	}
	if _, ok := seenURLs[srv.URL+"/d.js"]; ok {
		t.Errorf("expected /d.js (beyond depth 2) not to be collected")
	}
	if _, ok := seenURLs[srv.URL+"/jquery-3.7.1.min.js"]; ok {
		t.Errorf("expected third-party jquery to be skipped by default")
	}
	if res.Stats.URLsSkippedThirdParty == 0 {
		t.Errorf("expected URLsSkippedThirdParty > 0")
	}
	if res.Stats.DuplicatesMerged == 0 {
		t.Errorf("expected DuplicatesMerged > 0")
	}
}

func TestClassifyThirdParty(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{url: "https://example.com/assets/app.js", want: false},
		{url: "https://www.googletagmanager.com/gtm.js?id=GTM-XXXX", want: true},
		{url: "https://cdn.jsdelivr.net/npm/axios/dist/axios.min.js", want: true},
		{url: "https://example.com/vendor/jquery-3.7.1.min.js", want: true},
		{url: "https://example.com/static/lodash.min.js", want: true},
		{url: "https://example.com/static/my-analytics-wrapper.js", want: false},
	}
	for _, tc := range tests {
		got, _ := ClassifyThirdParty(tc.url)
		if got != tc.want {
			t.Errorf("ClassifyThirdParty(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestSanitizeFilename(t *testing.T) {
	name := sanitizeFilename("https://example.com/../../etc/passwd?x=1", "abcdef1234567890zzzz")
	if strings.Contains(name, "..") || strings.Contains(name, "/") || strings.Contains(name, `\`) {
		t.Fatalf("unsafe filename: %q", name)
	}
	if !strings.HasPrefix(name, "abcdef1234567890_") {
		t.Fatalf("expected hash prefix in %q", name)
	}
}
