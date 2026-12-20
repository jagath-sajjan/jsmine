package chunks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "chunks", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

func TestExtractSyntheticRuntimes(t *testing.T) {
	base, _ := url.Parse("https://example.com/app/main.js")

	tests := []struct {
		name         string
		fixture      string
		wantFallback bool
		want         []string
	}{
		{
			name:    "webpack 5 runtime",
			fixture: "webpack_runtime.js",
			want: []string{
				"https://example.com/static/js/admin.aaaa1111.chunk.js",
				"https://example.com/static/js/billing.bbbb2222.chunk.js",
			},
		},
		{
			name:         "vite mapDeps and import.meta.url (fallback for import.meta)",
			fixture:      "vite_runtime.js",
			wantFallback: true,
			want: []string{
				"https://example.com/app/assets/AdminPanel-a1b2c3d4.js",
				"https://example.com/app/assets/vendor-e5f6g7h8.js",
				"https://example.com/app/workers/sync-worker.js",
			},
		},
		{
			name:    "next build manifest",
			fixture: "next_build_manifest.js",
			want: []string{
				"https://example.com/_next/static/chunks/pages/index-1111aaaa.js",
				"https://example.com/_next/static/chunks/pages/admin-2222bbbb.js",
				"https://example.com/_next/static/chunks/commons-3333cccc.js",
				"https://example.com/_next/static/chunks/pages/internal/ops-4444dddd.js",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := readFixture(t, tc.fixture)
			res := Extract(data, base)
			if res.UsedFallback != tc.wantFallback {
				t.Errorf("UsedFallback = %v, want %v for %s", res.UsedFallback, tc.wantFallback, tc.fixture)
			}
			for _, w := range tc.want {
				if !slices.Contains(res.URLs, w) {
					t.Errorf("missing chunk URL %q; got %v", w, res.URLs)
				}
			}
		})
	}
}

func TestExtractViteMapDepsAST(t *testing.T) {
	base, _ := url.Parse("https://example.com/app/main.js")
	viteNoMeta := []byte(`const __vite__mapDeps = (i, m = __vite__mapDeps, d = m.f || (m.f = ["assets/ast-chunk-1234.js"])) => i.map(i => d[i]);`)
	res := Extract(viteNoMeta, base)
	if res.UsedFallback {
		t.Fatalf("expected AST parse without import.meta to succeed")
	}
	if !slices.Contains(res.URLs, "https://example.com/app/assets/ast-chunk-1234.js") {
		t.Fatalf("expected ast-chunk-1234.js, got %v", res.URLs)
	}
}

func TestExtractFallbackOnInvalidSyntax(t *testing.T) {
	base, _ := url.Parse("https://example.com/app.js")
	badJS := []byte(`const __vite__mapDeps = {{{ broken; ["assets/lazy-1234.js"];`)
	res := Extract(badJS, base)
	if !res.UsedFallback {
		t.Fatalf("expected UsedFallback=true on broken JS syntax")
	}
	if !slices.Contains(res.URLs, "https://example.com/assets/lazy-1234.js") {
		t.Fatalf("expected fallback to find lazy-1234.js, got %v", res.URLs)
	}
}

func TestDiscoverFetchesUnlinkedChunks(t *testing.T) {
	runtime := readFixture(t, "webpack_runtime.js")
	mux := http.NewServeMux()
	mux.HandleFunc("/static/js/admin.aaaa1111.chunk.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`export const adminApi = "/api/admin";`))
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

	res, err := Discover(context.Background(), []collect.Asset{
		{URL: srv.URL + "/main.js", Content: runtime},
	}, Options{Fetcher: client, Scope: gate})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.ChunksFetched != 1 {
		t.Fatalf("expected 1 chunk fetched, got %+v", res.Stats)
	}
	if res.Assets[0].SourceType != "chunk" {
		t.Errorf("SourceType = %q, want chunk", res.Assets[0].SourceType)
	}
}

func TestDetectFrameworks(t *testing.T) {
	assets := []collect.Asset{
		{URL: "https://example.com/_next/static/app.js", Content: []byte(`window.__NEXT_DATA__={}; ReactDOM.createRoot();`)},
		{URL: "https://example.com/vue.js", Content: []byte(`const x = __VUE_OPTIONS_API__;`)},
		{URL: "https://example.com/nuxt.js", Content: []byte(`window.__NUXT__={};`)},
		{URL: "https://example.com/ng.js", Content: []byte(`ɵɵelementStart(0, "div");`)},
		{URL: "https://example.com/svelte.js", Content: []byte(`const s = __sveltekit_abc;`)},
	}
	got := DetectFrameworks(assets)
	want := []string{"Angular", "Next.js", "Nuxt", "React", "Svelte", "Vue"}
	if !slices.Equal(got, want) {
		t.Fatalf("DetectFrameworks = %v, want %v", got, want)
	}
}
