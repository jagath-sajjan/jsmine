package wayback

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

func TestDiscoverFiltersDedupesAndMarksArchived(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/cdx/search/cdx":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[
				["timestamp","original","mimetype","statuscode","digest"],
				["20240102030405","https://target.example/old.js","application/javascript","200","DIGEST1"],
				["20240203040506","https://target.example/old-dup.js","application/javascript","200","DIGEST1"],
				["20240304050607","https://target.example/style.css","text/css","200","DIGEST2"],
				["20240405060708","https://target.example/dead.js","application/javascript","404","DIGEST3"],
				["20240506070809","https://evil.example/leak.js","application/javascript","200","DIGEST4"],
				["20240607080910","https://target.example/second.mjs","text/plain","200","DIGEST5"]
			]`))
		case strings.Contains(r.RequestURI, "/web/20240102030405id_/https://target.example/old.js"):
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`const legacy = "/api/v0/secret";`))
		case strings.Contains(r.RequestURI, "/web/20240607080910id_/https://target.example/second.mjs"):
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`export const two = 2;`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	wbClient, err := NewArchiveFetcher(fetch.Options{Rate: 1000}, srvURL.Host)
	if err != nil {
		t.Fatal(err)
	}

	targetScope, err := scope.BuildGate([]string{"https://target.example/"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}

	res, err := Discover(context.Background(), []string{"https://target.example/"}, Options{
		Fetcher:        wbClient,
		TargetScope:    targetScope,
		Limit:          10,
		CDXURL:         srv.URL + "/cdx/search/cdx",
		ArchiveBaseURL: srv.URL + "/web",
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(res.Assets) != 2 {
		t.Fatalf("got %d assets, want 2: %+v", len(res.Assets), res.Assets)
	}
	if res.Assets[0].ArchivedAt != "2024-01-02T03:04:05Z" {
		t.Errorf("ArchivedAt = %q, want 2024-01-02T03:04:05Z", res.Assets[0].ArchivedAt)
	}
	if res.Assets[0].SourceType != "wayback" {
		t.Errorf("SourceType = %q, want wayback", res.Assets[0].SourceType)
	}
	if res.Stats.SkippedOutOfScope != 1 {
		t.Errorf("SkippedOutOfScope = %d, want 1", res.Stats.SkippedOutOfScope)
	}
}

func TestArchiveFetcherBlocksNonArchiveHosts(t *testing.T) {
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("non-archive host should never have been contacted")
		_, _ = w.Write([]byte("bad"))
	}))
	defer otherSrv.Close()

	wbClient, err := NewArchiveFetcher(fetch.Options{Rate: 1000}) // defaults strictly to web.archive.org
	if err != nil {
		t.Fatal(err)
	}
	_, err = wbClient.Get(context.Background(), otherSrv.URL+"/x")
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("expected out of scope error, got %v", err)
	}
}

func TestDiscoverRespectsLimit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/cdx/search/cdx", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[
			["timestamp","original","mimetype","statuscode","digest"],
			["20240101000000","https://target.example/1.js","application/javascript","200","D1"],
			["20240101000001","https://target.example/2.js","application/javascript","200","D2"]
		]`))
	})
	mux.HandleFunc("/web/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("var x=1;"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	srvURL, _ := url.Parse(srv.URL)
	wbClient, err := NewArchiveFetcher(fetch.Options{Rate: 1000}, srvURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	targetScope, _ := scope.BuildGate([]string{"https://target.example/"}, nil, "")

	res, err := Discover(context.Background(), []string{"https://target.example/"}, Options{
		Fetcher:        wbClient,
		TargetScope:    targetScope,
		Limit:          1,
		CDXURL:         srv.URL + "/cdx/search/cdx",
		ArchiveBaseURL: srv.URL + "/web",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 {
		t.Fatalf("expected limit of 1 snapshot, got %d", len(res.Assets))
	}
}
