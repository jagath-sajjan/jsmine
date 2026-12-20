package fetch

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

func mustGate(t *testing.T, rules ...string) *scope.Gate {
	t.Helper()
	parsed, err := scope.ParseReader(strings.NewReader(strings.Join(rules, "\n")))
	if err != nil {
		t.Fatalf("parse scope rules: %v", err)
	}
	return scope.New(parsed)
}

func TestOutOfScopeNeverSent(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Allow only example.com, not the local httptest server.
	c, err := New(Options{
		Scope: mustGate(t, "example.com"),
		Rate:  100,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.Get(context.Background(), srv.URL+"/secret.js")
	var oos *OutOfScopeError
	if !errors.As(err, &oos) {
		t.Fatalf("expected OutOfScopeError, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("out-of-scope server was contacted %d times", hits.Load())
	}
}

func TestRedirectOutOfScopeBlocked(t *testing.T) {
	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHits.Add(1)
		_, _ = w.Write([]byte("evil"))
	}))
	defer evilSrv.Close()

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
	}))
	defer goodSrv.Close()

	gate, err := scope.BuildGate([]string{goodSrv.URL}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	// Restrict explicitly to goodSrv's exact port (BuildGate includes port when non-default).
	c, err := New(Options{
		Scope: gate,
		Rate:  100,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.Get(context.Background(), goodSrv.URL+"/start")
	var oos *OutOfScopeError
	if !errors.As(err, &oos) {
		t.Fatalf("expected OutOfScopeError on redirect, got %v", err)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("out-of-scope redirect target was hit %d times", evilHits.Load())
	}
}

func TestBodySizeCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2048))
	}))
	defer srv.Close()

	lim := limits.Default()
	lim.MaxResponseBytes = 1024
	lim.MaxDecompressedBytes = 4096

	gate, err := scope.BuildGate([]string{srv.URL}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Scope: gate, Limits: lim, Rate: 100})
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.Get(context.Background(), srv.URL+"/big.js")
	var tooLarge *BodyTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected BodyTooLargeError, got %v", err)
	}
}

func TestCompressionAndGzipBomb(t *testing.T) {
	tests := []struct {
		name     string
		encoding string
		payload  []byte
		compress func([]byte) []byte
		wantErr  bool
		bomb     bool
	}{
		{
			name:     "gzip ok",
			encoding: "gzip",
			payload:  []byte("console.log('hello gzip');"),
			compress: func(in []byte) []byte {
				var buf bytes.Buffer
				gw := gzip.NewWriter(&buf)
				_, _ = gw.Write(in)
				_ = gw.Close()
				return buf.Bytes()
			},
		},
		{
			name:     "brotli ok",
			encoding: "br",
			payload:  []byte("console.log('hello brotli');"),
			compress: func(in []byte) []byte {
				var buf bytes.Buffer
				bw := brotli.NewWriter(&buf)
				_, _ = bw.Write(in)
				_ = bw.Close()
				return buf.Bytes()
			},
		},
		{
			name:     "deflate ok",
			encoding: "deflate",
			payload:  []byte("console.log('hello deflate');"),
			compress: func(in []byte) []byte {
				var buf bytes.Buffer
				zw := zlib.NewWriter(&buf)
				_, _ = zw.Write(in)
				_ = zw.Close()
				return buf.Bytes()
			},
		},
		{
			name:     "gzip bomb rejected",
			encoding: "gzip",
			payload:  bytes.Repeat([]byte("A"), 256*1024),
			compress: func(in []byte) []byte {
				var buf bytes.Buffer
				gw := gzip.NewWriter(&buf)
				_, _ = gw.Write(in)
				_ = gw.Close()
				return buf.Bytes()
			},
			wantErr: true,
			bomb:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			compressed := tc.compress(tc.payload)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", tc.encoding)
				_, _ = w.Write(compressed)
			}))
			defer srv.Close()

			lim := limits.Default()
			lim.MaxDecompressedRatio = 20

			gate, err := scope.BuildGate([]string{srv.URL}, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			c, err := New(Options{Scope: gate, Limits: lim, Rate: 100})
			if err != nil {
				t.Fatal(err)
			}

			resp, err := c.Get(context.Background(), srv.URL+"/file.js")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (len=%d)", len(resp.Body))
				}
				if tc.bomb {
					var ratioErr *DecompressRatioError
					if !errors.As(err, &ratioErr) {
						t.Fatalf("expected DecompressRatioError, got %v", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(resp.Body, tc.payload) {
				t.Fatalf("body = %q, want %q", resp.Body, tc.payload)
			}
		})
	}
}

func TestRetriesRespect429AndRetryAfter(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("recovered"))
	}))
	defer srv.Close()

	gate, err := scope.BuildGate([]string{srv.URL}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{
		Scope:       gate,
		Rate:        100,
		Retries:     3,
		BackoffBase: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := c.Get(context.Background(), srv.URL+"/retry.js")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if string(resp.Body) != "recovered" {
		t.Fatalf("body = %q, want recovered", resp.Body)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
}

func TestCustomHeadersCookieAndUserAgent(t *testing.T) {
	var gotUA, gotCookie, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		gotCookie = r.Header.Get("Cookie")
		gotCustom = r.Header.Get("X-Test")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	gate, err := scope.BuildGate([]string{srv.URL}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{
		Scope:     gate,
		Rate:      100,
		Headers:   []string{"X-Test: alpha"},
		Cookie:    "sid=fake123",
		UserAgent: "jsmine-test/1.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Get(context.Background(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	if gotUA != "jsmine-test/1.0" || gotCookie != "sid=fake123" || gotCustom != "alpha" {
		t.Fatalf("unexpected headers: UA=%q Cookie=%q X-Test=%q", gotUA, gotCookie, gotCustom)
	}
}

func TestRateLimiterPacing(t *testing.T) {
	rl := NewRateLimiter(20, 1) // 1 request every 50ms
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := rl.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	// First token is immediate, next two wait ~50ms each (~100ms total).
	if elapsed < 80*time.Millisecond {
		t.Fatalf("rate limiter too fast: 3 tokens in %s, expected >= 80ms", elapsed)
	}
}
