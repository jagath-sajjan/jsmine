package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchQuietFirstRunPersistsStateAndAlertsOnChange(t *testing.T) {
	var hookHits atomic.Int32
	var lastHookBody atomic.Value
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastHookBody.Store(string(b))
		hookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	var version atomic.Int32
	version.Store(1)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><script src="/app.js"></script></head></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			if version.Load() == 1 {
				_, _ = w.Write([]byte(`fetch("/api/v1/home");`))
			} else {
				_, _ = w.Write([]byte(`fetch("/api/v1/home"); fetch("/api/admin/debug", { method: "POST" });`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer targetSrv.Close()

	storeDir := t.TempDir()
	missingCfg := filepath.Join(t.TempDir(), "missing.yaml")

	runWatch := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		code := Execute(ctx, args, Options{
			Stdin:       strings.NewReader(""),
			Stdout:      &stdout,
			Stderr:      &stderr,
			ConfigPaths: []string{missingCfg},
			LookupEnv:   func(string) (string, bool) { return "", false },
		})
		return code, stdout.String(), stderr.String()
	}

	// Cycle 1: baseline with --quiet-first-run must NOT fire webhook.
	code, _, stderr := runWatch("watch", targetSrv.URL,
		"--store-dir", storeDir,
		"--interval", "10ms",
		"--jitter", "0",
		"--max-runs", "1",
		"--quiet-first-run",
		"--webhook", hookSrv.URL+"/secret-hook",
		"--notify-on", "high,new_endpoint",
		"--rate", "100",
	)
	if code != ExitOK {
		t.Fatalf("watch cycle 1 failed: code=%d stderr=%q", code, stderr)
	}
	if hookHits.Load() != 0 {
		t.Fatalf("expected 0 webhook calls on quiet baseline run, got %d", hookHits.Load())
	}

	// Verify watch state persisted and reset NextDue so cycle 2 runs immediately.
	st := loadWatchState(storeDir)
	ts, ok := st.Targets[targetSrv.URL]
	if !ok || ts.LastSnapshotID == "" {
		t.Fatalf("expected persisted watch state for %s, got %+v", targetSrv.URL, st.Targets)
	}
	ts.NextDue = time.Now().Add(-time.Second)
	st.Targets[targetSrv.URL] = ts
	if err := saveWatchState(storeDir, st); err != nil {
		t.Fatal(err)
	}

	// Cycle 2: target adds /api/admin/debug -> webhook fires!
	version.Store(2)
	code, out, stderr := runWatch("watch", targetSrv.URL,
		"--store-dir", storeDir,
		"--interval", "10ms",
		"--jitter", "0",
		"--max-runs", "1",
		"--quiet-first-run",
		"--webhook", hookSrv.URL+"/secret-hook",
		"--notify-on", "high,new_endpoint",
		"--rate", "100",
	)
	if code != ExitOK {
		t.Fatalf("watch cycle 2 failed: code=%d stderr=%q", code, stderr)
	}
	if hookHits.Load() != 1 {
		t.Fatalf("expected 1 webhook call on new endpoint, got %d (stderr=%q)", hookHits.Load(), stderr)
	}
	if !strings.Contains(out, "/api/admin/debug") {
		t.Errorf("expected diff output on stdout to contain /api/admin/debug, got %q", out)
	}
	body, _ := lastHookBody.Load().(string)
	if !strings.Contains(body, "/api/admin/debug") {
		t.Errorf("expected webhook payload to mention /api/admin/debug, got %q", body)
	}
}
