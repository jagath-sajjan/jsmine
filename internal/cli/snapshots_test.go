package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISnapshotSaveHistoryDiffAndPrune(t *testing.T) {
	storeDir := t.TempDir()
	version := "v1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><script src="/app.js"></script></head></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			if version == "v1" {
				_, _ = w.Write([]byte(`fetch("/api/v1/users");`))
			} else {
				_, _ = w.Write([]byte(`fetch("/api/v1/users?role=1"); fetch("/api/admin/reset", { method: "POST" }); const k = "AKIAIOSFODNN7EXAMPLE";`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), args, Options{
			Stdin:       strings.NewReader(""),
			Stdout:      &stdout,
			Stderr:      &stderr,
			ConfigPaths: []string{filepath.Join(t.TempDir(), "missing.yaml")},
			LookupEnv:   func(string) (string, bool) { return "", false },
		})
		return code, stdout.String(), stderr.String()
	}

	// Scan 1 with --save.
	code, _, stderr := run("scan", "-u", srv.URL, "--save", "--store-dir", storeDir, "--probe-maps=false", "--rate", "100", "-f", "json", "-q")
	if code != ExitOK {
		t.Fatalf("scan 1 failed: code=%d stderr=%q", code, stderr)
	}

	// Scan 2 with new endpoint + new param + secret (hashed only on disk!).
	version = "v2"
	code, _, stderr = run("scan", "-u", srv.URL, "--save", "--store-dir", storeDir, "--probe-maps=false", "--rate", "100", "-f", "json", "-q")
	if code != ExitOK {
		t.Fatalf("scan 2 failed: code=%d stderr=%q", code, stderr)
	}

	// Confirm plaintext secret was NOT written to snapshot store by default.
	err := filepath.WalkDir(storeDir, func(path string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(data), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("plaintext secret leaked into snapshot %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// History lists 2 snapshots.
	code, out, stderr := run("history", srv.URL, "--store-dir", storeDir)
	if code != ExitOK {
		t.Fatalf("history failed: code=%d stderr=%q", code, stderr)
	}
	if len(strings.Split(strings.TrimSpace(out), "\n")) != 2 {
		t.Fatalf("expected 2 history lines, got %q", out)
	}

	// Diff highlights new admin endpoint, new param, new secret.
	code, out, stderr = run("diff", srv.URL, "--store-dir", storeDir, "-f", "text")
	if code != ExitOK {
		t.Fatalf("diff failed: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(out, "[NEW]") || !strings.Contains(out, "/api/admin/reset") {
		t.Fatalf("unexpected diff output:\n%s", out)
	}

	// Pipe-friendly diff emits only new endpoints.
	code, out, stderr = run("diff", srv.URL, "--store-dir", storeDir, "--only", "endpoints")
	if code != ExitOK {
		t.Fatalf("diff --only endpoints failed: code=%d stderr=%q", code, stderr)
	}
	if strings.TrimSpace(out) != "POST /api/admin/reset" {
		t.Fatalf("unexpected piped diff: %q", out)
	}

	// Prune keeping 1.
	code, out, stderr = run("snapshots", "prune", "--target", srv.URL, "--keep", "1", "--store-dir", storeDir)
	if code != ExitOK {
		t.Fatalf("prune failed: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(out, "pruned 1 snapshot(s)") {
		t.Fatalf("unexpected prune output: %q", out)
	}
}
