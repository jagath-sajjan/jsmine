package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreSaveRoundtripFirstLastSeenAndPrune(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	s1, err := st.Save(Snapshot{
		Target:    "https://example.com",
		Timestamp: t1,
		Assets:    []AssetRecord{{URL: "https://example.com/a.js", Hash: "h1"}},
		Endpoints: []EndpointRecord{{Method: "GET", URL: "/api/v1/users", Severity: "info"}},
		Secrets:   []SecretRecord{{RuleID: "aws-access-key-id", Severity: "high", ValueHash: HashSecret("AKIAIOSFODNN7EXAMPLE")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s1.SchemaVersion != CurrentSchemaVersion {
		t.Errorf("SchemaVersion = %d, want %d", s1.SchemaVersion, CurrentSchemaVersion)
	}
	if s1.Endpoints[0].FirstSeen != "2026-12-01T10:00:00Z" {
		t.Errorf("unexpected FirstSeen: %s", s1.Endpoints[0].FirstSeen)
	}

	s2, err := st.Save(Snapshot{
		Target:    "https://example.com",
		Timestamp: t2,
		Endpoints: []EndpointRecord{
			{Method: "GET", URL: "/api/v1/users", Severity: "info"},
			{Method: "POST", URL: "/api/admin/roles", Severity: "low"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s2.Endpoints[0].FirstSeen != "2026-12-01T10:00:00Z" || s2.Endpoints[0].LastSeen != "2026-12-02T10:00:00Z" {
		t.Errorf("first/last seen mismatch: %+v", s2.Endpoints[0])
	}
	if s2.Endpoints[1].FirstSeen != "2026-12-02T10:00:00Z" {
		t.Errorf("new endpoint should have new FirstSeen: %+v", s2.Endpoints[1])
	}

	if _, err := st.Save(Snapshot{Target: "https://example.com", Timestamp: t3}); err != nil {
		t.Fatal(err)
	}

	list, warns, err := st.List("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 || len(list) != 3 {
		t.Fatalf("got list=%d warns=%v, want 3 clean snapshots", len(list), warns)
	}

	deleted, err := st.Prune("https://example.com", 2)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("pruned %d, want 1", deleted)
	}
	after, _, err := st.List("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 || after[0].ID != s2.ID {
		t.Fatalf("unexpected remaining snapshots: %+v", after)
	}
}

func TestMigrateV1ToV2(t *testing.T) {
	legacy := `{
		"schema_version": 1,
		"target": "https://legacy.example",
		"created_at": "2025-05-01T12:00:00Z",
		"files": [{"url": "https://legacy.example/app.js", "hash": "abc123"}],
		"endpoints": [{"method": "GET", "url": "/api/old", "params": ["p"]}],
		"secrets": [{"rule_id": "jwt-token", "severity": "medium", "hash": "deadbeef"}],
		"params": ["p"]
	}`
	snap, err := Decode([]byte(legacy))
	if err != nil {
		t.Fatalf("Decode legacy v1 failed: %v", err)
	}
	if snap.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("expected migrated version %d, got %d", CurrentSchemaVersion, snap.SchemaVersion)
	}
	if len(snap.Assets) != 1 || snap.Assets[0].Hash != "abc123" {
		t.Fatalf("unexpected migrated assets: %+v", snap.Assets)
	}
	if len(snap.Secrets) != 1 || snap.Secrets[0].ValueHash != "deadbeef" {
		t.Fatalf("unexpected migrated secrets: %+v", snap.Secrets)
	}
	if snap.Metadata["migrated_from"] != "v1" {
		t.Errorf("expected migrated_from=v1 metadata, got %+v", snap.Metadata)
	}
}

func TestCorruptedStoreAndFutureVersion(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Save one valid snapshot.
	if _, err := st.Save(Snapshot{Target: "https://example.com", ID: "good1"}); err != nil {
		t.Fatal(err)
	}
	// Drop a corrupted file and a future-schema file into the same target dir.
	tdir := filepath.Join(dir, TargetKey("https://example.com"))
	if err := os.WriteFile(filepath.Join(tdir, "bad.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tdir, "future.json"), []byte(`{"schema_version":99,"id":"f","target":"https://example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	list, warns, err := st.List("https://example.com")
	if err != nil {
		t.Fatalf("List should skip corrupted files gracefully, got err: %v", err)
	}
	if len(list) != 1 || list[0].ID != "good1" {
		t.Fatalf("expected 1 valid snapshot, got %+v", list)
	}
	if len(warns) != 2 {
		t.Fatalf("expected 2 corruption warnings, got %v", warns)
	}

	if _, err := Decode([]byte(`{"schema_version":99}`)); err == nil || !strings.Contains(err.Error(), "unsupported snapshot schema") {
		t.Fatalf("expected unsupported schema error, got %v", err)
	}
}
