package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// CurrentSchemaVersion is the active snapshot JSON schema version.
const CurrentSchemaVersion = 2

// AssetRecord captures metadata and content hash for a single collected JS asset.
type AssetRecord struct {
	URL           string `json:"url"`
	Hash          string `json:"hash"`
	SourceType    string `json:"source_type,omitempty"`
	FromSourceMap bool   `json:"from_sourcemap,omitempty"`
	ArchivedAt    string `json:"archived_at,omitempty"`
}

// EndpointRecord captures a normalized endpoint snapshot entry.
type EndpointRecord struct {
	Method      string   `json:"method"`
	URL         string   `json:"url"`
	ResolvedURL string   `json:"resolved_url,omitempty"`
	Params      []string `json:"params,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Severity    string   `json:"severity"`
	Confidence  int      `json:"confidence"`
	SourceURL   string   `json:"source_url,omitempty"`
	FirstSeen   string   `json:"first_seen,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
}

// SecretRecord captures a detected secret. By default only ValueHash (SHA-256)
// is persisted; Value is populated only when the user opts in via --store-secrets.
type SecretRecord struct {
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	Confidence int    `json:"confidence"`
	ValueHash  string `json:"value_hash"`
	Value      string `json:"value,omitempty"`
	SourceURL  string `json:"source_url,omitempty"`
	FirstSeen  string `json:"first_seen,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
}

// Snapshot represents one scan result persisted for a target.
type Snapshot struct {
	SchemaVersion int               `json:"schema_version"`
	ID            string            `json:"id"`
	Target        string            `json:"target"`
	Timestamp     time.Time         `json:"timestamp"`
	Assets        []AssetRecord     `json:"assets"`
	Endpoints     []EndpointRecord  `json:"endpoints"`
	Secrets       []SecretRecord    `json:"secrets"`
	Params        []string          `json:"params,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// Summary provides lightweight history metadata without returning full bodies.
type Summary struct {
	ID            string    `json:"id"`
	Target        string    `json:"target"`
	Timestamp     time.Time `json:"timestamp"`
	AssetCount    int       `json:"assets"`
	EndpointCount int       `json:"endpoints"`
	SecretCount   int       `json:"secrets"`
	ParamCount    int       `json:"params"`
	Path          string    `json:"path"`
}

// Store persists versioned JSON snapshots per target on the local filesystem.
// JSON files require zero extra dependencies, are atomic via temp+rename,
// remain human-inspectable, and avoid SQLite locking issues across platforms.
type Store struct {
	rootDir string
}

// DefaultDir returns the XDG-aware default store path ($XDG_DATA_HOME/jsmine
// or ~/.local/share/jsmine).
func DefaultDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, "jsmine")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "jsmine")
	}
	return filepath.Join(".jsmine", "store")
}

// Open opens or initializes a snapshot store at dir (using DefaultDir when empty).
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve store dir: %w", err)
	}
	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("store dir %q must not be a symlink", dir)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("store path %q is not a directory", dir)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return nil, fmt.Errorf("create store dir %q: %w", dir, err)
		}
	} else {
		return nil, fmt.Errorf("stat store dir %q: %w", dir, err)
	}
	return &Store{rootDir: abs}, nil
}

// RootDir returns the absolute store directory path.
func (s *Store) RootDir() string { return s.rootDir }

// Save validates, assigns ID/timestamp/first-seen/last-seen metadata, and
// atomically writes snap to disk.
func (s *Store) Save(snap Snapshot) (Snapshot, error) {
	if strings.TrimSpace(snap.Target) == "" {
		return Snapshot{}, errors.New("snapshot target must not be empty")
	}
	if snap.Timestamp.IsZero() {
		snap.Timestamp = time.Now().UTC()
	} else {
		snap.Timestamp = snap.Timestamp.UTC()
	}
	if snap.ID == "" {
		snap.ID = generateID(snap.Timestamp)
	}
	snap.SchemaVersion = CurrentSchemaVersion

	// Carry forward first_seen from the latest previous snapshot if available.
	if prev, err := s.Latest(snap.Target); err == nil && prev != nil {
		ApplyFirstLastSeen(&snap, prev)
	} else {
		ApplyFirstLastSeen(&snap, nil)
	}

	targetDir, err := s.targetDir(snap.Target, true)
	if err != nil {
		return Snapshot{}, err
	}

	filename := fmt.Sprintf("%s_%s.json", snap.Timestamp.Format("20060102T150405Z"), sanitizeKey(snap.ID))
	dest := filepath.Join(targetDir, filename)
	if err := writeJSONAtomic(dest, snap); err != nil {
		return Snapshot{}, fmt.Errorf("save snapshot %q: %w", snap.ID, err)
	}
	return snap, nil
}

// ApplyFirstLastSeen populates FirstSeen and LastSeen timestamps on snap's
// endpoints and secrets using prev (when non-nil) to preserve FirstSeen.
func ApplyFirstLastSeen(snap, prev *Snapshot) {
	nowStr := snap.Timestamp.UTC().Format(time.RFC3339)

	prevEP := make(map[string]string)
	prevSec := make(map[string]string)
	if prev != nil {
		for _, ep := range prev.Endpoints {
			fs := ep.FirstSeen
			if fs == "" {
				fs = prev.Timestamp.UTC().Format(time.RFC3339)
			}
			prevEP[endpointKey(ep.Method, ep.URL)] = fs
		}
		for _, sec := range prev.Secrets {
			fs := sec.FirstSeen
			if fs == "" {
				fs = prev.Timestamp.UTC().Format(time.RFC3339)
			}
			prevSec[sec.ValueHash] = fs
		}
	}

	for i := range snap.Endpoints {
		ep := &snap.Endpoints[i]
		if fs, ok := prevEP[endpointKey(ep.Method, ep.URL)]; ok {
			ep.FirstSeen = fs
		} else if ep.FirstSeen == "" {
			ep.FirstSeen = nowStr
		}
		ep.LastSeen = nowStr
	}
	for i := range snap.Secrets {
		sec := &snap.Secrets[i]
		if fs, ok := prevSec[sec.ValueHash]; ok {
			sec.FirstSeen = fs
		} else if sec.FirstSeen == "" {
			sec.FirstSeen = nowStr
		}
		sec.LastSeen = nowStr
	}
}

// Latest returns the most recent valid snapshot for target, or (nil, nil) when
// no snapshots exist yet.
func (s *Store) Latest(target string) (*Snapshot, error) {
	list, _, err := s.List(target)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, nil
	}
	snap, err := s.Load(target, list[len(list)-1].ID)
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

// List returns chronological snapshot summaries (oldest first) for target, plus
// any warnings for corrupted files skipped during listing.
func (s *Store) List(target string) ([]Summary, []string, error) {
	targetDir, err := s.targetDir(target, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return s.listDir(targetDir)
}

func (s *Store) listDir(targetDir string) ([]Summary, []string, error) {
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read snapshot dir %q: %w", targetDir, err)
	}

	var out []Summary
	var warnings []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(targetDir, e.Name())
		snap, err := LoadFile(full)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("corrupted snapshot %s: %v", e.Name(), err))
			continue
		}
		out = append(out, Summary{
			ID:            snap.ID,
			Target:        snap.Target,
			Timestamp:     snap.Timestamp,
			AssetCount:    len(snap.Assets),
			EndpointCount: len(snap.Endpoints),
			SecretCount:   len(snap.Secrets),
			ParamCount:    len(snap.Params),
			Path:          full,
		})
	}
	slices.SortFunc(out, func(a, b Summary) int {
		if c := a.Timestamp.Compare(b.Timestamp); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, warnings, nil
}

// Load loads a snapshot by ID for target.
func (s *Store) Load(target, id string) (Snapshot, error) {
	list, _, err := s.List(target)
	if err != nil {
		return Snapshot{}, err
	}
	for _, sum := range list {
		if sum.ID == id {
			return LoadFile(sum.Path)
		}
	}
	return Snapshot{}, fmt.Errorf("snapshot %q not found for target %q", id, target)
}

// Prune deletes old snapshots so at most keep most-recent snapshots remain.
// When target is empty, pruning runs across every target directory in the store.
// It returns the number of deleted snapshot files.
func (s *Store) Prune(target string, keep int) (int, error) {
	if keep < 0 {
		return 0, errors.New("keep must be non-negative")
	}
	var dirs []string
	if strings.TrimSpace(target) != "" {
		d, err := s.targetDir(target, false)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return 0, nil
			}
			return 0, err
		}
		dirs = []string{d}
	} else {
		entries, err := os.ReadDir(s.rootDir)
		if err != nil {
			return 0, fmt.Errorf("read store root: %w", err)
		}
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join(s.rootDir, e.Name()))
			}
		}
	}

	deleted := 0
	for _, dir := range dirs {
		list, _, err := s.listDir(dir)
		if err != nil {
			return deleted, err
		}
		if len(list) <= keep {
			continue
		}
		toDelete := list[:len(list)-keep]
		for _, sum := range toDelete {
			if err := os.Remove(sum.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return deleted, fmt.Errorf("remove snapshot %q: %w", sum.Path, err)
			}
			deleted++
		}
	}
	return deleted, nil
}

// LoadFile reads, parses, rejects symlinks, and migrates a snapshot JSON file.
func LoadFile(path string) (Snapshot, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Snapshot{}, fmt.Errorf("stat snapshot %q: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return Snapshot{}, fmt.Errorf("snapshot %q must not be a symlink", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot %q: %w", path, err)
	}
	return Decode(data)
}

// Decode parses raw snapshot JSON and migrates older schemas up to
// CurrentSchemaVersion.
func Decode(data []byte) (Snapshot, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return Snapshot{}, errors.New("empty snapshot payload")
	}

	var probe struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return Snapshot{}, fmt.Errorf("invalid snapshot JSON: %w", err)
	}

	switch probe.SchemaVersion {
	case 0, 1:
		return migrateV1ToV2(data)
	case CurrentSchemaVersion:
		var snap Snapshot
		if err := json.Unmarshal(data, &snap); err != nil {
			return Snapshot{}, fmt.Errorf("decode snapshot v2: %w", err)
		}
		if snap.Target == "" {
			return Snapshot{}, errors.New("snapshot missing required field 'target'")
		}
		if snap.ID == "" {
			return Snapshot{}, errors.New("snapshot missing required field 'id'")
		}
		return snap, nil
	default:
		return Snapshot{}, fmt.Errorf("unsupported snapshot schema version %d (max supported %d)", probe.SchemaVersion, CurrentSchemaVersion)
	}
}

// snapshotV1 represents the legacy schema v1 layout for migration testing and
// backward compatibility.
type snapshotV1 struct {
	SchemaVersion int       `json:"schema_version"`
	ID            string    `json:"id"`
	Target        string    `json:"target"`
	CreatedAt     time.Time `json:"created_at"`
	Files         []struct {
		URL  string `json:"url"`
		Hash string `json:"hash"`
	} `json:"files"`
	Endpoints []struct {
		Method string   `json:"method"`
		URL    string   `json:"url"`
		Params []string `json:"params"`
	} `json:"endpoints"`
	Secrets []struct {
		RuleID   string `json:"rule_id"`
		Severity string `json:"severity"`
		Hash     string `json:"hash"`
	} `json:"secrets"`
	Params []string `json:"params"`
}

func migrateV1ToV2(data []byte) (Snapshot, error) {
	var old snapshotV1
	if err := json.Unmarshal(data, &old); err != nil {
		return Snapshot{}, fmt.Errorf("decode legacy v1 snapshot: %w", err)
	}
	if old.Target == "" {
		return Snapshot{}, errors.New("legacy snapshot missing target")
	}
	ts := old.CreatedAt.UTC()
	if ts.IsZero() {
		ts = time.Unix(0, 0).UTC()
	}
	id := old.ID
	if id == "" {
		sum := sha256.Sum256([]byte(old.Target + ts.Format(time.RFC3339Nano)))
		id = hex.EncodeToString(sum[:])[:12]
	}

	out := Snapshot{
		SchemaVersion: CurrentSchemaVersion,
		ID:            id,
		Target:        old.Target,
		Timestamp:     ts,
		Params:        old.Params,
		Metadata:      map[string]string{"migrated_from": "v1"},
	}
	for _, f := range old.Files {
		out.Assets = append(out.Assets, AssetRecord{URL: f.URL, Hash: f.Hash})
	}
	for _, ep := range old.Endpoints {
		out.Endpoints = append(out.Endpoints, EndpointRecord{
			Method:    ep.Method,
			URL:       ep.URL,
			Params:    ep.Params,
			Severity:  "info",
			FirstSeen: ts.Format(time.RFC3339),
			LastSeen:  ts.Format(time.RFC3339),
		})
	}
	for _, sec := range old.Secrets {
		out.Secrets = append(out.Secrets, SecretRecord{
			RuleID:    sec.RuleID,
			Severity:  sec.Severity,
			ValueHash: sec.Hash,
			FirstSeen: ts.Format(time.RFC3339),
			LastSeen:  ts.Format(time.RFC3339),
		})
	}
	return out, nil
}

// HashSecret returns the SHA-256 hex digest of a secret value.
func HashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (s *Store) targetDir(target string, create bool) (string, error) {
	key := TargetKey(target)
	dir := filepath.Join(s.rootDir, key)
	rel, err := filepath.Rel(s.rootDir, dir)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", errors.New("target directory escapes store root")
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("target snapshot dir %q must not be a symlink", key)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("target snapshot path %q is not a directory", key)
		}
		return dir, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if !create {
		return "", os.ErrNotExist
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("create target snapshot dir: %w", err)
	}
	return dir, nil
}

// TargetKey converts a target URL or hostname into a deterministic,
// filesystem-safe directory name.
func TargetKey(target string) string {
	norm := strings.ToLower(strings.TrimSpace(target))
	host := norm
	if u, err := url.Parse(norm); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	sum := sha256.Sum256([]byte(norm))
	return sanitizeKey(host) + "_" + hex.EncodeToString(sum[:])[:12]
}

func sanitizeKey(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "target"
	}
	return out
}

func generateID(ts time.Time) string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("%s-%s", ts.UTC().Format("20060102150405"), hex.EncodeToString(buf[:]))
}

func endpointKey(method, rawURL string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + strings.TrimSpace(rawURL)
}

func writeJSONAtomic(dest string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".jsmine-snap-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}
