package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func intPtr(v int) *int                     { return &v }
func floatPtr(v float64) *float64           { return &v }
func stringPtr(v string) *string            { return &v }
func boolPtr(v bool) *bool                  { return &v }
func durPtr(v time.Duration) *time.Duration { return &v }

func TestLoadZeroConfig(t *testing.T) {
	cfg, err := Load(LoadOptions{
		ConfigPaths: []string{filepath.Join(t.TempDir(), "missing.yaml")},
		LookupEnv:   func(string) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("Load zero-config failed: %v", err)
	}
	want := Default()
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}

func TestLoadPrecedence(t *testing.T) {
	dir := t.TempDir()
	globalCfg := filepath.Join(dir, "global.yaml")
	localCfg := filepath.Join(dir, "local.yaml")

	if err := os.WriteFile(globalCfg, []byte(`
concurrency: 4
rate: 2.5
timeout: 30s
retries: 5
format: json
min_confidence: 20
user_agent: global-agent
headers:
  - "X-Global: 1"
limits:
  max_response_bytes: 2097152
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localCfg, []byte(`
concurrency: 8
format: jsonl
user_agent: local-agent
`), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"JSMINE_CONCURRENCY":    "12",
		"JSMINE_FORMAT":         "md",
		"JSMINE_MIN_CONFIDENCE": "50",
		"JSMINE_INCLUDE_HOSTS":  "cdn.example.com, api.example.com",
	}

	cfg, err := Load(LoadOptions{
		ConfigPaths: []string{globalCfg, localCfg},
		LookupEnv: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
		Flags: Overrides{
			Concurrency: intPtr(16),
			Format:      stringPtr("json"),
			Rate:        floatPtr(20),
			Timeout:     durPtr(5 * time.Second),
			NoRedact:    boolPtr(true),
		},
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Concurrency != 16 {
		t.Errorf("Concurrency = %d, want 16 (flag)", cfg.Concurrency)
	}
	if cfg.Format != "json" {
		t.Errorf("Format = %q, want json (flag)", cfg.Format)
	}
	if cfg.MinConfidence != 50 {
		t.Errorf("MinConfidence = %d, want 50 (env)", cfg.MinConfidence)
	}
	if cfg.UserAgent != "local-agent" {
		t.Errorf("UserAgent = %q, want local-agent (local config)", cfg.UserAgent)
	}
	if cfg.Retries != 5 {
		t.Errorf("Retries = %d, want 5 (global config)", cfg.Retries)
	}
	if cfg.Rate != 20 {
		t.Errorf("Rate = %v, want 20 (flag)", cfg.Rate)
	}
	if cfg.Timeout != 5*time.Second {
		t.Errorf("Timeout = %s, want 5s (flag)", cfg.Timeout)
	}
	if !cfg.NoRedact {
		t.Errorf("NoRedact = false, want true (flag)")
	}
	if !reflect.DeepEqual(cfg.Headers, []string{"X-Global: 1"}) {
		t.Errorf("Headers = %v, want [X-Global: 1]", cfg.Headers)
	}
	if !reflect.DeepEqual(cfg.IncludeHosts, []string{"cdn.example.com", "api.example.com"}) {
		t.Errorf("IncludeHosts = %v", cfg.IncludeHosts)
	}
	if cfg.Limits.MaxResponseBytes != 2097152 {
		t.Errorf("Limits.MaxResponseBytes = %d, want 2097152", cfg.Limits.MaxResponseBytes)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	dir := t.TempDir()
	unknownKeyFile := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(unknownKeyFile, []byte("unknown_option: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		opts    LoadOptions
		wantErr string
	}{
		{
			name: "unknown yaml field rejected",
			opts: LoadOptions{
				ConfigPaths: []string{unknownKeyFile},
				LookupEnv:   func(string) (string, bool) { return "", false },
			},
			wantErr: "unknown_option",
		},
		{
			name: "invalid env int",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv: func(k string) (string, bool) {
					if k == "JSMINE_CONCURRENCY" {
						return "many", true
					}
					return "", false
				},
			},
			wantErr: "JSMINE_CONCURRENCY",
		},
		{
			name: "concurrency exceeds max",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{Concurrency: intPtr(999)},
			},
			wantErr: "concurrency must be between",
		},
		{
			name: "invalid format",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{Format: stringPtr("xml")},
			},
			wantErr: "invalid format",
		},
		{
			name: "invalid min confidence",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{MinConfidence: intPtr(101)},
			},
			wantErr: "min_confidence",
		},
		{
			name: "invalid fail_on severity",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{FailOn: stringPtr("urgent")},
			},
			wantErr: "fail_on",
		},
		{
			name: "invalid proxy scheme",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{Proxy: stringPtr("ftp://127.0.0.1:8080")},
			},
			wantErr: "proxy scheme",
		},
		{
			name: "invalid header format",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{Headers: []string{"MalformedHeader"}, HasHeaders: true},
			},
			wantErr: "invalid header",
		},
		{
			name: "quiet and verbose conflict",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{Quiet: boolPtr(true), Verbose: boolPtr(true)},
			},
			wantErr: "quiet and verbose",
		},
		{
			name: "negative depth rejected",
			opts: LoadOptions{
				ConfigPaths: []string{filepath.Join(dir, "missing.yaml")},
				LookupEnv:   func(string) (string, bool) { return "", false },
				Flags:       Overrides{Depth: intPtr(-1)},
			},
			wantErr: "depth",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.opts)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}
