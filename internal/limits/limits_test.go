package limits

import (
	"strings"
	"testing"
)

func TestDefaultValidate(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("Default().Validate() unexpected error: %v", err)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Limits)
		wantErr string
	}{
		{
			name:   "valid defaults",
			mutate: func(*Limits) {},
		},
		{
			name:   "zero redirects allowed",
			mutate: func(l *Limits) { l.MaxRedirects = 0 },
		},
		{
			name:    "zero max response bytes",
			mutate:  func(l *Limits) { l.MaxResponseBytes = 0 },
			wantErr: "max_response_bytes",
		},
		{
			name:    "decompressed smaller than response",
			mutate:  func(l *Limits) { l.MaxDecompressedBytes = l.MaxResponseBytes - 1 },
			wantErr: "max_decompressed_bytes must be >=",
		},
		{
			name:    "zero decompression ratio",
			mutate:  func(l *Limits) { l.MaxDecompressedRatio = 0 },
			wantErr: "max_decompressed_ratio",
		},
		{
			name:    "zero source map bytes",
			mutate:  func(l *Limits) { l.MaxSourceMapBytes = 0 },
			wantErr: "max_source_map_bytes",
		},
		{
			name:    "zero source map files",
			mutate:  func(l *Limits) { l.MaxSourceMapFiles = 0 },
			wantErr: "max_source_map_files",
		},
		{
			name:    "zero parse timeout",
			mutate:  func(l *Limits) { l.ParseTimeout = 0 },
			wantErr: "parse_timeout",
		},
		{
			name:    "zero ast depth",
			mutate:  func(l *Limits) { l.MaxASTDepth = 0 },
			wantErr: "max_ast_depth",
		},
		{
			name:    "zero concurrency",
			mutate:  func(l *Limits) { l.MaxConcurrency = 0 },
			wantErr: "max_concurrency",
		},
		{
			name:    "negative redirects",
			mutate:  func(l *Limits) { l.MaxRedirects = -1 },
			wantErr: "max_redirects",
		},
		{
			name:    "zero targets",
			mutate:  func(l *Limits) { l.MaxTargets = 0 },
			wantErr: "max_targets",
		},
		{
			name:    "zero snippet bytes",
			mutate:  func(l *Limits) { l.MaxSnippetBytes = 0 },
			wantErr: "max_snippet_bytes",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := Default()
			tc.mutate(&l)
			err := l.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}
