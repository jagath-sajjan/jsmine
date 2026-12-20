package limits

import (
	"errors"
	"fmt"
	"time"
)

// Default safety limits applied when treating fetched content as hostile.
const (
	DefaultMaxResponseBytes     int64         = 10 << 20 // 10 MiB
	DefaultMaxDecompressedBytes int64         = 50 << 20 // 50 MiB
	DefaultMaxDecompressedRatio int           = 20
	DefaultMaxSourceMapBytes    int64         = 20 << 20 // 20 MiB
	DefaultMaxSourceMapFiles    int           = 5000
	DefaultParseTimeout         time.Duration = 5 * time.Second
	DefaultMaxASTDepth          int           = 256
	DefaultMaxConcurrency       int           = 64
	DefaultMaxRedirects         int           = 5
	DefaultMaxTargets           int           = 10000
	DefaultMaxSnippetBytes      int           = 240
)

// Limits defines resource ceilings enforced across network fetching, parsing,
// source map recovery, and output generation.
type Limits struct {
	MaxResponseBytes     int64         `json:"max_response_bytes" yaml:"max_response_bytes"`
	MaxDecompressedBytes int64         `json:"max_decompressed_bytes" yaml:"max_decompressed_bytes"`
	MaxDecompressedRatio int           `json:"max_decompressed_ratio" yaml:"max_decompressed_ratio"`
	MaxSourceMapBytes    int64         `json:"max_source_map_bytes" yaml:"max_source_map_bytes"`
	MaxSourceMapFiles    int           `json:"max_source_map_files" yaml:"max_source_map_files"`
	ParseTimeout         time.Duration `json:"parse_timeout" yaml:"parse_timeout"`
	MaxASTDepth          int           `json:"max_ast_depth" yaml:"max_ast_depth"`
	MaxConcurrency       int           `json:"max_concurrency" yaml:"max_concurrency"`
	MaxRedirects         int           `json:"max_redirects" yaml:"max_redirects"`
	MaxTargets           int           `json:"max_targets" yaml:"max_targets"`
	MaxSnippetBytes      int           `json:"max_snippet_bytes" yaml:"max_snippet_bytes"`
}

// Default returns the standard safety limits for jsmine.
func Default() Limits {
	return Limits{
		MaxResponseBytes:     DefaultMaxResponseBytes,
		MaxDecompressedBytes: DefaultMaxDecompressedBytes,
		MaxDecompressedRatio: DefaultMaxDecompressedRatio,
		MaxSourceMapBytes:    DefaultMaxSourceMapBytes,
		MaxSourceMapFiles:    DefaultMaxSourceMapFiles,
		ParseTimeout:         DefaultParseTimeout,
		MaxASTDepth:          DefaultMaxASTDepth,
		MaxConcurrency:       DefaultMaxConcurrency,
		MaxRedirects:         DefaultMaxRedirects,
		MaxTargets:           DefaultMaxTargets,
		MaxSnippetBytes:      DefaultMaxSnippetBytes,
	}
}

// Validate checks that every limit is strictly positive and internally consistent.
func (l Limits) Validate() error {
	var errs []error
	if l.MaxResponseBytes <= 0 {
		errs = append(errs, errors.New("max_response_bytes must be positive"))
	}
	if l.MaxDecompressedBytes <= 0 {
		errs = append(errs, errors.New("max_decompressed_bytes must be positive"))
	}
	if l.MaxDecompressedBytes < l.MaxResponseBytes {
		errs = append(errs, errors.New("max_decompressed_bytes must be >= max_response_bytes"))
	}
	if l.MaxDecompressedRatio <= 0 {
		errs = append(errs, errors.New("max_decompressed_ratio must be positive"))
	}
	if l.MaxSourceMapBytes <= 0 {
		errs = append(errs, errors.New("max_source_map_bytes must be positive"))
	}
	if l.MaxSourceMapFiles <= 0 {
		errs = append(errs, errors.New("max_source_map_files must be positive"))
	}
	if l.ParseTimeout <= 0 {
		errs = append(errs, errors.New("parse_timeout must be positive"))
	}
	if l.MaxASTDepth <= 0 {
		errs = append(errs, errors.New("max_ast_depth must be positive"))
	}
	if l.MaxConcurrency <= 0 {
		errs = append(errs, errors.New("max_concurrency must be positive"))
	}
	if l.MaxRedirects < 0 {
		errs = append(errs, errors.New("max_redirects must be non-negative"))
	}
	if l.MaxTargets <= 0 {
		errs = append(errs, errors.New("max_targets must be positive"))
	}
	if l.MaxSnippetBytes <= 0 {
		errs = append(errs, errors.New("max_snippet_bytes must be positive"))
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid limits: %w", errors.Join(errs...))
	}
	return nil
}
