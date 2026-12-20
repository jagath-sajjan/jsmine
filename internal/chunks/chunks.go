package chunks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

// Fetcher is the minimal HTTP interface used to retrieve discovered chunks.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) (*fetch.Response, error)
}

// Options configures lazy-loaded chunk discovery and fetching.
type Options struct {
	Fetcher Fetcher
	Scope   *scope.Gate
	Logger  *slog.Logger
}

// Stats summarizes chunk discovery activity.
type Stats struct {
	ChunkURLsDiscovered int
	ChunksFetched       int
	FallbackParses      int
	SkippedOutOfScope   int
	FetchErrors         int
}

// Result contains newly fetched chunk assets and summary statistics.
type Result struct {
	Assets []collect.Asset
	Stats  Stats
}

// Discover inspects collected JS assets for bundler runtimes and manifests
// (webpack, Vite/Rollup, Next.js, Parcel, esbuild), reconstructs unlinked
// chunk URLs, and fetches in-scope chunks through opts.Fetcher.
func Discover(ctx context.Context, assets []collect.Asset, opts Options) (*Result, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	known := make(map[string]struct{}, len(assets))
	for _, a := range assets {
		if a.URL != "" {
			known[a.URL] = struct{}{}
		}
		for _, u := range a.URLs {
			known[u] = struct{}{}
		}
	}

	res := &Result{}
	var toFetch []string
	queued := make(map[string]struct{})

	for _, a := range assets {
		if a.FromSourceMap {
			continue
		}
		baseURL, err := url.Parse(a.URL)
		if err != nil || (baseURL.Scheme != "http" && baseURL.Scheme != "https") {
			continue
		}
		ext := Extract(a.Content, baseURL)
		if ext.UsedFallback {
			res.Stats.FallbackParses++
			logger.Debug("chunk extractor used pattern fallback", "url", a.URL)
		}
		for _, chunkURL := range ext.URLs {
			if _, ok := known[chunkURL]; ok {
				continue
			}
			if _, ok := queued[chunkURL]; ok {
				continue
			}
			queued[chunkURL] = struct{}{}
			res.Stats.ChunkURLsDiscovered++
			toFetch = append(toFetch, chunkURL)
		}
	}

	if opts.Fetcher == nil || len(toFetch) == 0 {
		return res, nil
	}

	for _, chunkURL := range toFetch {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("chunk discovery cancelled: %w", err)
		}
		if opts.Scope != nil {
			if ok, reason := opts.Scope.Allowed(chunkURL); !ok {
				res.Stats.SkippedOutOfScope++
				logger.Debug("chunk URL skipped (out of scope)", "url", chunkURL, "reason", reason)
				continue
			}
		}
		resp, err := opts.Fetcher.Get(ctx, chunkURL)
		if err != nil {
			var oos *fetch.OutOfScopeError
			if errors.As(err, &oos) {
				res.Stats.SkippedOutOfScope++
				continue
			}
			res.Stats.FetchErrors++
			logger.Debug("chunk fetch failed", "url", chunkURL, "err", err)
			continue
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices || len(resp.Body) == 0 {
			continue
		}

		sum := sha256.Sum256(resp.Body)
		hash := hex.EncodeToString(sum[:])
		res.Assets = append(res.Assets, collect.Asset{
			Hash:        hash,
			URL:         resp.URL,
			URLs:        []string{resp.URL},
			SourceType:  "chunk",
			ContentType: resp.ContentType,
			Header:      resp.Header,
			Content:     resp.Body,
		})
		res.Stats.ChunksFetched++
	}

	logger.Info("chunk discovery complete",
		"discovered", res.Stats.ChunkURLsDiscovered,
		"fetched", res.Stats.ChunksFetched,
		"fallback_parses", res.Stats.FallbackParses,
		"skipped_scope", res.Stats.SkippedOutOfScope,
		"errors", res.Stats.FetchErrors,
	)
	return res, nil
}
