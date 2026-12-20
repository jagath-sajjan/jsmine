package cli

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/endpoints"
	"github.com/jagath-sajjan/jsmine/internal/flags"
	"github.com/jagath-sajjan/jsmine/internal/jsast"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/rules"
	"github.com/jagath-sajjan/jsmine/internal/secrets"
	"github.com/jagath-sajjan/jsmine/internal/sinks"
)

type analyzeStats struct {
	AssetsTotal int
	Parsed      int
	Fallbacks   int
	FileErrors  int
	Cancelled   bool
	Endpoints   int
	Secrets     int
	Flags       int
	Sinks       int
}

// analyzeAssetsConcurrently runs parse -> extractors -> secret rules across
// assets using a bounded worker pool. Each asset is parsed ONCE and its AST
// and Resolver are shared across detectors. Panics/errors are isolated per
// file, and cancellation returns partial results already gathered.
func analyzeAssetsConcurrently(
	ctx context.Context,
	assets []collect.Asset,
	ruleList []rules.Rule,
	concurrency int,
	lim limits.Limits,
	logger *slog.Logger,
) ([]output.Finding, analyzeStats) {
	if concurrency < 1 {
		concurrency = 1
	}
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}

	activeSecretRules := make([]rules.Rule, 0, len(ruleList))
	activeFlagRules := make([]rules.Rule, 0, len(ruleList))
	activeSinkRules := make([]rules.Rule, 0, len(ruleList))
	for _, r := range ruleList {
		switch r.Type {
		case rules.TypeSecret:
			activeSecretRules = append(activeSecretRules, r)
		case rules.TypeFlag:
			activeFlagRules = append(activeFlagRules, r)
		case rules.TypeSink:
			activeSinkRules = append(activeSinkRules, r)
		}
	}

	stats := analyzeStats{AssetsTotal: len(assets)}
	if len(assets) == 0 {
		return nil, stats
	}

	jobs := make(chan collect.Asset)
	var (
		mu       sync.Mutex
		rawEps   []endpoints.Endpoint
		rawSecs  []secrets.Finding
		rawFlags []output.Finding
		rawSinks []output.Finding
		wg       sync.WaitGroup
	)

	workerCount := concurrency
	if workerCount > len(assets) {
		workerCount = len(assets)
	}

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for asset := range jobs {
				if ctx.Err() != nil {
					return
				}
				eps, secs, flgs, snks, fallback, warning, err := processSingleAsset(ctx, asset, activeSecretRules, activeFlagRules, activeSinkRules, lim)
				mu.Lock()
				if err != nil {
					stats.FileErrors++
					mu.Unlock()
					logger.Warn("per-file analysis error isolated", "url", asset.URL, "err", err)
					continue
				}
				stats.Parsed++
				if fallback {
					stats.Fallbacks++
					if warning != "" {
						logger.Debug("JS parse fallback", "url", asset.URL, "detail", warning)
					}
				}
				rawEps = append(rawEps, eps...)
				rawSecs = append(rawSecs, secs...)
				rawFlags = append(rawFlags, flgs...)
				rawSinks = append(rawSinks, snks...)
				mu.Unlock()
			}
		}()
	}

feedLoop:
	for _, a := range assets {
		select {
		case <-ctx.Done():
			stats.Cancelled = true
			logger.Warn("scan interrupted; flushing partial results", "parsed", stats.Parsed, "total", len(assets))
			break feedLoop
		case jobs <- a:
		}
	}
	close(jobs)
	wg.Wait()

	mergedEps := endpoints.Dedupe(rawEps)
	mergedSecs := secrets.Dedupe(rawSecs)
	stats.Endpoints = len(mergedEps)
	stats.Secrets = len(mergedSecs)
	stats.Flags = len(rawFlags)
	stats.Sinks = len(rawSinks)

	out := make([]output.Finding, 0, len(mergedEps)+len(mergedSecs)+len(rawFlags)+len(rawSinks))
	out = append(out, endpoints.ToFindings(mergedEps)...)
	out = append(out, secrets.ToOutputFindings(mergedSecs)...)
	out = append(out, rawFlags...)
	out = append(out, rawSinks...)
	return out, stats
}

func processSingleAsset(
	ctx context.Context,
	asset collect.Asset,
	secretRules, flagRules, sinkRules []rules.Rule,
	lim limits.Limits,
) (eps []endpoints.Endpoint, secs []secrets.Finding, flgs []output.Finding, snks []output.Finding, fallback bool, warning string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("recovered panic: %v", r)
		}
	}()
	if len(asset.Content) == 0 {
		return nil, nil, nil, nil, false, "", nil
	}

	parsed := jsast.Parse(ctx, asset.URL, asset.Content, jsast.ParseOptions{
		Timeout:  lim.ParseTimeout,
		MaxBytes: lim.MaxResponseBytes,
	})
	fallback = parsed.Fallback
	warning = parsed.Warning

	var resolver *jsast.Resolver
	if !parsed.Fallback && parsed.Program != nil {
		resolver = jsast.NewResolver(parsed.Program, lim.MaxASTDepth)
	}

	eps = endpoints.ExtractParsed(asset, parsed, resolver, lim)
	secs = secrets.ScanParsed(asset, parsed, resolver, secretRules, lim)
	flgs = flags.ScanParsed(asset, parsed, resolver, flagRules, lim)
	snks = sinks.ScanParsed(asset, parsed, resolver, sinkRules, lim)
	return eps, secs, flgs, snks, fallback, warning, nil
}
