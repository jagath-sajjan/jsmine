package sourcemap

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
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

// DefaultBaseDir is the default parent directory for reconstructed source trees.
const DefaultBaseDir = "jsmine-out"

var (
	reLineSourceMap  = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s]+)`)
	reBlockSourceMap = regexp.MustCompile(`/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*/`)
)

// Fetcher is the minimal HTTP interface used to retrieve remote source maps.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) (*fetch.Response, error)
}

// Options configures source map discovery, parsing, and safe disk recovery.
type Options struct {
	Fetcher   Fetcher
	Scope     *scope.Gate
	Limits    limits.Limits
	ProbeMaps bool
	MapsDir   string // when empty, defaults to ./jsmine-out/<host>/sources/
	NoRedact  bool
	Logger    *slog.Logger
}

// Stats summarizes source map recovery activity.
type Stats struct {
	MapsDetected      int
	MapsParsed        int
	SourcesListed     int
	FilesRecovered    int
	MissingContent    int
	RejectedPaths     int
	BytesWritten      int64
	FetchErrors       int
	SkippedOutOfScope int
}

// Result contains recovered source assets, generated exposure/intel findings,
// and summary statistics.
type Result struct {
	Assets   []collect.Asset
	Findings []output.Finding
	Stats    Stats
}

type mapCandidate struct {
	ref      string
	isData   bool
	isProbed bool
}

// Recover detects, fetches, parses, and safely reconstructs source maps for
// collected JavaScript assets, returning recovered sources for downstream
// static analysis along with exposure and intel findings.
func Recover(ctx context.Context, assets []collect.Asset, opts Options) (*Result, error) {
	lim := opts.Limits
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	if err := lim.Validate(); err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	res := &Result{}
	writers := make(map[string]*diskWriter)
	seenMaps := make(map[string]struct{})
	seenIntelFindings := make(map[string]struct{})

	// Cap cumulative bytes written per run relative to configured limits.
	maxTotalBytes := lim.MaxDecompressedBytes * 4
	if maxTotalBytes < lim.MaxSourceMapBytes {
		maxTotalBytes = lim.MaxSourceMapBytes
	}

	getWriter := func(assetURL string) (*diskWriter, error) {
		root := opts.MapsDir
		if root == "" {
			host := "unknown"
			if u, err := url.Parse(assetURL); err == nil && u.Hostname() != "" {
				host = sanitizeSegment(strings.ToLower(u.Hostname()))
			}
			root = filepath.Join(DefaultBaseDir, host, "sources")
		}
		if w, ok := writers[root]; ok {
			return w, nil
		}
		w, err := newDiskWriter(root, lim.MaxSourceMapFiles, maxTotalBytes)
		if err != nil {
			return nil, err
		}
		writers[root] = w
		return w, nil
	}

	for _, asset := range assets {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("source map recovery cancelled: %w", err)
		}
		if asset.FromSourceMap {
			continue
		}

		candidates := detectCandidates(asset, opts.ProbeMaps)
		for _, cand := range candidates {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("source map recovery cancelled: %w", err)
			}

			var (
				mapData   []byte
				mapSource string
				err       error
			)

			if cand.isData {
				mapSource = asset.URL + "#inline-sourcemap"
				if _, dup := seenMaps[mapSource]; dup {
					continue
				}
				seenMaps[mapSource] = struct{}{}
				res.Stats.MapsDetected++
				mapData, err = DecodeDataURI(cand.ref, lim.MaxSourceMapBytes)
				if err != nil {
					logger.Debug("failed to decode inline source map", "asset", asset.URL, "err", err)
					continue
				}
			} else {
				mapSource = cand.ref
				if _, dup := seenMaps[mapSource]; dup {
					continue
				}
				seenMaps[mapSource] = struct{}{}
				if opts.Fetcher == nil {
					continue
				}
				if opts.Scope != nil {
					if ok, reason := opts.Scope.Allowed(mapSource); !ok {
						res.Stats.SkippedOutOfScope++
						logger.Debug("source map skipped (out of scope)", "url", mapSource, "reason", reason)
						continue
					}
				}
				resp, ferr := opts.Fetcher.Get(ctx, mapSource)
				if ferr != nil {
					var oos *fetch.OutOfScopeError
					if errors.As(ferr, &oos) {
						res.Stats.SkippedOutOfScope++
						logger.Debug("source map skipped (out of scope)", "url", mapSource, "reason", oos.Reason)
						continue
					}
					if !cand.isProbed {
						res.Stats.FetchErrors++
						logger.Debug("failed to fetch source map", "url", mapSource, "err", ferr)
					}
					continue
				}
				if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
					continue
				}
				// Ignore HTML fallback pages returned with 200 OK by SPAs on .map probes.
				if strings.Contains(strings.ToLower(resp.ContentType), "text/html") {
					continue
				}
				res.Stats.MapsDetected++
				mapData = resp.Body
				mapSource = resp.URL
			}

			parsed, err := Parse(mapData, lim.MaxSourceMapBytes, lim.MaxSourceMapFiles)
			if err != nil {
				logger.Debug("failed to parse source map", "url", mapSource, "err", err)
				continue
			}
			res.Stats.MapsParsed++
			res.Stats.SourcesListed += len(parsed.Entries)

			writer, err := getWriter(asset.URL)
			if err != nil {
				return nil, fmt.Errorf("init source map writer: %w", err)
			}

			rawPaths := make([]string, 0, len(parsed.Entries))
			recoveredForMap := 0
			for _, entry := range parsed.Entries {
				rawPaths = append(rawPaths, entry.RawPath)
				if !entry.HasContent {
					res.Stats.MissingContent++
					continue
				}

				relPath, serr := SanitizeSourcePath(entry.RawPath)
				if serr != nil {
					res.Stats.RejectedPaths++
					logger.Debug("rejected unsafe source map path", "map", mapSource, "path", entry.RawPath, "reason", serr)
					continue
				}

				contentBytes := []byte(entry.Content)
				savedPath, werr := writer.write(relPath, contentBytes)
				if werr != nil {
					res.Stats.RejectedPaths++
					logger.Warn("failed to write recovered source file", "map", mapSource, "path", relPath, "err", werr)
					continue
				}

				sum := sha256.Sum256(contentBytes)
				hash := hex.EncodeToString(sum[:])
				sourceID := mapSource + "::" + relPath
				res.Assets = append(res.Assets, collect.Asset{
					Hash:          hash,
					URL:           sourceID,
					URLs:          []string{sourceID},
					SourceType:    "sourcemap",
					ContentType:   "application/javascript",
					Content:       contentBytes,
					Depth:         asset.Depth,
					FromSourceMap: true,
					SourceMapURL:  mapSource,
					SavedPath:     savedPath,
				})
				recoveredForMap++
				res.Stats.FilesRecovered++
			}

			// Emit sourcemap-exposed finding (medium severity).
			res.Findings = append(res.Findings, output.Finding{
				Type:       "sourcemap",
				Severity:   output.SeverityMedium,
				Confidence: 95,
				Value:      fmt.Sprintf("%s (%d sources, %d recovered)", mapSource, len(parsed.Entries), recoveredForMap),
				SourceURL:  asset.URL,
				RuleID:     "sourcemap-exposed",
			})

			// Emit intel findings derived from raw source paths.
			intel := ExtractIntel(rawPaths)
			for _, pkg := range intel.Packages {
				val := pkg.Name
				conf := 65
				if pkg.Version != "" {
					val = pkg.Name + "@" + pkg.Version
					conf = 80
				}
				key := "dep:" + val
				if _, dup := seenIntelFindings[key]; dup {
					continue
				}
				seenIntelFindings[key] = struct{}{}
				res.Findings = append(res.Findings, output.Finding{
					Type:       "dep",
					Severity:   output.SeverityInfo,
					Confidence: conf,
					Value:      val,
					SourceURL:  mapSource,
					RuleID:     "sourcemap-dependency",
				})
			}
			for _, p := range intel.InternalPaths {
				key := "internal:" + p
				if _, dup := seenIntelFindings[key]; dup {
					continue
				}
				seenIntelFindings[key] = struct{}{}
				res.Findings = append(res.Findings, output.Finding{
					Type:       "internal-path",
					Severity:   output.SeverityLow,
					Confidence: 75,
					Value:      p,
					SourceURL:  mapSource,
					RuleID:     "sourcemap-internal-path",
				})
			}
			for _, dp := range intel.DevPaths {
				display := RedactDevPath(dp.RawPath, dp.Username, opts.NoRedact)
				key := "dev:" + strings.ToLower(dp.Username)
				if _, dup := seenIntelFindings[key]; dup {
					continue
				}
				seenIntelFindings[key] = struct{}{}
				res.Findings = append(res.Findings, output.Finding{
					Type:       "dev-path",
					Severity:   output.SeverityInfo,
					Confidence: 85,
					Value:      display,
					SourceURL:  mapSource,
					RuleID:     "sourcemap-dev-username",
				})
			}

			// Stop probing .map for this asset once an explicit map was parsed.
			if !cand.isProbed && recoveredForMap > 0 {
				break
			}
		}
	}

	for _, w := range writers {
		res.Stats.BytesWritten += w.bytesWritten
	}

	logger.Info("source map recovery complete",
		"detected", res.Stats.MapsDetected,
		"parsed", res.Stats.MapsParsed,
		"recovered_files", res.Stats.FilesRecovered,
		"missing_content", res.Stats.MissingContent,
		"rejected_paths", res.Stats.RejectedPaths,
		"bytes_written", res.Stats.BytesWritten,
	)

	return res, nil
}

func detectCandidates(asset collect.Asset, probeMaps bool) []mapCandidate {
	var out []mapCandidate
	seen := make(map[string]struct{})

	baseURL, _ := url.Parse(asset.URL)
	addRef := func(ref string, isProbed bool) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return
		}
		if strings.HasPrefix(strings.ToLower(ref), "data:") {
			if _, ok := seen[ref]; !ok {
				seen[ref] = struct{}{}
				out = append(out, mapCandidate{ref: ref, isData: true})
			}
			return
		}
		if baseURL == nil {
			return
		}
		parsed, err := url.Parse(ref)
		if err != nil {
			return
		}
		resolved := baseURL.ResolveReference(parsed)
		scheme := strings.ToLower(resolved.Scheme)
		if scheme != "http" && scheme != "https" {
			return
		}
		resolved.Fragment = ""
		u := resolved.String()
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			out = append(out, mapCandidate{ref: u, isProbed: isProbed})
		}
	}

	// 1. Response headers: SourceMap / X-SourceMap.
	if asset.Header != nil {
		for _, hdr := range []string{"SourceMap", "X-SourceMap"} {
			if val := strings.TrimSpace(asset.Header.Get(hdr)); val != "" {
				addRef(val, false)
			}
		}
	}

	// 2. Inline sourceMappingURL directives in JS content.
	content := string(asset.Content)
	for _, m := range reLineSourceMap.FindAllStringSubmatch(content, -1) {
		addRef(m[1], false)
	}
	for _, m := range reBlockSourceMap.FindAllStringSubmatch(content, -1) {
		addRef(m[1], false)
	}

	// 3. Probe `<asset>.map` for first-party external JS files when enabled.
	if probeMaps && !asset.ThirdParty && asset.SourceType != "inline" && baseURL != nil {
		if baseURL.Scheme == "http" || baseURL.Scheme == "https" {
			p := baseURL.Path
			if p != "" && !strings.HasSuffix(strings.ToLower(p), ".map") {
				probeURL := *baseURL
				probeURL.Path = p + ".map"
				probeURL.RawPath = ""
				probeURL.RawQuery = ""
				probeURL.Fragment = ""
				addRef(probeURL.String(), true)
			}
		}
	}

	return out
}
