package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

// Common paths probed when --probe is enabled.
var commonProbePaths = []string{
	"/main.js",
	"/app.js",
	"/static/js/",
	"/assets/",
	"/_next/static/",
	"/manifest.json",
	"/asset-manifest.json",
	"/service-worker.js",
}

// Fetcher is the minimal HTTP interface required by Collector.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) (*fetch.Response, error)
}

// Options configures a Collector run.
type Options struct {
	Fetcher           Fetcher
	Scope             *scope.Gate
	Concurrency       int
	Depth             int
	Probe             bool
	IncludeThirdParty bool
	SaveDir           string
	Logger            *slog.Logger
}

// Asset represents a unique JavaScript artifact deduplicated by SHA-256 hash.
type Asset struct {
	Hash             string
	URL              string
	URLs             []string
	SourceType       string // external, inline, import, worker, manifest, probe
	ContentType      string
	Header           http.Header
	Content          []byte
	Depth            int
	ThirdParty       bool
	ThirdPartyReason string
	FromSourceMap    bool
	SourceMapURL     string
	ArchivedAt       string
	SavedPath        string
}

// Stats summarizes collection progress and filtering counts.
type Stats struct {
	TargetsTotal          int
	TargetsAllowed        int
	TargetsSkippedScope   int
	URLsDiscovered        int
	URLsFetched           int
	URLsSkippedScope      int
	URLsSkippedThirdParty int
	DuplicatesMerged      int
	FetchErrors           int
	AssetsCollected       int
}

// Result contains collected unique JS assets, detected frameworks, and
// collection statistics.
type Result struct {
	Assets     []Asset
	Frameworks []string
	Stats      Stats
}

// MergeAssets merges incoming assets into existing, deduplicating by SHA-256
// hash while recording all observed URLs for duplicate content. It returns the
// merged slice and the number of duplicates merged.
func MergeAssets(existing, incoming []Asset) ([]Asset, int) {
	indexByHash := make(map[string]int, len(existing)+len(incoming))
	out := make([]Asset, 0, len(existing)+len(incoming))
	for _, a := range existing {
		if a.Hash == "" {
			sum := sha256.Sum256(a.Content)
			a.Hash = hex.EncodeToString(sum[:])
		}
		if len(a.URLs) == 0 && a.URL != "" {
			a.URLs = []string{a.URL}
		}
		indexByHash[a.Hash] = len(out)
		out = append(out, a)
	}
	merged := 0
	for _, a := range incoming {
		if a.Hash == "" {
			sum := sha256.Sum256(a.Content)
			a.Hash = hex.EncodeToString(sum[:])
		}
		if len(a.URLs) == 0 && a.URL != "" {
			a.URLs = []string{a.URL}
		}
		if idx, ok := indexByHash[a.Hash]; ok {
			for _, u := range a.URLs {
				if !slices.Contains(out[idx].URLs, u) {
					out[idx].URLs = append(out[idx].URLs, u)
				}
			}
			slices.Sort(out[idx].URLs)
			merged++
			continue
		}
		indexByHash[a.Hash] = len(out)
		out = append(out, a)
	}
	return out, merged
}

// Collector fetches HTML targets and recursively discovers JavaScript assets.
type Collector struct {
	fetcher           Fetcher
	scope             *scope.Gate
	concurrency       int
	depth             int
	probe             bool
	includeThirdParty bool
	saveDir           string
	logger            *slog.Logger
}

// New constructs a Collector from opts.
func New(opts Options) (*Collector, error) {
	if opts.Fetcher == nil {
		return nil, errors.New("collector requires a non-nil fetcher")
	}
	if opts.Scope == nil {
		return nil, errors.New("collector requires a non-nil scope gate")
	}
	if opts.Concurrency < 1 {
		opts.Concurrency = 10
	}
	if opts.Depth < 0 {
		opts.Depth = 0
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.SaveDir != "" {
		if err := os.MkdirAll(opts.SaveDir, 0o750); err != nil {
			return nil, fmt.Errorf("create save-dir %q: %w", opts.SaveDir, err)
		}
	}
	return &Collector{
		fetcher:           opts.Fetcher,
		scope:             opts.Scope,
		concurrency:       opts.Concurrency,
		depth:             opts.Depth,
		probe:             opts.Probe,
		includeThirdParty: opts.IncludeThirdParty,
		saveDir:           opts.SaveDir,
		logger:            logger,
	}, nil
}

type workItem struct {
	url        string
	sourceType string
	depth      int
	isTarget   bool
	isProbe    bool
}

type collectorState struct {
	mu          sync.Mutex
	visited     map[string]struct{}
	probedHosts map[string]struct{}
	assetsBySHA map[string]*Asset
	assetOrder  []string
	stats       Stats
}

// Collect fetches targets and recursively collects deduplicated JS assets.
func (c *Collector) Collect(ctx context.Context, targets []string) (*Result, error) {
	st := &collectorState{
		visited:     make(map[string]struct{}),
		probedHosts: make(map[string]struct{}),
		assetsBySHA: make(map[string]*Asset),
	}
	st.stats.TargetsTotal = len(targets)

	var frontier []workItem
	for _, raw := range targets {
		ok, reason := c.scope.Allowed(raw)
		if !ok {
			st.stats.TargetsSkippedScope++
			c.logger.Warn("target skipped (out of scope)", "target", raw, "reason", reason)
			continue
		}
		if !st.markVisited(raw) {
			continue
		}
		st.stats.TargetsAllowed++
		frontier = append(frontier, workItem{
			url:        raw,
			sourceType: "target",
			depth:      0,
			isTarget:   true,
		})
	}

	// Process breadth-first wave by wave so recursion depth is exact and no
	// unbounded goroutine queue or channel deadlock can occur.
	for len(frontier) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("collection cancelled: %w", err)
		}

		wave := frontier
		frontier = nil

		var nextMu sync.Mutex
		var next []workItem
		enqueue := func(item workItem) {
			if !item.isTarget && !c.includeThirdParty {
				if isTP, reason := ClassifyThirdParty(item.url); isTP {
					st.mu.Lock()
					st.stats.URLsSkippedThirdParty++
					st.mu.Unlock()
					c.logger.Debug("skipping third-party asset", "url", item.url, "reason", reason)
					return
				}
			}
			if ok, reason := c.scope.Allowed(item.url); !ok {
				st.mu.Lock()
				st.stats.URLsSkippedScope++
				st.mu.Unlock()
				c.logger.Debug("discovered URL out of scope", "url", item.url, "reason", reason)
				return
			}
			if !st.markVisited(item.url) {
				return
			}
			st.mu.Lock()
			st.stats.URLsDiscovered++
			st.mu.Unlock()
			nextMu.Lock()
			next = append(next, item)
			nextMu.Unlock()
		}

		sem := make(chan struct{}, c.concurrency)
		var wg sync.WaitGroup
		for _, item := range wave {
			item := item
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil, fmt.Errorf("collection cancelled: %w", ctx.Err())
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				c.processItem(ctx, st, item, enqueue)
			}()
		}
		wg.Wait()
		frontier = next
	}

	assets := make([]Asset, 0, len(st.assetOrder))
	for _, h := range st.assetOrder {
		a := *st.assetsBySHA[h]
		slices.Sort(a.URLs)
		if c.saveDir != "" {
			saved, err := saveAssetFile(c.saveDir, a)
			if err != nil {
				c.logger.Warn("failed to save collected asset", "url", a.URL, "err", err)
			} else {
				a.SavedPath = saved
			}
		}
		assets = append(assets, a)
	}
	st.stats.AssetsCollected = len(assets)

	c.logger.Info("collection complete",
		"assets", st.stats.AssetsCollected,
		"fetched", st.stats.URLsFetched,
		"deduped", st.stats.DuplicatesMerged,
		"skipped_scope", st.stats.URLsSkippedScope,
		"skipped_third_party", st.stats.URLsSkippedThirdParty,
		"errors", st.stats.FetchErrors,
	)

	return &Result{
		Assets: assets,
		Stats:  st.stats,
	}, nil
}

func (st *collectorState) markVisited(rawURL string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.visited[rawURL]; ok {
		return false
	}
	st.visited[rawURL] = struct{}{}
	return true
}

func (st *collectorState) claimProbeOrigin(origin string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.probedHosts[origin]; ok {
		return false
	}
	st.probedHosts[origin] = struct{}{}
	return true
}

func (st *collectorState) recordAsset(rawURL, sourceType, contentType string, header http.Header, content []byte, depth int) bool {
	sum := sha256.Sum256(content)
	hash := hex.EncodeToString(sum[:])

	st.mu.Lock()
	defer st.mu.Unlock()
	if existing, ok := st.assetsBySHA[hash]; ok {
		if !slices.Contains(existing.URLs, rawURL) {
			existing.URLs = append(existing.URLs, rawURL)
		}
		st.stats.DuplicatesMerged++
		return false
	}
	isTP, tpReason := ClassifyThirdParty(rawURL)
	var hdr http.Header
	if header != nil {
		hdr = header.Clone()
	}
	st.assetsBySHA[hash] = &Asset{
		Hash:             hash,
		URL:              rawURL,
		URLs:             []string{rawURL},
		SourceType:       sourceType,
		ContentType:      contentType,
		Header:           hdr,
		Content:          content,
		Depth:            depth,
		ThirdParty:       isTP,
		ThirdPartyReason: tpReason,
	}
	st.assetOrder = append(st.assetOrder, hash)
	return true
}

func (c *Collector) processItem(ctx context.Context, st *collectorState, item workItem, enqueue func(workItem)) {
	resp, err := c.fetcher.Get(ctx, item.url)
	if err != nil {
		var oos *fetch.OutOfScopeError
		if errors.As(err, &oos) {
			st.mu.Lock()
			st.stats.URLsSkippedScope++
			st.mu.Unlock()
			c.logger.Debug("fetch skipped (out of scope)", "url", item.url, "reason", oos.Reason)
			return
		}
		st.mu.Lock()
		st.stats.FetchErrors++
		st.mu.Unlock()
		c.logger.Debug("fetch failed", "url", item.url, "err", err)
		return
	}

	st.mu.Lock()
	st.stats.URLsFetched++
	st.mu.Unlock()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		c.logger.Debug("ignoring non-2xx response", "url", resp.URL, "status", resp.StatusCode)
		return
	}

	finalURL, err := url.Parse(resp.URL)
	if err != nil {
		c.logger.Debug("invalid final URL", "url", resp.URL, "err", err)
		return
	}

	if item.isTarget && c.probe {
		origin := finalURL.Scheme + "://" + finalURL.Host
		if st.claimProbeOrigin(origin) {
			for _, p := range commonProbePaths {
				enqueue(workItem{
					url:        origin + p,
					sourceType: "probe",
					depth:      0,
					isProbe:    true,
				})
			}
		}
	}

	if isJSONResponse(resp.ContentType, finalURL.Path) {
		for _, u := range ExtractManifestJS(resp.Body, finalURL) {
			enqueue(workItem{
				url:        u,
				sourceType: "manifest",
				depth:      item.depth,
			})
		}
		return
	}

	if isHTMLResponse(resp.ContentType, resp.Body) {
		ext := ExtractHTML(resp.Body, finalURL)
		for _, scriptURL := range ext.ScriptURLs {
			enqueue(workItem{
				url:        scriptURL,
				sourceType: "external",
				depth:      0,
			})
		}
		if item.isProbe {
			for _, linkURL := range ext.LinkURLs {
				enqueue(workItem{
					url:        linkURL,
					sourceType: "probe",
					depth:      0,
				})
			}
		}
		for i, inline := range ext.InlineScripts {
			inlineBytes := []byte(inline)
			inlineID := fmt.Sprintf("%s#inline-%d", resp.URL, i+1)
			st.recordAsset(inlineID, "inline", "application/javascript", nil, inlineBytes, 0)
			if c.depth > 0 {
				for _, ref := range ExtractJSRefs(inlineBytes, ext.BaseURL) {
					enqueue(workItem{
						url:        ref,
						sourceType: classifyRefSource(ref),
						depth:      1,
					})
				}
			}
		}
		return
	}

	if !isJSResponse(resp.ContentType, finalURL.Path) && !item.isTarget {
		c.logger.Debug("skipping non-JS response", "url", resp.URL, "content_type", resp.ContentType)
		return
	}

	st.recordAsset(resp.URL, item.sourceType, resp.ContentType, resp.Header, resp.Body, item.depth)
	c.logger.Debug("collected JS asset", "url", resp.URL, "bytes", len(resp.Body), "depth", item.depth)

	if item.depth < c.depth {
		for _, ref := range ExtractJSRefs(resp.Body, finalURL) {
			enqueue(workItem{
				url:        ref,
				sourceType: classifyRefSource(ref),
				depth:      item.depth + 1,
			})
		}
	}
}

func classifyRefSource(rawURL string) string {
	lower := strings.ToLower(rawURL)
	if strings.Contains(lower, "worker") || strings.Contains(lower, "sw.js") {
		return "worker"
	}
	return "import"
}

func isHTMLResponse(contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml") {
		return true
	}
	if ct == "" {
		trimmed := bytes.TrimSpace(body)
		return bytes.HasPrefix(bytes.ToLower(trimmed), []byte("<!doctype html")) ||
			bytes.HasPrefix(bytes.ToLower(trimmed), []byte("<html"))
	}
	return false
}

func isJSONResponse(contentType, urlPath string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "+json") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(urlPath), ".json")
}

func isJSResponse(contentType, urlPath string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") {
		return true
	}
	return looksLikeJSPath(urlPath)
}

func saveAssetFile(saveDir string, asset Asset) (string, error) {
	absDir, err := filepath.Abs(saveDir)
	if err != nil {
		return "", fmt.Errorf("resolve save-dir: %w", err)
	}
	if fi, err := os.Lstat(absDir); err != nil {
		return "", fmt.Errorf("stat save-dir: %w", err)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("save-dir %q must not be a symlink", saveDir)
	}

	name := sanitizeFilename(asset.URL, asset.Hash)
	target := filepath.Join(absDir, name)
	rel, err := filepath.Rel(absDir, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("unsafe output filename %q", name)
	}
	if err := os.WriteFile(target, asset.Content, 0o600); err != nil {
		return "", fmt.Errorf("write asset file %q: %w", target, err)
	}
	return target, nil
}

func sanitizeFilename(rawURL, hash string) string {
	prefix := hash
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	base := "script.js"
	if u, err := url.Parse(rawURL); err == nil {
		cand := path.Base(u.Path)
		if cand != "" && cand != "/" && cand != "." {
			base = cand
		}
	}
	var b strings.Builder
	for i := 0; i < len(base) && b.Len() < 64; i++ {
		ch := base[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	safe := strings.Trim(b.String(), "._")
	if safe == "" {
		safe = "script.js"
	}
	if !looksLikeJSPath(safe) {
		safe += ".js"
	}
	return prefix + "_" + safe
}
