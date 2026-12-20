package wayback

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

// Default Wayback Machine endpoints and cap.
const (
	DefaultHost           = "web.archive.org"
	DefaultCDXURL         = "https://web.archive.org/cdx/search/cdx"
	DefaultArchiveBaseURL = "https://web.archive.org/web"
	DefaultLimit          = 50
)

// Fetcher is the minimal HTTP interface used to query CDX and fetch snapshots.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) (*fetch.Response, error)
}

// Options configures historical JS discovery via the Wayback CDX API.
type Options struct {
	// Fetcher must be scoped exclusively to the Wayback host (see NewArchiveFetcher).
	Fetcher Fetcher
	// TargetScope restricts original historical URLs to the scan's target scope.
	TargetScope *scope.Gate
	// Limit caps the maximum number of archived JS snapshots fetched.
	Limit int
	// CDXURL overrides DefaultCDXURL (used by tests).
	CDXURL string
	// ArchiveBaseURL overrides DefaultArchiveBaseURL (used by tests).
	ArchiveBaseURL string
	Logger         *slog.Logger
}

// CDXRecord represents a single row returned by the Wayback CDX JSON API.
type CDXRecord struct {
	Timestamp string
	Original  string
	MimeType  string
	Status    string
	Digest    string
}

// Stats summarizes Wayback discovery activity.
type Stats struct {
	QueriesRun        int
	RecordsSeen       int
	RecordsFiltered   int
	SkippedOutOfScope int
	SnapshotsFetched  int
	FetchErrors       int
}

// Result contains archived JS assets and summary statistics.
type Result struct {
	Assets []collect.Asset
	Stats  Stats
}

// NewArchiveFetcher builds a dedicated fetch.Client whose scope gate permits
// ONLY the Wayback archive host(s) (defaulting to web.archive.org). It never
// modifies the caller's target scope gate and logs the explicit exception at
// verbose (debug) level.
func NewArchiveFetcher(base fetch.Options, archiveHosts ...string) (*fetch.Client, error) {
	if len(archiveHosts) == 0 {
		archiveHosts = []string{DefaultHost}
	}
	rules := make([]scope.Rule, 0, len(archiveHosts))
	for _, h := range archiveHosts {
		r, err := scope.ParseRule(h)
		if err != nil {
			return nil, fmt.Errorf("invalid wayback host %q: %w", h, err)
		}
		if r.Negated {
			return nil, fmt.Errorf("invalid wayback host %q: negation not allowed", h)
		}
		rules = append(rules, r)
	}
	base.Scope = scope.New(rules)
	if base.Logger != nil {
		base.Logger.Debug("wayback explicit scope exception enabled (opt-in --wayback)", "allowed_hosts", archiveHosts)
	}
	return fetch.New(base)
}

// Discover queries the Wayback CDX API for unique historical HTTP 200 JS URLs
// under targets, validates each original URL against TargetScope, and fetches
// raw archived snapshots (via the `id_` modifier) tagged with ArchivedAt.
func Discover(ctx context.Context, targets []string, opts Options) (*Result, error) {
	if opts.Fetcher == nil {
		return nil, errors.New("wayback discovery requires a non-nil fetcher")
	}
	if opts.TargetScope == nil {
		return nil, errors.New("wayback discovery requires a non-nil target scope gate")
	}
	if opts.Limit <= 0 {
		opts.Limit = DefaultLimit
	}
	cdxBase := opts.CDXURL
	if cdxBase == "" {
		cdxBase = DefaultCDXURL
	}
	archiveBase := strings.TrimSuffix(opts.ArchiveBaseURL, "/")
	if archiveBase == "" {
		archiveBase = DefaultArchiveBaseURL
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	logger.Info("querying Wayback CDX API (explicit opt-in exception)", "cdx", cdxBase, "limit", opts.Limit)

	res := &Result{}
	seenHosts := make(map[string]struct{})
	seenDigests := make(map[string]struct{})
	var selected []CDXRecord

	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("wayback discovery cancelled: %w", err)
		}
		if len(selected) >= opts.Limit {
			break
		}
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if _, dup := seenHosts[host]; dup {
			continue
		}
		seenHosts[host] = struct{}{}

		queryURL, err := buildCDXURL(cdxBase, host, opts.Limit*2)
		if err != nil {
			return nil, err
		}
		res.Stats.QueriesRun++
		logger.Debug("querying Wayback CDX", "host", host, "url", queryURL)

		resp, err := opts.Fetcher.Get(ctx, queryURL)
		if err != nil {
			res.Stats.FetchErrors++
			logger.Warn("wayback CDX query failed", "host", host, "err", err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			res.Stats.FetchErrors++
			logger.Warn("wayback CDX returned non-200", "host", host, "status", resp.StatusCode)
			continue
		}

		records, err := ParseCDX(resp.Body)
		if err != nil {
			res.Stats.FetchErrors++
			logger.Warn("failed to parse wayback CDX response", "host", host, "err", err)
			continue
		}
		res.Stats.RecordsSeen += len(records)

		for _, rec := range records {
			if len(selected) >= opts.Limit {
				break
			}
			if rec.Status != "200" || !isJavaScriptRecord(rec) {
				res.Stats.RecordsFiltered++
				continue
			}
			if ok, reason := opts.TargetScope.Allowed(rec.Original); !ok {
				res.Stats.SkippedOutOfScope++
				logger.Debug("wayback record skipped (original URL out of target scope)", "url", rec.Original, "reason", reason)
				continue
			}
			if rec.Digest != "" {
				if _, dup := seenDigests[rec.Digest]; dup {
					res.Stats.RecordsFiltered++
					continue
				}
				seenDigests[rec.Digest] = struct{}{}
			}
			selected = append(selected, rec)
		}
	}

	for _, rec := range selected {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("wayback fetch cancelled: %w", err)
		}
		// `id_` instructs Wayback to return the raw archived payload without toolbar HTML.
		snapshotURL := fmt.Sprintf("%s/%sid_/%s", archiveBase, rec.Timestamp, rec.Original)
		logger.Debug("fetching Wayback snapshot", "url", snapshotURL, "original", rec.Original, "timestamp", rec.Timestamp)

		resp, err := opts.Fetcher.Get(ctx, snapshotURL)
		if err != nil {
			res.Stats.FetchErrors++
			logger.Debug("failed to fetch Wayback snapshot", "url", snapshotURL, "err", err)
			continue
		}
		if resp.StatusCode != http.StatusOK || len(resp.Body) == 0 {
			continue
		}

		sum := sha256.Sum256(resp.Body)
		hash := hex.EncodeToString(sum[:])
		archivedAt := FormatTimestamp(rec.Timestamp)

		res.Assets = append(res.Assets, collect.Asset{
			Hash:        hash,
			URL:         rec.Original,
			URLs:        []string{rec.Original, snapshotURL},
			SourceType:  "wayback",
			ContentType: rec.MimeType,
			Content:     resp.Body,
			ArchivedAt:  archivedAt,
		})
		res.Stats.SnapshotsFetched++
	}

	logger.Info("wayback discovery complete",
		"queries", res.Stats.QueriesRun,
		"records_seen", res.Stats.RecordsSeen,
		"snapshots_fetched", res.Stats.SnapshotsFetched,
		"skipped_scope", res.Stats.SkippedOutOfScope,
		"errors", res.Stats.FetchErrors,
	)
	return res, nil
}

// ParseCDX parses the JSON array-of-arrays format returned by the CDX API.
func ParseCDX(data []byte) ([]CDXRecord, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var rows [][]string
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("decode CDX JSON: %w", err)
	}
	if len(rows) <= 1 {
		return nil, nil
	}
	// Map header columns defensively in case field order varies.
	col := make(map[string]int, len(rows[0]))
	for i, name := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(name))] = i
	}
	get := func(row []string, name string, fallback int) string {
		idx := fallback
		if mapped, ok := col[name]; ok {
			idx = mapped
		}
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	records := make([]CDXRecord, 0, len(rows)-1)
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		records = append(records, CDXRecord{
			Timestamp: get(row, "timestamp", 0),
			Original:  get(row, "original", 1),
			MimeType:  get(row, "mimetype", 2),
			Status:    get(row, "statuscode", 3),
			Digest:    get(row, "digest", 4),
		})
	}
	return records, nil
}

// FormatTimestamp converts a Wayback 14-digit UTC timestamp (YYYYMMDDhhmmss)
// to RFC3339, falling back to raw if parsing fails.
func FormatTimestamp(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 14 {
		if t, err := time.Parse("20060102150405", s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return s
}

func buildCDXURL(cdxBase, host string, limit int) (string, error) {
	u, err := url.Parse(cdxBase)
	if err != nil {
		return "", fmt.Errorf("invalid CDX URL %q: %w", cdxBase, err)
	}
	q := u.Query()
	q.Set("url", host+"/*")
	q.Set("matchType", "host")
	q.Set("output", "json")
	q.Set("fl", "timestamp,original,mimetype,statuscode,digest")
	q.Add("filter", "statuscode:200")
	q.Set("collapse", "digest")
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func isJavaScriptRecord(rec CDXRecord) bool {
	mt := strings.ToLower(rec.MimeType)
	if strings.Contains(mt, "javascript") || strings.Contains(mt, "ecmascript") {
		return true
	}
	u, err := url.Parse(rec.Original)
	if err != nil {
		return false
	}
	ext := strings.ToLower(path.Ext(u.Path))
	return ext == ".js" || ext == ".mjs" || ext == ".cjs"
}
