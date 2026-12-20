package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/jagath-sajjan/jsmine/internal/chunks"
	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/config"
	"github.com/jagath-sajjan/jsmine/internal/deps"
	"github.com/jagath-sajjan/jsmine/internal/fetch"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/params"
	"github.com/jagath-sajjan/jsmine/internal/rules"
	"github.com/jagath-sajjan/jsmine/internal/scope"
	"github.com/jagath-sajjan/jsmine/internal/secrets"
	"github.com/jagath-sajjan/jsmine/internal/sourcemap"
	"github.com/jagath-sajjan/jsmine/internal/store"
	"github.com/jagath-sajjan/jsmine/internal/tui"
	"github.com/jagath-sajjan/jsmine/internal/wayback"
)

// Process exit codes returned by jsmine.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitFindings = 3
)

const authorizedUseNotice = "WARNING: For authorized security testing only. Only scan targets you have explicit permission to test."

// BuildInfo carries version metadata injected at build time.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// ScanRequest is passed to a Scanner implementation for a single scan run.
type ScanRequest struct {
	Targets []string
	Config  config.Config
	Scope   *scope.Gate
	Logger  *slog.Logger
}

// Scanner executes a scan against in-scope targets and returns findings.
type Scanner interface {
	Scan(ctx context.Context, req ScanRequest) ([]output.Finding, error)
}

// Analyzer processes collected JavaScript assets and produces findings.
type Analyzer interface {
	Analyze(ctx context.Context, collected *collect.Result, req ScanRequest) ([]output.Finding, error)
}

// collectScanner fetches and collects JavaScript assets using internal/fetch
// and internal/collect, then delegates analysis to an Analyzer.
type collectScanner struct {
	analyzer Analyzer
}

func (s collectScanner) Scan(ctx context.Context, req ScanRequest) ([]output.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan cancelled: %w", err)
	}
	client, err := fetch.New(fetch.Options{
		Scope:     req.Scope,
		Limits:    req.Config.Limits,
		Rate:      req.Config.Rate,
		Timeout:   req.Config.Timeout,
		Retries:   req.Config.Retries,
		Headers:   req.Config.Headers,
		Cookie:    req.Config.Cookie,
		UserAgent: req.Config.UserAgent,
		Proxy:     req.Config.Proxy,
		Insecure:  req.Config.Insecure,
		Logger:    req.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create HTTP client: %w", err)
	}
	defer client.CloseIdleConnections()

	collector, err := collect.New(collect.Options{
		Fetcher:           client,
		Scope:             req.Scope,
		Concurrency:       req.Config.Concurrency,
		Depth:             req.Config.Depth,
		Probe:             req.Config.Probe,
		IncludeThirdParty: req.Config.IncludeThirdParty,
		SaveDir:           req.Config.SaveDir,
		Logger:            req.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create collector: %w", err)
	}

	// Phase 7 order: collect -> sourcemaps -> chunks -> (wayback) -> parse -> extractors -> rules -> merge -> output.
	collected, err := collector.Collect(ctx, req.Targets)
	if err != nil {
		if ctx.Err() != nil {
			req.Logger.Warn("collection interrupted; exiting with no assets")
			return nil, nil
		}
		return nil, fmt.Errorf("collect assets: %w", err)
	}

	var findings []output.Finding

	// Stage 2: source map recovery on initially collected bundles.
	smRes, err := sourcemap.Recover(ctx, collected.Assets, sourcemap.Options{
		Fetcher:   client,
		Scope:     req.Scope,
		Limits:    req.Config.Limits,
		ProbeMaps: req.Config.ProbeMaps,
		MapsDir:   req.Config.MapsDir,
		NoRedact:  req.Config.NoRedact,
		Logger:    req.Logger,
	})
	if err != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("recover source maps: %w", err)
	}
	if smRes != nil {
		if len(smRes.Assets) > 0 {
			merged, dup := collect.MergeAssets(collected.Assets, smRes.Assets)
			collected.Assets = merged
			collected.Stats.DuplicatesMerged += dup
		}
		findings = append(findings, smRes.Findings...)
	}

	// Stage 3: lazy chunk discovery and source map recovery on new chunks.
	if ctx.Err() == nil {
		chunkRes, err := chunks.Discover(ctx, collected.Assets, chunks.Options{
			Fetcher: client,
			Scope:   req.Scope,
			Logger:  req.Logger,
		})
		if err != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("discover chunks: %w", err)
		}
		if chunkRes != nil && len(chunkRes.Assets) > 0 {
			merged, dup := collect.MergeAssets(collected.Assets, chunkRes.Assets)
			collected.Assets = merged
			collected.Stats.DuplicatesMerged += dup
			if chunkSM, smErr := sourcemap.Recover(ctx, chunkRes.Assets, sourcemap.Options{
				Fetcher:   client,
				Scope:     req.Scope,
				Limits:    req.Config.Limits,
				ProbeMaps: req.Config.ProbeMaps,
				MapsDir:   req.Config.MapsDir,
				NoRedact:  req.Config.NoRedact,
				Logger:    req.Logger,
			}); smErr == nil && chunkSM != nil {
				if len(chunkSM.Assets) > 0 {
					merged2, dup2 := collect.MergeAssets(collected.Assets, chunkSM.Assets)
					collected.Assets = merged2
					collected.Stats.DuplicatesMerged += dup2
				}
				findings = append(findings, chunkSM.Findings...)
			}
		}
	}

	// Stage 4: opt-in Wayback CDX discovery.
	if req.Config.Wayback && ctx.Err() == nil {
		wbClient, err := wayback.NewArchiveFetcher(fetch.Options{
			Limits:    req.Config.Limits,
			Rate:      req.Config.Rate,
			Timeout:   req.Config.Timeout,
			Retries:   req.Config.Retries,
			Headers:   req.Config.Headers,
			Cookie:    req.Config.Cookie,
			UserAgent: req.Config.UserAgent,
			Proxy:     req.Config.Proxy,
			Insecure:  req.Config.Insecure,
			Logger:    req.Logger,
		})
		if err != nil {
			return nil, fmt.Errorf("create wayback HTTP client: %w", err)
		}
		defer wbClient.CloseIdleConnections()

		wbRes, err := wayback.Discover(ctx, req.Targets, wayback.Options{
			Fetcher:     wbClient,
			TargetScope: req.Scope,
			Limit:       req.Config.WaybackLimit,
			Logger:      req.Logger,
		})
		if err != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("wayback discovery: %w", err)
		}
		if wbRes != nil && len(wbRes.Assets) > 0 {
			merged, dup := collect.MergeAssets(collected.Assets, wbRes.Assets)
			collected.Assets = merged
			collected.Stats.DuplicatesMerged += dup
			for _, a := range wbRes.Assets {
				findings = append(findings, output.Finding{
					Type:       "archived-js",
					Severity:   output.SeverityInfo,
					Confidence: 80,
					Value:      a.URL,
					SourceURL:  a.URL,
					RuleID:     "wayback-archived-js",
					ArchivedAt: a.ArchivedAt,
				})
			}
		}
	}

	collected.Frameworks = chunks.DetectFrameworks(collected.Assets)
	if len(collected.Frameworks) > 0 {
		req.Logger.Info("frameworks detected", "frameworks", collected.Frameworks)
		for _, fw := range collected.Frameworks {
			findings = append(findings, output.Finding{
				Type:       "framework",
				Severity:   output.SeverityInfo,
				Confidence: 85,
				Value:      fw,
				SourceURL:  req.Targets[0],
				RuleID:     "framework-fingerprint",
			})
		}
	}

	// Stage 5-8: single-pass parse -> extractors -> rules -> merge.
	if s.analyzer != nil {
		more, err := s.analyzer.Analyze(ctx, collected, req)
		if err != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("analyze assets: %w", err)
		}
		findings = append(findings, more...)
	} else {
		ruleList, err := rules.LoadAll(req.Config.RulesDirs)
		if err != nil {
			return nil, fmt.Errorf("load rules: %w", err)
		}
		more, st := analyzeAssetsConcurrently(ctx, collected.Assets, ruleList, req.Config.Concurrency, req.Config.Limits, req.Logger)
		req.Logger.Info("analysis complete",
			"assets", st.AssetsTotal,
			"parsed", st.Parsed,
			"fallbacks", st.Fallbacks,
			"file_errors", st.FileErrors,
			"endpoints", st.Endpoints,
			"secrets", st.Secrets,
			"rules", len(ruleList),
			"interrupted", st.Cancelled,
		)
		findings = append(findings, more...)

		depFindings, derr := deps.Scan(ctx, collected.Assets, deps.Options{
			OSVOnline: req.Config.OSVOnline,
			Logger:    req.Logger,
		})
		if derr != nil && ctx.Err() == nil {
			req.Logger.Warn("dependency scan failed", "err", derr)
		} else {
			findings = append(findings, depFindings...)
		}
	}

	if req.Config.SaveSnapshot && len(req.Targets) > 0 {
		updated, saved, err := buildAndSaveSnapshot(req.Config, req.Targets[0], collected.Assets, collected.Frameworks, findings, "dev")
		if err != nil {
			return nil, fmt.Errorf("save snapshot: %w", err)
		}
		findings = updated
		req.Logger.Info("snapshot saved", "id", saved.ID, "target", saved.Target, "store_secrets", req.Config.StoreSecrets)
	} else if len(req.Targets) > 0 {
		// Enrich live findings with first_seen only if a store directory already exists.
		checkDir := req.Config.StoreDir
		if checkDir == "" {
			checkDir = store.DefaultDir()
		}
		if fi, statErr := os.Stat(checkDir); statErr == nil && fi.IsDir() {
			if st, err := store.Open(checkDir); err == nil {
				if prev, lerr := st.Latest(req.Targets[0]); lerr == nil && prev != nil {
					applyFirstSeenFromPrev(findings, prev)
				}
			}
		}
	}
	return findings, nil
}

// Options configures CLI execution without relying on package globals.
type Options struct {
	BuildInfo   BuildInfo
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	ConfigPaths []string
	LookupEnv   func(string) (string, bool)
	Scanner     Scanner
	Analyzer    Analyzer
}

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func usageErr(err error) error {
	return &exitError{code: ExitUsage, err: err}
}

func runtimeErr(err error) error {
	return &exitError{code: ExitError, err: err}
}

// Execute builds the cobra command tree, runs args, and returns an exit code.
func Execute(ctx context.Context, args []string, opts Options) int {
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.BuildInfo.Version == "" {
		opts.BuildInfo.Version = "dev"
	}
	if opts.BuildInfo.Commit == "" {
		opts.BuildInfo.Commit = "none"
	}
	if opts.BuildInfo.Date == "" {
		opts.BuildInfo.Date = "unknown"
	}
	if opts.Scanner == nil {
		opts.Scanner = collectScanner{analyzer: opts.Analyzer}
	}

	root := NewRootCommand(opts)
	root.SetArgs(args)
	root.SetIn(opts.Stdin)
	root.SetOut(opts.Stdout)
	root.SetErr(opts.Stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}

	var ee *exitError
	if errors.As(err, &ee) {
		if ee.err != nil {
			_, _ = fmt.Fprintf(opts.Stderr, "jsmine: %v\n", ee.err)
		}
		return ee.code
	}

	// Cobra flag/argument errors are usage errors.
	_, _ = fmt.Fprintf(opts.Stderr, "jsmine: %v\n", err)
	return ExitUsage
}

// NewRootCommand constructs the root cobra command and all subcommands.
func NewRootCommand(opts Options) *cobra.Command {
	root := &cobra.Command{
		Use:   "jsmine",
		Short: "Static JavaScript attack-surface miner",
		Long: "jsmine mines JavaScript files for attack surface (endpoints, secrets, params, hidden features, DOM sinks) using static analysis only.\n\n" +
			authorizedUseNotice + "\n\n" +
			"Results are written to stdout; logs, progress, and warnings go to stderr.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return usageErr(errors.New("a subcommand is required (try 'jsmine --help')"))
		},
	}

	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return usageErr(err)
	})

	root.AddCommand(
		newScanCommand(opts),
		newWatchCommand(opts),
		newDiffCommand(opts),
		newHistoryCommand(opts),
		newSnapshotsCommand(opts),
		newVersionCommand(opts),
		newRulesCommand(opts),
		newCompletionCommand(opts),
	)

	return root
}

type scanFlags struct {
	urls              []string
	listPath          string
	scopeFile         string
	includeHosts      []string
	concurrency       int
	rate              float64
	timeout           time.Duration
	retries           int
	headers           []string
	cookie            string
	userAgent         string
	proxy             string
	insecure          bool
	depth             int
	probe             bool
	includeThirdParty bool
	probeMaps         bool
	mapsDir           string
	wayback           bool
	waybackLimit      int
	osvOnline         bool
	rulesDirs         []string
	saveDir           string
	saveSnapshot      bool
	storeDir          string
	storeSecrets      bool
	exportFormat      string
	exportFile        string
	wordlistFile      string
	outputPath        string
	format            string
	only              []string
	severities        []string
	minConfidence     int
	noRedact          bool
	quiet             bool
	verbose           bool
	noColor           bool
	tuiMode           bool
	failOn            string
}

func newScanCommand(opts Options) *cobra.Command {
	var sf scanFlags

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan target URLs for JavaScript attack surface",
		Long: "Collect and statically analyze JavaScript assets from in-scope targets.\n\n" +
			authorizedUseNotice + "\n\n" +
			"Note: Static detectors (endpoints, secrets, sinks) land in later phases.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runScan(cmd, opts, &sf)
		},
	}

	f := cmd.Flags()
	f.StringArrayVarP(&sf.urls, "url", "u", nil, "Target URL to scan (repeatable)")
	f.StringVarP(&sf.listPath, "list", "l", "", "File containing target URLs, one per line ('-' for stdin)")
	f.StringVar(&sf.scopeFile, "scope-file", "", "Path to scope rules file")
	f.StringArrayVar(&sf.includeHosts, "include-host", nil, "Additional host or scope rule to allow (repeatable)")
	f.IntVarP(&sf.concurrency, "concurrency", "c", config.DefaultConcurrency, "Maximum concurrent workers")
	f.Float64Var(&sf.rate, "rate", config.DefaultRate, "Maximum requests per second")
	f.DurationVar(&sf.timeout, "timeout", config.DefaultTimeout, "Per-request timeout")
	f.IntVar(&sf.retries, "retries", config.DefaultRetries, "Maximum retries for transient errors")
	f.StringArrayVarP(&sf.headers, "header", "H", nil, "Custom HTTP header 'Name: Value' (repeatable)")
	f.StringVar(&sf.cookie, "cookie", "", "Cookie header value to include on requests")
	f.StringVar(&sf.userAgent, "user-agent", "", "Custom HTTP User-Agent")
	f.StringVar(&sf.proxy, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL (e.g. http://127.0.0.1:8080)")
	f.BoolVar(&sf.insecure, "insecure", false, "Skip TLS certificate verification")
	f.IntVar(&sf.depth, "depth", config.DefaultDepth, "Max recursion depth for JS-to-JS reference discovery")
	f.BoolVar(&sf.probe, "probe", false, "Probe common JS and manifest paths on target origins")
	f.BoolVar(&sf.includeThirdParty, "include-third-party", false, "Include known third-party/vendor JS libraries")
	f.BoolVar(&sf.probeMaps, "probe-maps", config.DefaultProbeMaps, "Probe .map suffix on first-party JS files for exposed source maps")
	f.StringVar(&sf.mapsDir, "maps-dir", "", "Output directory for recovered source map trees (default ./jsmine-out/<host>/sources/)")
	f.BoolVar(&sf.wayback, "wayback", false, "Query Wayback CDX API for historical JS (explicit web.archive.org opt-in)")
	f.IntVar(&sf.waybackLimit, "wayback-limit", config.DefaultWaybackLimit, "Maximum historical JS snapshots to fetch from Wayback")
	f.BoolVar(&sf.osvOnline, "osv-online", false, "Query api.osv.dev for fresher dependency advisories (opt-in)")
	f.StringArrayVar(&sf.rulesDirs, "rules", nil, "Additional YAML rules directory or file (repeatable)")
	f.StringVar(&sf.saveDir, "save-dir", "", "Save collected JS assets to this directory using safe filenames")
	f.BoolVar(&sf.saveSnapshot, "save", false, "Save scan snapshot locally for history and diffing")
	f.StringVar(&sf.storeDir, "store-dir", "", "Snapshot store directory (default: $XDG_DATA_HOME/jsmine)")
	f.BoolVar(&sf.storeSecrets, "store-secrets", false, "Persist plaintext secret values in snapshots (default stores SHA-256 hashes only)")
	f.StringVarP(&sf.outputPath, "output", "o", "", "Write results to file instead of stdout")
	f.StringVar(&sf.exportFormat, "export", "", "Export testing assets: openapi|postman|burp|ffuf|curl")
	f.StringVar(&sf.exportFile, "export-file", "", "Write --export output to file (defaults to stdout)")
	f.StringVar(&sf.wordlistFile, "wordlist", "", "Write frequency-sorted parameter wordlist to file ('-' for stdout)")
	f.StringVarP(&sf.format, "format", "f", config.DefaultFormat, "Output format: text|json|jsonl|md|sarif")
	f.StringSliceVar(&sf.only, "only", nil, "Limit output to finding types (e.g. endpoints,secrets,sourcemaps)")
	f.StringSliceVar(&sf.severities, "severity", nil, "Limit output to severities (comma-separated: info,low,medium,high,critical)")
	f.IntVar(&sf.minConfidence, "min-confidence", config.DefaultMinConfidence, "Minimum finding confidence (0-100)")
	f.BoolVar(&sf.noRedact, "no-redact", false, "Print full secret values instead of redacting them")
	f.BoolVarP(&sf.quiet, "quiet", "q", false, "Suppress info and warning logs on stderr")
	f.BoolVarP(&sf.verbose, "verbose", "v", false, "Enable debug logging on stderr")
	f.BoolVar(&sf.noColor, "no-color", false, "Disable ANSI color output")
	f.BoolVar(&sf.tuiMode, "tui", false, "Launch interactive terminal UI (degrades to normal output when not a TTY)")
	f.StringVar(&sf.failOn, "fail-on", "", "Exit with code 3 if findings meet or exceed severity (info|low|medium|high|critical)")

	return cmd
}

func runScan(cmd *cobra.Command, opts Options, sf *scanFlags) error {
	overrides := buildOverrides(cmd, sf)
	defaultUA := fmt.Sprintf("jsmine/%s (+https://github.com/jagath-sajjan/jsmine)", opts.BuildInfo.Version)

	cfg, err := config.Load(config.LoadOptions{
		ConfigPaths:      opts.ConfigPaths,
		LookupEnv:        opts.LookupEnv,
		Flags:            overrides,
		DefaultUserAgent: defaultUA,
	})
	if err != nil {
		return usageErr(fmt.Errorf("configuration error: %w", err))
	}

	logger := NewLogger(opts.Stderr, cfg.Quiet, cfg.Verbose)

	targets, err := collectTargets(sf.urls, sf.listPath, opts.Stdin, cfg.Limits.MaxTargets)
	if err != nil {
		return usageErr(err)
	}
	if len(targets) == 0 {
		return usageErr(errors.New("no targets provided (use -u, -l, or pipe URLs via stdin)"))
	}

	gate, err := scope.BuildGate(targets, cfg.IncludeHosts, cfg.ScopeFile)
	if err != nil {
		return usageErr(err)
	}
	allowCount, denyCount := gate.RuleCount()
	logger.Debug("scope gate initialized", "allow_rules", allowCount, "deny_rules", denyCount)

	if sf.tuiMode && output.IsTerminal(opts.Stdin) && output.IsTerminal(opts.Stdout) {
		var (
			scanFindings []output.Finding
			scanErr      error
		)
		err := tui.Run(cmd.Context(), opts.Stdin, opts.Stdout, tui.Options{
			Mode:      "SCAN",
			Target:    strings.Join(targets, ", "),
			NoRedact:  cfg.NoRedact,
			NoColor:   cfg.NoColor,
			LookupEnv: opts.LookupEnv,
		}, func(ctx context.Context, send func(tea.Msg)) {
			send(tui.ProgressMsg("scanning targets..."))
			scanFindings, scanErr = opts.Scanner.Scan(ctx, ScanRequest{
				Targets: targets,
				Config:  cfg,
				Scope:   gate,
				Logger:  logger,
			})
			if scanErr != nil {
				send(tui.ScanDoneMsg{Err: scanErr})
				return
			}
			send(tui.FindingsMsg(applyOutputFilters(scanFindings, cfg)))
			send(tui.ScanDoneMsg{})
		})
		if !errors.Is(err, tui.ErrNotTTY) {
			if err != nil {
				return runtimeErr(err)
			}
			if scanErr != nil {
				return runtimeErr(scanErr)
			}
			return nil
		}
	} else if sf.tuiMode {
		logger.Debug("--tui requested on non-TTY; falling back to standard output")
	}

	findings, err := opts.Scanner.Scan(cmd.Context(), ScanRequest{
		Targets: targets,
		Config:  cfg,
		Scope:   gate,
		Logger:  logger,
	})
	if err != nil {
		return runtimeErr(fmt.Errorf("scan failed: %w", err))
	}

	filtered := output.FilterByConfidence(findings, cfg.MinConfidence)
	if len(cfg.Only) > 0 {
		canonicalTypes := make([]string, 0, len(cfg.Only))
		for _, raw := range cfg.Only {
			t, ok := output.NormalizeTypeAlias(raw)
			if !ok {
				return usageErr(fmt.Errorf("invalid --only type %q", raw))
			}
			canonicalTypes = append(canonicalTypes, t)
		}
		filtered = output.FilterByTypes(filtered, canonicalTypes)
	}
	if len(cfg.Severities) > 0 {
		filtered = output.FilterBySeverities(filtered, cfg.Severities)
	}

	var outWriter io.Writer = opts.Stdout
	var outFile *os.File
	color := output.ShouldColor(opts.Stdout, cfg.NoColor, opts.LookupEnv)
	if cfg.Output != "" {
		f, err := os.Create(cfg.Output)
		if err != nil {
			return runtimeErr(fmt.Errorf("open output file %q: %w", cfg.Output, err))
		}
		outFile = f
		outWriter = f
		color = false
		defer func() {
			if closeErr := outFile.Close(); closeErr != nil {
				logger.Error("failed to close output file", "path", cfg.Output, "err", closeErr)
			}
		}()
	}

	wroteStdout := false
	if sf.exportFormat != "" || sf.wordlistFile != "" {
		inv := params.BuildInventory(filtered)
		baseOrigin := originOf(targets[0])

		if sf.wordlistFile != "" {
			if sf.wordlistFile == "-" {
				if err := params.WriteWordlist(opts.Stdout, inv); err != nil {
					return runtimeErr(err)
				}
				wroteStdout = true
			} else {
				wf, err := os.OpenFile(sf.wordlistFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
				if err != nil {
					return runtimeErr(fmt.Errorf("open wordlist file %q: %w", sf.wordlistFile, err))
				}
				werr := params.WriteWordlist(wf, inv)
				cerr := wf.Close()
				if werr != nil {
					return runtimeErr(werr)
				}
				if cerr != nil {
					return runtimeErr(cerr)
				}
				logger.Info("parameter wordlist written", "path", sf.wordlistFile, "count", len(inv.Wordlist))
			}
		}

		if sf.exportFormat != "" {
			if sf.exportFile != "" && sf.exportFile != "-" {
				ef, err := os.OpenFile(sf.exportFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
				if err != nil {
					return runtimeErr(fmt.Errorf("open export file %q: %w", sf.exportFile, err))
				}
				eerr := params.Export(ef, inv, sf.exportFormat, baseOrigin)
				cerr := ef.Close()
				if eerr != nil {
					return usageErr(eerr)
				}
				if cerr != nil {
					return runtimeErr(cerr)
				}
				logger.Info("export written", "format", sf.exportFormat, "path", sf.exportFile)
			} else {
				if err := params.Export(opts.Stdout, inv, sf.exportFormat, baseOrigin); err != nil {
					return usageErr(err)
				}
				wroteStdout = true
			}
		}
	}

	if !wroteStdout {
		if err := output.Write(outWriter, filtered, output.Options{
			Format:   cfg.Format,
			NoRedact: cfg.NoRedact,
			Color:    color,
			Version:  opts.BuildInfo.Version,
		}); err != nil {
			return runtimeErr(err)
		}
	}

	if cfg.FailOn != "" && output.HasSeverityAtOrAbove(filtered, cfg.FailOn) {
		return &exitError{
			code: ExitFindings,
			err:  fmt.Errorf("findings present at or above severity %q", cfg.FailOn),
		}
	}
	return nil
}

func applyOutputFilters(findings []output.Finding, cfg config.Config) []output.Finding {
	filtered := output.FilterByConfidence(findings, cfg.MinConfidence)
	if len(cfg.Only) > 0 {
		types := make([]string, 0, len(cfg.Only))
		for _, raw := range cfg.Only {
			if t, ok := output.NormalizeTypeAlias(raw); ok {
				types = append(types, t)
			}
		}
		filtered = output.FilterByTypes(filtered, types)
	}
	if len(cfg.Severities) > 0 {
		filtered = output.FilterBySeverities(filtered, cfg.Severities)
	}
	return filtered
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func buildOverrides(cmd *cobra.Command, sf *scanFlags) config.Overrides {
	flags := cmd.Flags()
	var ov config.Overrides
	if flags.Changed("concurrency") {
		v := sf.concurrency
		ov.Concurrency = &v
	}
	if flags.Changed("rate") {
		v := sf.rate
		ov.Rate = &v
	}
	if flags.Changed("timeout") {
		v := sf.timeout
		ov.Timeout = &v
	}
	if flags.Changed("retries") {
		v := sf.retries
		ov.Retries = &v
	}
	if flags.Changed("header") {
		ov.Headers = sf.headers
		ov.HasHeaders = true
	}
	if flags.Changed("cookie") {
		v := sf.cookie
		ov.Cookie = &v
	}
	if flags.Changed("user-agent") {
		v := sf.userAgent
		ov.UserAgent = &v
	}
	if flags.Changed("proxy") {
		v := sf.proxy
		ov.Proxy = &v
	}
	if flags.Changed("insecure") {
		v := sf.insecure
		ov.Insecure = &v
	}
	if flags.Changed("depth") {
		v := sf.depth
		ov.Depth = &v
	}
	if flags.Changed("probe") {
		v := sf.probe
		ov.Probe = &v
	}
	if flags.Changed("include-third-party") {
		v := sf.includeThirdParty
		ov.IncludeThirdParty = &v
	}
	if flags.Changed("probe-maps") {
		v := sf.probeMaps
		ov.ProbeMaps = &v
	}
	if flags.Changed("maps-dir") {
		v := sf.mapsDir
		ov.MapsDir = &v
	}
	if flags.Changed("wayback") {
		v := sf.wayback
		ov.Wayback = &v
	}
	if flags.Changed("wayback-limit") {
		v := sf.waybackLimit
		ov.WaybackLimit = &v
	}
	if flags.Changed("osv-online") {
		v := sf.osvOnline
		ov.OSVOnline = &v
	}
	if flags.Changed("rules") {
		ov.RulesDirs = sf.rulesDirs
		ov.HasRulesDirs = true
	}
	if flags.Changed("save-dir") {
		v := sf.saveDir
		ov.SaveDir = &v
	}
	if flags.Changed("save") {
		v := sf.saveSnapshot
		ov.SaveSnapshot = &v
	}
	if flags.Changed("store-dir") {
		v := sf.storeDir
		ov.StoreDir = &v
	}
	if flags.Changed("store-secrets") {
		v := sf.storeSecrets
		ov.StoreSecrets = &v
	}
	if flags.Changed("scope-file") {
		v := sf.scopeFile
		ov.ScopeFile = &v
	}
	if flags.Changed("include-host") {
		ov.IncludeHosts = sf.includeHosts
		ov.HasInclude = true
	}
	if flags.Changed("output") {
		v := sf.outputPath
		ov.Output = &v
	}
	if flags.Changed("format") {
		v := sf.format
		ov.Format = &v
	}
	if flags.Changed("only") {
		ov.Only = sf.only
		ov.HasOnly = true
	}
	if flags.Changed("severity") {
		ov.Severities = sf.severities
		ov.HasSeverities = true
	}
	if flags.Changed("min-confidence") {
		v := sf.minConfidence
		ov.MinConfidence = &v
	}
	if flags.Changed("no-redact") {
		v := sf.noRedact
		ov.NoRedact = &v
	}
	if flags.Changed("quiet") {
		v := sf.quiet
		ov.Quiet = &v
	}
	if flags.Changed("verbose") {
		v := sf.verbose
		ov.Verbose = &v
	}
	if flags.Changed("no-color") {
		v := sf.noColor
		ov.NoColor = &v
	}
	if flags.Changed("fail-on") {
		v := sf.failOn
		ov.FailOn = &v
	}
	return ov
}

func collectTargets(urls []string, listPath string, stdin io.Reader, maxTargets int) ([]string, error) {
	seen := make(map[string]struct{}, len(urls))
	var targets []string
	add := func(raw string) error {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			return nil
		}
		if _, exists := seen[t]; exists {
			return nil
		}
		if len(targets) >= maxTargets {
			return fmt.Errorf("target count exceeds limit of %d", maxTargets)
		}
		seen[t] = struct{}{}
		targets = append(targets, t)
		return nil
	}

	for _, u := range urls {
		if err := add(u); err != nil {
			return nil, err
		}
	}

	switch {
	case listPath == "-":
		if err := readTargets(stdin, add); err != nil {
			return nil, fmt.Errorf("read targets from stdin: %w", err)
		}
	case listPath != "":
		f, err := os.Open(listPath)
		if err != nil {
			return nil, fmt.Errorf("open target list %q: %w", listPath, err)
		}
		defer f.Close()
		if err := readTargets(f, add); err != nil {
			return nil, fmt.Errorf("read target list %q: %w", listPath, err)
		}
	case len(urls) == 0 && !output.IsTerminal(stdin):
		if err := readTargets(stdin, add); err != nil {
			return nil, fmt.Errorf("read targets from stdin: %w", err)
		}
	}

	return targets, nil
}

func readTargets(r io.Reader, add func(string) error) error {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if err := add(scanner.Text()); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan target lines: %w", err)
	}
	return nil
}

func newVersionCommand(opts Options) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build version information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(opts.Stdout, "jsmine %s (commit: %s, built: %s)\n",
				opts.BuildInfo.Version, opts.BuildInfo.Commit, opts.BuildInfo.Date)
			if err != nil {
				return runtimeErr(fmt.Errorf("write version: %w", err))
			}
			return nil
		},
	}
}

func newRulesCommand(opts Options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List, validate, and test YAML detection rules",
		RunE: func(_ *cobra.Command, _ []string) error {
			return usageErr(errors.New("rules subcommand requires one of: list, validate, test"))
		},
	}

	var listDirs []string
	var listFormat string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List loaded built-in and custom rules",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			list, err := rules.LoadAll(listDirs)
			if err != nil {
				return runtimeErr(err)
			}
			switch strings.ToLower(strings.TrimSpace(listFormat)) {
			case "json":
				enc := json.NewEncoder(opts.Stdout)
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(list); err != nil {
					return runtimeErr(err)
				}
			case "", "text":
				for _, r := range list {
					if _, err := fmt.Fprintf(opts.Stdout, "%-28s %-8s %-8s conf=%-3d %s\n", r.ID, r.Type, r.Severity, r.Confidence, r.Name); err != nil {
						return runtimeErr(err)
					}
				}
			default:
				return usageErr(fmt.Errorf("invalid format %q (use text or json)", listFormat))
			}
			return nil
		},
	}
	listCmd.Flags().StringArrayVar(&listDirs, "rules", nil, "Additional YAML rules directory or file (repeatable)")
	listCmd.Flags().StringVarP(&listFormat, "format", "f", "text", "Output format: text|json")

	validateCmd := &cobra.Command{
		Use:   "validate <path>",
		Short: "Strictly validate a YAML rule file or directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			list, err := rules.LoadPath(args[0])
			if err != nil {
				return usageErr(err)
			}
			if _, err := fmt.Fprintf(opts.Stdout, "ok: %d valid rule(s) in %s\n", len(list), args[0]); err != nil {
				return runtimeErr(err)
			}
			return nil
		},
	}

	var testDirs []string
	var testNoRedact bool
	testCmd := &cobra.Command{
		Use:   "test <rule-id-or-file> <sample-or-file>",
		Short: "Test a rule against a literal sample string or file",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			ruleArg, sampleArg := args[0], args[1]
			var targetRule rules.Rule
			if info, err := os.Stat(ruleArg); err == nil && !info.IsDir() {
				loaded, lerr := rules.LoadFile(ruleArg)
				if lerr != nil {
					return usageErr(lerr)
				}
				targetRule = loaded[0]
			} else {
				all, lerr := rules.LoadAll(testDirs)
				if lerr != nil {
					return runtimeErr(lerr)
				}
				found, ferr := rules.FindByID(all, ruleArg)
				if ferr != nil {
					return usageErr(ferr)
				}
				targetRule = found
			}

			sample := sampleArg
			sourceName := "sample"
			if info, err := os.Stat(sampleArg); err == nil && !info.IsDir() {
				data, rerr := os.ReadFile(sampleArg)
				if rerr != nil {
					return runtimeErr(fmt.Errorf("read sample %q: %w", sampleArg, rerr))
				}
				sample = string(data)
				sourceName = sampleArg
			}

			matches := secrets.ScanSample(targetRule, sourceName, sample)
			if len(matches) == 0 {
				if _, err := fmt.Fprintf(opts.Stdout, "no matches for rule %q\n", targetRule.ID); err != nil {
					return runtimeErr(err)
				}
				return nil
			}
			for _, m := range matches {
				display := m.Value
				if !testNoRedact && targetRule.Type == rules.TypeSecret {
					display = output.Redact(display)
				}
				if _, err := fmt.Fprintf(opts.Stdout, "MATCH %s [%s] conf=%d entropy=%.2f value=%q line=%d:%d\n",
					m.RuleID, strings.ToUpper(m.Severity), m.Confidence, m.Entropy, display, m.Line, m.Column); err != nil {
					return runtimeErr(err)
				}
			}
			return nil
		},
	}
	testCmd.Flags().StringArrayVar(&testDirs, "rules", nil, "Additional YAML rules directory or file (repeatable)")
	testCmd.Flags().BoolVar(&testNoRedact, "no-redact", false, "Print full matched secret values")

	cmd.AddCommand(listCmd, validateCmd, testCmd)
	return cmd
}

func newCompletionCommand(opts Options) *cobra.Command {
	cmd := &cobra.Command{
		Use:       "completion [bash|zsh|fish|powershell]",
		Short:     "Generate shell completion script",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		RunE: func(cmd *cobra.Command, args []string) error {
			root := cmd.Root()
			var err error
			switch args[0] {
			case "bash":
				err = root.GenBashCompletion(opts.Stdout)
			case "zsh":
				err = root.GenZshCompletion(opts.Stdout)
			case "fish":
				err = root.GenFishCompletion(opts.Stdout, true)
			case "powershell":
				err = root.GenPowerShellCompletionWithDesc(opts.Stdout)
			default:
				return usageErr(fmt.Errorf("unsupported shell %q (choose bash, zsh, fish, or powershell)", args[0]))
			}
			if err != nil {
				return runtimeErr(fmt.Errorf("generate completion: %w", err))
			}
			return nil
		},
	}
	return cmd
}
