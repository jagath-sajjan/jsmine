package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jagath-sajjan/jsmine/internal/limits"
)

// Default settings applied when no flag, environment variable, or config file
// overrides them.
const (
	DefaultConcurrency   = 10
	DefaultRate          = 10.0
	DefaultTimeout       = 15 * time.Second
	DefaultRetries       = 2
	DefaultDepth         = 2
	DefaultProbeMaps     = true
	DefaultWaybackLimit  = 50
	DefaultUserAgent     = "jsmine (+https://github.com/jagath-sajjan/jsmine)"
	DefaultFormat        = "text"
	DefaultMinConfidence = 0
)

// Config holds effective runtime configuration for jsmine.
type Config struct {
	Concurrency       int           `yaml:"concurrency"`
	Rate              float64       `yaml:"rate"`
	Timeout           time.Duration `yaml:"timeout"`
	Retries           int           `yaml:"retries"`
	Headers           []string      `yaml:"headers"`
	Cookie            string        `yaml:"cookie"`
	UserAgent         string        `yaml:"user_agent"`
	Proxy             string        `yaml:"proxy"`
	Insecure          bool          `yaml:"insecure"`
	Depth             int           `yaml:"depth"`
	Probe             bool          `yaml:"probe"`
	IncludeThirdParty bool          `yaml:"include_third_party"`
	ProbeMaps         bool          `yaml:"probe_maps"`
	MapsDir           string        `yaml:"maps_dir"`
	Wayback           bool          `yaml:"wayback"`
	WaybackLimit      int           `yaml:"wayback_limit"`
	OSVOnline         bool          `yaml:"osv_online"`
	RulesDirs         []string      `yaml:"rules_dirs"`
	SaveDir           string        `yaml:"save_dir"`
	SaveSnapshot      bool          `yaml:"save"`
	StoreDir          string        `yaml:"store_dir"`
	StoreSecrets      bool          `yaml:"store_secrets"`
	DiscordWebhook    string        `yaml:"discord_webhook"`
	SlackWebhook      string        `yaml:"slack_webhook"`
	GenericWebhook    string        `yaml:"webhook"`
	TelegramToken     string        `yaml:"telegram_token"`
	TelegramChatID    string        `yaml:"telegram_chat_id"`
	ScopeFile         string        `yaml:"scope_file"`
	IncludeHosts      []string      `yaml:"include_hosts"`
	Output            string        `yaml:"output"`
	Format            string        `yaml:"format"`
	Only              []string      `yaml:"only"`
	Severities        []string      `yaml:"severities"`
	MinConfidence     int           `yaml:"min_confidence"`
	NoRedact          bool          `yaml:"no_redact"`
	Quiet             bool          `yaml:"quiet"`
	Verbose           bool          `yaml:"verbose"`
	NoColor           bool          `yaml:"no_color"`
	FailOn            string        `yaml:"fail_on"`
	Limits            limits.Limits `yaml:"limits"`
}

// Overrides carries explicit CLI flag values. Only fields whose pointer is
// non-nil (or slice is non-nil) replace lower-precedence values.
type Overrides struct {
	Concurrency       *int
	Rate              *float64
	Timeout           *time.Duration
	Retries           *int
	Headers           []string
	HasHeaders        bool
	Cookie            *string
	UserAgent         *string
	Proxy             *string
	Insecure          *bool
	Depth             *int
	Probe             *bool
	IncludeThirdParty *bool
	ProbeMaps         *bool
	MapsDir           *string
	Wayback           *bool
	WaybackLimit      *int
	OSVOnline         *bool
	RulesDirs         []string
	HasRulesDirs      bool
	SaveDir           *string
	SaveSnapshot      *bool
	StoreDir          *string
	StoreSecrets      *bool
	DiscordHook       *string
	SlackHook         *string
	GenericHook       *string
	TelegramTok       *string
	TelegramChat      *string
	ScopeFile         *string
	IncludeHosts      []string
	HasInclude        bool
	Output            *string
	Format            *string
	Only              []string
	HasOnly           bool
	Severities        []string
	HasSeverities     bool
	MinConfidence     *int
	NoRedact          *bool
	Quiet             *bool
	Verbose           *bool
	NoColor           *bool
	FailOn            *string
}

// LoadOptions controls where config files and environment variables are read.
type LoadOptions struct {
	// ConfigPaths overrides the default discovery paths when non-empty.
	// Earlier entries have lower precedence than later entries.
	ConfigPaths []string
	// LookupEnv defaults to os.LookupEnv when nil.
	LookupEnv func(string) (string, bool)
	// FlagOverrides are applied last (highest precedence).
	Flags Overrides
	// DefaultUserAgent overrides DefaultUserAgent when non-empty.
	DefaultUserAgent string
}

type fileConfig struct {
	Concurrency       *int      `yaml:"concurrency"`
	Rate              *float64  `yaml:"rate"`
	Timeout           *duration `yaml:"timeout"`
	Retries           *int      `yaml:"retries"`
	Headers           *[]string `yaml:"headers"`
	Cookie            *string   `yaml:"cookie"`
	UserAgent         *string   `yaml:"user_agent"`
	Proxy             *string   `yaml:"proxy"`
	Insecure          *bool     `yaml:"insecure"`
	Depth             *int      `yaml:"depth"`
	Probe             *bool     `yaml:"probe"`
	IncludeThirdParty *bool     `yaml:"include_third_party"`
	ProbeMaps         *bool     `yaml:"probe_maps"`
	MapsDir           *string   `yaml:"maps_dir"`
	Wayback           *bool     `yaml:"wayback"`
	WaybackLimit      *int      `yaml:"wayback_limit"`
	OSVOnline         *bool     `yaml:"osv_online"`
	RulesDirs         *[]string `yaml:"rules_dirs"`
	SaveDir           *string   `yaml:"save_dir"`
	SaveSnapshot      *bool     `yaml:"save"`
	StoreDir          *string   `yaml:"store_dir"`
	StoreSecrets      *bool     `yaml:"store_secrets"`
	DiscordWebhook    *string   `yaml:"discord_webhook"`
	SlackWebhook      *string   `yaml:"slack_webhook"`
	GenericWebhook    *string   `yaml:"webhook"`
	TelegramToken     *string   `yaml:"telegram_token"`
	TelegramChatID    *string   `yaml:"telegram_chat_id"`
	ScopeFile         *string   `yaml:"scope_file"`
	IncludeHosts      *[]string `yaml:"include_hosts"`
	Output            *string   `yaml:"output"`
	Format            *string   `yaml:"format"`
	Only              *[]string `yaml:"only"`
	Severities        *[]string `yaml:"severities"`
	MinConfidence     *int      `yaml:"min_confidence"`
	NoRedact          *bool     `yaml:"no_redact"`
	Quiet             *bool     `yaml:"quiet"`
	Verbose           *bool     `yaml:"verbose"`
	NoColor           *bool     `yaml:"no_color"`
	FailOn            *string   `yaml:"fail_on"`
	Limits            *struct {
		MaxResponseBytes     *int64    `yaml:"max_response_bytes"`
		MaxDecompressedBytes *int64    `yaml:"max_decompressed_bytes"`
		MaxDecompressedRatio *int      `yaml:"max_decompressed_ratio"`
		MaxSourceMapBytes    *int64    `yaml:"max_source_map_bytes"`
		MaxSourceMapFiles    *int      `yaml:"max_source_map_files"`
		ParseTimeout         *duration `yaml:"parse_timeout"`
		MaxASTDepth          *int      `yaml:"max_ast_depth"`
		MaxConcurrency       *int      `yaml:"max_concurrency"`
		MaxRedirects         *int      `yaml:"max_redirects"`
		MaxTargets           *int      `yaml:"max_targets"`
		MaxSnippetBytes      *int      `yaml:"max_snippet_bytes"`
	} `yaml:"limits"`
}

type duration time.Duration

func (d *duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string (e.g. \"15s\"): %w", err)
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = duration(parsed)
	return nil
}

// Default returns a Config initialized with safe defaults.
func Default() Config {
	return Config{
		Concurrency:   DefaultConcurrency,
		Rate:          DefaultRate,
		Timeout:       DefaultTimeout,
		Retries:       DefaultRetries,
		Depth:         DefaultDepth,
		ProbeMaps:     DefaultProbeMaps,
		WaybackLimit:  DefaultWaybackLimit,
		UserAgent:     DefaultUserAgent,
		Format:        DefaultFormat,
		MinConfidence: DefaultMinConfidence,
		Limits:        limits.Default(),
	}
}

// DefaultPaths returns the standard optional config file locations ordered
// from lowest to highest precedence.
func DefaultPaths() []string {
	var paths []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".config", "jsmine", "config.yaml"))
	}
	paths = append(paths, "jsmine.yaml")
	return paths
}

// Load merges configuration using precedence:
// flags > environment (JSMINE_*) > local ./jsmine.yaml > ~/.config/jsmine/config.yaml > defaults.
// Missing config files are ignored so zero-config execution always works.
func Load(opts LoadOptions) (Config, error) {
	cfg := Default()
	if opts.DefaultUserAgent != "" {
		cfg.UserAgent = opts.DefaultUserAgent
	}

	paths := opts.ConfigPaths
	if len(paths) == 0 {
		paths = DefaultPaths()
	}
	for _, p := range paths {
		if err := applyFile(&cfg, p); err != nil {
			return Config{}, err
		}
	}

	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if err := applyEnv(&cfg, lookup); err != nil {
		return Config{}, err
	}

	applyFlags(&cfg, opts.Flags)

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyFile(cfg *Config, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read config %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var fc fileConfig
	if err := dec.Decode(&fc); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse config %q: %w", path, err)
	}

	if fc.Concurrency != nil {
		cfg.Concurrency = *fc.Concurrency
	}
	if fc.Rate != nil {
		cfg.Rate = *fc.Rate
	}
	if fc.Timeout != nil {
		cfg.Timeout = time.Duration(*fc.Timeout)
	}
	if fc.Retries != nil {
		cfg.Retries = *fc.Retries
	}
	if fc.Headers != nil {
		cfg.Headers = append([]string(nil), (*fc.Headers)...)
	}
	if fc.Cookie != nil {
		cfg.Cookie = *fc.Cookie
	}
	if fc.UserAgent != nil {
		cfg.UserAgent = *fc.UserAgent
	}
	if fc.Proxy != nil {
		cfg.Proxy = *fc.Proxy
	}
	if fc.Insecure != nil {
		cfg.Insecure = *fc.Insecure
	}
	if fc.Depth != nil {
		cfg.Depth = *fc.Depth
	}
	if fc.Probe != nil {
		cfg.Probe = *fc.Probe
	}
	if fc.IncludeThirdParty != nil {
		cfg.IncludeThirdParty = *fc.IncludeThirdParty
	}
	if fc.ProbeMaps != nil {
		cfg.ProbeMaps = *fc.ProbeMaps
	}
	if fc.MapsDir != nil {
		cfg.MapsDir = *fc.MapsDir
	}
	if fc.Wayback != nil {
		cfg.Wayback = *fc.Wayback
	}
	if fc.WaybackLimit != nil {
		cfg.WaybackLimit = *fc.WaybackLimit
	}
	if fc.OSVOnline != nil {
		cfg.OSVOnline = *fc.OSVOnline
	}
	if fc.RulesDirs != nil {
		cfg.RulesDirs = append([]string(nil), (*fc.RulesDirs)...)
	}
	if fc.SaveDir != nil {
		cfg.SaveDir = *fc.SaveDir
	}
	if fc.SaveSnapshot != nil {
		cfg.SaveSnapshot = *fc.SaveSnapshot
	}
	if fc.StoreDir != nil {
		cfg.StoreDir = *fc.StoreDir
	}
	if fc.StoreSecrets != nil {
		cfg.StoreSecrets = *fc.StoreSecrets
	}
	if fc.DiscordWebhook != nil {
		cfg.DiscordWebhook = *fc.DiscordWebhook
	}
	if fc.SlackWebhook != nil {
		cfg.SlackWebhook = *fc.SlackWebhook
	}
	if fc.GenericWebhook != nil {
		cfg.GenericWebhook = *fc.GenericWebhook
	}
	if fc.TelegramToken != nil {
		cfg.TelegramToken = *fc.TelegramToken
	}
	if fc.TelegramChatID != nil {
		cfg.TelegramChatID = *fc.TelegramChatID
	}
	if fc.ScopeFile != nil {
		cfg.ScopeFile = *fc.ScopeFile
	}
	if fc.IncludeHosts != nil {
		cfg.IncludeHosts = append([]string(nil), (*fc.IncludeHosts)...)
	}
	if fc.Output != nil {
		cfg.Output = *fc.Output
	}
	if fc.Format != nil {
		cfg.Format = *fc.Format
	}
	if fc.Only != nil {
		cfg.Only = append([]string(nil), (*fc.Only)...)
	}
	if fc.Severities != nil {
		cfg.Severities = append([]string(nil), (*fc.Severities)...)
	}
	if fc.MinConfidence != nil {
		cfg.MinConfidence = *fc.MinConfidence
	}
	if fc.NoRedact != nil {
		cfg.NoRedact = *fc.NoRedact
	}
	if fc.Quiet != nil {
		cfg.Quiet = *fc.Quiet
	}
	if fc.Verbose != nil {
		cfg.Verbose = *fc.Verbose
	}
	if fc.NoColor != nil {
		cfg.NoColor = *fc.NoColor
	}
	if fc.FailOn != nil {
		cfg.FailOn = *fc.FailOn
	}
	if fc.Limits != nil {
		if fc.Limits.MaxResponseBytes != nil {
			cfg.Limits.MaxResponseBytes = *fc.Limits.MaxResponseBytes
		}
		if fc.Limits.MaxDecompressedBytes != nil {
			cfg.Limits.MaxDecompressedBytes = *fc.Limits.MaxDecompressedBytes
		}
		if fc.Limits.MaxDecompressedRatio != nil {
			cfg.Limits.MaxDecompressedRatio = *fc.Limits.MaxDecompressedRatio
		}
		if fc.Limits.MaxSourceMapBytes != nil {
			cfg.Limits.MaxSourceMapBytes = *fc.Limits.MaxSourceMapBytes
		}
		if fc.Limits.MaxSourceMapFiles != nil {
			cfg.Limits.MaxSourceMapFiles = *fc.Limits.MaxSourceMapFiles
		}
		if fc.Limits.ParseTimeout != nil {
			cfg.Limits.ParseTimeout = time.Duration(*fc.Limits.ParseTimeout)
		}
		if fc.Limits.MaxASTDepth != nil {
			cfg.Limits.MaxASTDepth = *fc.Limits.MaxASTDepth
		}
		if fc.Limits.MaxConcurrency != nil {
			cfg.Limits.MaxConcurrency = *fc.Limits.MaxConcurrency
		}
		if fc.Limits.MaxRedirects != nil {
			cfg.Limits.MaxRedirects = *fc.Limits.MaxRedirects
		}
		if fc.Limits.MaxTargets != nil {
			cfg.Limits.MaxTargets = *fc.Limits.MaxTargets
		}
		if fc.Limits.MaxSnippetBytes != nil {
			cfg.Limits.MaxSnippetBytes = *fc.Limits.MaxSnippetBytes
		}
	}
	return nil
}

func applyEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup("JSMINE_CONCURRENCY"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_CONCURRENCY %q: %w", v, err)
		}
		cfg.Concurrency = n
	}
	if v, ok := lookup("JSMINE_RATE"); ok && v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_RATE %q: %w", v, err)
		}
		cfg.Rate = f
	}
	if v, ok := lookup("JSMINE_TIMEOUT"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_TIMEOUT %q: %w", v, err)
		}
		cfg.Timeout = d
	}
	if v, ok := lookup("JSMINE_RETRIES"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_RETRIES %q: %w", v, err)
		}
		cfg.Retries = n
	}
	if v, ok := lookup("JSMINE_HEADERS"); ok && strings.TrimSpace(v) != "" {
		cfg.Headers = splitTrimNonEmpty(v, "\n")
	}
	if v, ok := lookup("JSMINE_COOKIE"); ok {
		cfg.Cookie = v
	}
	if v, ok := lookup("JSMINE_USER_AGENT"); ok {
		cfg.UserAgent = v
	}
	if v, ok := lookup("JSMINE_PROXY"); ok {
		cfg.Proxy = v
	}
	if v, ok := lookup("JSMINE_INSECURE"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_INSECURE %q: %w", v, err)
		}
		cfg.Insecure = b
	}
	if v, ok := lookup("JSMINE_DEPTH"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_DEPTH %q: %w", v, err)
		}
		cfg.Depth = n
	}
	if v, ok := lookup("JSMINE_PROBE"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_PROBE %q: %w", v, err)
		}
		cfg.Probe = b
	}
	if v, ok := lookup("JSMINE_INCLUDE_THIRD_PARTY"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_INCLUDE_THIRD_PARTY %q: %w", v, err)
		}
		cfg.IncludeThirdParty = b
	}
	if v, ok := lookup("JSMINE_PROBE_MAPS"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_PROBE_MAPS %q: %w", v, err)
		}
		cfg.ProbeMaps = b
	}
	if v, ok := lookup("JSMINE_MAPS_DIR"); ok {
		cfg.MapsDir = v
	}
	if v, ok := lookup("JSMINE_WAYBACK"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_WAYBACK %q: %w", v, err)
		}
		cfg.Wayback = b
	}
	if v, ok := lookup("JSMINE_WAYBACK_LIMIT"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_WAYBACK_LIMIT %q: %w", v, err)
		}
		cfg.WaybackLimit = n
	}
	if v, ok := lookup("JSMINE_OSV_ONLINE"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_OSV_ONLINE %q: %w", v, err)
		}
		cfg.OSVOnline = b
	}
	if v, ok := lookup("JSMINE_RULES_DIRS"); ok && strings.TrimSpace(v) != "" {
		cfg.RulesDirs = splitTrimNonEmpty(v, ",")
	}
	if v, ok := lookup("JSMINE_SAVE_DIR"); ok {
		cfg.SaveDir = v
	}
	if v, ok := lookup("JSMINE_SAVE"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_SAVE %q: %w", v, err)
		}
		cfg.SaveSnapshot = b
	}
	if v, ok := lookup("JSMINE_STORE_DIR"); ok {
		cfg.StoreDir = v
	}
	if v, ok := lookup("JSMINE_STORE_SECRETS"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_STORE_SECRETS %q: %w", v, err)
		}
		cfg.StoreSecrets = b
	}
	if v, ok := lookup("JSMINE_DISCORD_WEBHOOK"); ok {
		cfg.DiscordWebhook = v
	}
	if v, ok := lookup("JSMINE_SLACK_WEBHOOK"); ok {
		cfg.SlackWebhook = v
	}
	if v, ok := lookup("JSMINE_WEBHOOK_URL"); ok {
		cfg.GenericWebhook = v
	}
	if v, ok := lookup("JSMINE_TELEGRAM_TOKEN"); ok {
		cfg.TelegramToken = v
	}
	if v, ok := lookup("JSMINE_TELEGRAM_CHAT_ID"); ok {
		cfg.TelegramChatID = v
	}
	if v, ok := lookup("JSMINE_SCOPE_FILE"); ok {
		cfg.ScopeFile = v
	}
	if v, ok := lookup("JSMINE_INCLUDE_HOSTS"); ok && strings.TrimSpace(v) != "" {
		cfg.IncludeHosts = splitTrimNonEmpty(v, ",")
	}
	if v, ok := lookup("JSMINE_OUTPUT"); ok {
		cfg.Output = v
	}
	if v, ok := lookup("JSMINE_FORMAT"); ok && v != "" {
		cfg.Format = v
	}
	if v, ok := lookup("JSMINE_ONLY"); ok && strings.TrimSpace(v) != "" {
		cfg.Only = splitTrimNonEmpty(v, ",")
	}
	if v, ok := lookup("JSMINE_SEVERITY"); ok && strings.TrimSpace(v) != "" {
		cfg.Severities = splitTrimNonEmpty(v, ",")
	}
	if v, ok := lookup("JSMINE_MIN_CONFIDENCE"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_MIN_CONFIDENCE %q: %w", v, err)
		}
		cfg.MinConfidence = n
	}
	if v, ok := lookup("JSMINE_NO_REDACT"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_NO_REDACT %q: %w", v, err)
		}
		cfg.NoRedact = b
	}
	if v, ok := lookup("JSMINE_QUIET"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_QUIET %q: %w", v, err)
		}
		cfg.Quiet = b
	}
	if v, ok := lookup("JSMINE_VERBOSE"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_VERBOSE %q: %w", v, err)
		}
		cfg.Verbose = b
	}
	if v, ok := lookup("JSMINE_NO_COLOR"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid JSMINE_NO_COLOR %q: %w", v, err)
		}
		cfg.NoColor = b
	}
	if v, ok := lookup("JSMINE_FAIL_ON"); ok {
		cfg.FailOn = v
	}
	return nil
}

func applyFlags(cfg *Config, f Overrides) {
	if f.Concurrency != nil {
		cfg.Concurrency = *f.Concurrency
	}
	if f.Rate != nil {
		cfg.Rate = *f.Rate
	}
	if f.Timeout != nil {
		cfg.Timeout = *f.Timeout
	}
	if f.Retries != nil {
		cfg.Retries = *f.Retries
	}
	if f.HasHeaders {
		cfg.Headers = append([]string(nil), f.Headers...)
	}
	if f.Cookie != nil {
		cfg.Cookie = *f.Cookie
	}
	if f.UserAgent != nil {
		cfg.UserAgent = *f.UserAgent
	}
	if f.Proxy != nil {
		cfg.Proxy = *f.Proxy
	}
	if f.Insecure != nil {
		cfg.Insecure = *f.Insecure
	}
	if f.Depth != nil {
		cfg.Depth = *f.Depth
	}
	if f.Probe != nil {
		cfg.Probe = *f.Probe
	}
	if f.IncludeThirdParty != nil {
		cfg.IncludeThirdParty = *f.IncludeThirdParty
	}
	if f.ProbeMaps != nil {
		cfg.ProbeMaps = *f.ProbeMaps
	}
	if f.MapsDir != nil {
		cfg.MapsDir = *f.MapsDir
	}
	if f.Wayback != nil {
		cfg.Wayback = *f.Wayback
	}
	if f.WaybackLimit != nil {
		cfg.WaybackLimit = *f.WaybackLimit
	}
	if f.OSVOnline != nil {
		cfg.OSVOnline = *f.OSVOnline
	}
	if f.HasRulesDirs {
		cfg.RulesDirs = append([]string(nil), f.RulesDirs...)
	}
	if f.SaveDir != nil {
		cfg.SaveDir = *f.SaveDir
	}
	if f.SaveSnapshot != nil {
		cfg.SaveSnapshot = *f.SaveSnapshot
	}
	if f.StoreDir != nil {
		cfg.StoreDir = *f.StoreDir
	}
	if f.StoreSecrets != nil {
		cfg.StoreSecrets = *f.StoreSecrets
	}
	if f.DiscordHook != nil {
		cfg.DiscordWebhook = *f.DiscordHook
	}
	if f.SlackHook != nil {
		cfg.SlackWebhook = *f.SlackHook
	}
	if f.GenericHook != nil {
		cfg.GenericWebhook = *f.GenericHook
	}
	if f.TelegramTok != nil {
		cfg.TelegramToken = *f.TelegramTok
	}
	if f.TelegramChat != nil {
		cfg.TelegramChatID = *f.TelegramChat
	}
	if f.ScopeFile != nil {
		cfg.ScopeFile = *f.ScopeFile
	}
	if f.HasInclude {
		cfg.IncludeHosts = append([]string(nil), f.IncludeHosts...)
	}
	if f.Output != nil {
		cfg.Output = *f.Output
	}
	if f.Format != nil {
		cfg.Format = *f.Format
	}
	if f.HasOnly {
		cfg.Only = append([]string(nil), f.Only...)
	}
	if f.HasSeverities {
		cfg.Severities = append([]string(nil), f.Severities...)
	}
	if f.MinConfidence != nil {
		cfg.MinConfidence = *f.MinConfidence
	}
	if f.NoRedact != nil {
		cfg.NoRedact = *f.NoRedact
	}
	if f.Quiet != nil {
		cfg.Quiet = *f.Quiet
	}
	if f.Verbose != nil {
		cfg.Verbose = *f.Verbose
	}
	if f.NoColor != nil {
		cfg.NoColor = *f.NoColor
	}
	if f.FailOn != nil {
		cfg.FailOn = *f.FailOn
	}
}

// Validate checks that all config fields have valid values and respect limits.
func (c *Config) Validate() error {
	if err := c.Limits.Validate(); err != nil {
		return err
	}
	if c.Concurrency < 1 || c.Concurrency > c.Limits.MaxConcurrency {
		return fmt.Errorf("concurrency must be between 1 and %d, got %d", c.Limits.MaxConcurrency, c.Concurrency)
	}
	if c.Rate <= 0 {
		return fmt.Errorf("rate must be positive, got %v", c.Rate)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout must be positive, got %s", c.Timeout)
	}
	if c.Retries < 0 {
		return fmt.Errorf("retries must be non-negative, got %d", c.Retries)
	}
	if c.Depth < 0 {
		return fmt.Errorf("depth must be non-negative, got %d", c.Depth)
	}
	if c.WaybackLimit < 1 {
		return fmt.Errorf("wayback_limit must be positive, got %d", c.WaybackLimit)
	}
	for _, h := range c.Headers {
		name, _, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return fmt.Errorf("invalid header %q: expected \"Name: Value\"", h)
		}
		if strings.ContainsAny(h, "\r\n") {
			return fmt.Errorf("invalid header %q: must not contain CR/LF", h)
		}
	}
	if strings.ContainsAny(c.Cookie, "\r\n") {
		return errors.New("cookie must not contain CR/LF")
	}
	if c.Proxy != "" {
		u, err := url.Parse(c.Proxy)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("invalid proxy URL %q", c.Proxy)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
		}
	}
	c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	switch c.Format {
	case "text", "json", "jsonl", "md", "sarif":
	default:
		return fmt.Errorf("invalid format %q: must be one of text, json, jsonl, md, sarif", c.Format)
	}
	for i, s := range c.Severities {
		norm := strings.ToLower(strings.TrimSpace(s))
		switch norm {
		case "info", "low", "medium", "high", "critical":
			c.Severities[i] = norm
		default:
			return fmt.Errorf("invalid severity %q: must be one of info, low, medium, high, critical", s)
		}
	}
	if c.MinConfidence < 0 || c.MinConfidence > 100 {
		return fmt.Errorf("min_confidence must be between 0 and 100, got %d", c.MinConfidence)
	}
	c.FailOn = strings.ToLower(strings.TrimSpace(c.FailOn))
	switch c.FailOn {
	case "", "info", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("invalid fail_on severity %q: must be one of info, low, medium, high, critical", c.FailOn)
	}
	if c.Quiet && c.Verbose {
		return errors.New("quiet and verbose cannot both be enabled")
	}
	return nil
}

func splitTrimNonEmpty(s, sep string) []string {
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
