package output

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Severity levels ordered from lowest to highest impact.
const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// FindingTypeSecret is the Finding.Type value redacted by default.
const FindingTypeSecret = "secret"

// Location identifies a source location where a finding was observed.
type Location struct {
	SourceURL     string `json:"source_url"`
	Line          int    `json:"line,omitempty"`
	Column        int    `json:"col,omitempty"`
	FromSourceMap bool   `json:"from_sourcemap,omitempty"`
	ArchivedAt    string `json:"archived_at,omitempty"`
}

// Finding represents a single attack-surface discovery from static analysis.
type Finding struct {
	Type          string     `json:"type"`
	Severity      string     `json:"severity"`
	Confidence    int        `json:"confidence"`
	Value         string     `json:"value"`
	Method        string     `json:"method,omitempty"`
	ResolvedURL   string     `json:"resolved_url,omitempty"`
	Params        []string   `json:"params,omitempty"`
	Headers       []string   `json:"headers,omitempty"`
	Extraction    string     `json:"extraction,omitempty"`
	Certainty     string     `json:"certainty,omitempty"` // "lead" or "confirmed"
	SourceURL     string     `json:"source_url"`
	Line          int        `json:"line,omitempty"`
	Column        int        `json:"col,omitempty"`
	Context       string     `json:"context,omitempty"`
	RuleID        string     `json:"rule_id,omitempty"`
	FromSourceMap bool       `json:"from_sourcemap,omitempty"`
	ArchivedAt    string     `json:"archived_at,omitempty"`
	Locations     []Location `json:"locations,omitempty"`
	FirstSeen     string     `json:"first_seen,omitempty"`
	LastSeen      string     `json:"last_seen,omitempty"`
}

// Options configures finding formatting.
type Options struct {
	Format   string
	NoRedact bool
	Color    bool
	Version  string
}

// SeverityRank maps a severity name to its numeric rank (higher is more severe).
// Unknown severities return 0.
func SeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ValidSeverity reports whether s is a recognized severity level.
func ValidSeverity(s string) bool {
	return SeverityRank(s) > 0
}

// HasSeverityAtOrAbove reports whether any finding meets or exceeds threshold.
func HasSeverityAtOrAbove(findings []Finding, threshold string) bool {
	want := SeverityRank(threshold)
	if want == 0 {
		return false
	}
	for _, f := range findings {
		if SeverityRank(f.Severity) >= want {
			return true
		}
	}
	return false
}

// FilterByConfidence returns a new slice containing findings with Confidence >= min.
func FilterByConfidence(findings []Finding, min int) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.Confidence >= min {
			out = append(out, f)
		}
	}
	return out
}

// NormalizeTypeAlias maps plural CLI `--only` names to canonical Finding.Type values.
func NormalizeTypeAlias(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "endpoint", "endpoints":
		return "endpoint", true
	case "secret", "secrets":
		return FindingTypeSecret, true
	case "sourcemap", "sourcemaps":
		return "sourcemap", true
	case "dep", "deps", "dependency", "dependencies":
		return "dep", true
	case "framework", "frameworks":
		return "framework", true
	case "archived", "archived-js", "wayback":
		return "archived-js", true
	case "internal-path", "internal-paths":
		return "internal-path", true
	case "dev-path", "dev-paths":
		return "dev-path", true
	case "sink", "sinks":
		return "sink", true
	case "flag", "flags":
		return "flag", true
	default:
		return "", false
	}
}

// FilterByTypes retains only findings whose Type matches one of the allowed types.
func FilterByTypes(findings []Finding, allowed []string) []Finding {
	if len(allowed) == 0 {
		return findings
	}
	set := make(map[string]struct{}, len(allowed))
	for _, t := range allowed {
		set[strings.ToLower(strings.TrimSpace(t))] = struct{}{}
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if _, ok := set[strings.ToLower(f.Type)]; ok {
			out = append(out, f)
		}
	}
	return out
}

// FilterBySeverities retains only findings whose Severity is in allowed.
func FilterBySeverities(findings []Finding, allowed []string) []Finding {
	if len(allowed) == 0 {
		return findings
	}
	set := make(map[string]struct{}, len(allowed))
	for _, s := range allowed {
		set[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if _, ok := set[strings.ToLower(f.Severity)]; ok {
			out = append(out, f)
		}
	}
	return out
}

// Redact masks the interior of a secret string, preserving only a short prefix
// and suffix when the value is long enough.
func Redact(value string) string {
	runes := []rune(value)
	n := len(runes)
	switch {
	case n == 0:
		return ""
	case n <= 4:
		return "****"
	case n <= 8:
		return string(runes[:1]) + "****" + string(runes[n-1:])
	case n <= 16:
		return string(runes[:2]) + "****" + string(runes[n-2:])
	default:
		return string(runes[:4]) + "..." + string(runes[n-4:])
	}
}

// Prepare returns a deterministically sorted copy of findings with secret
// values (and matching substrings in context) redacted unless noRedact is true.
func Prepare(findings []Finding, noRedact bool) []Finding {
	out := make([]Finding, len(findings))
	for i, f := range findings {
		if !noRedact && strings.EqualFold(f.Type, FindingTypeSecret) && f.Value != "" {
			redacted := Redact(f.Value)
			if f.Context != "" {
				f.Context = strings.ReplaceAll(f.Context, f.Value, redacted)
			}
			f.Value = redacted
		}
		f.Severity = strings.ToLower(strings.TrimSpace(f.Severity))
		out[i] = f
	}
	SortFindings(out)
	return out
}

// SortFindings sorts findings in place into a stable, deterministic order.
func SortFindings(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		if c := cmp.Compare(SeverityRank(b.Severity), SeverityRank(a.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.SourceURL, b.SourceURL); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Column, b.Column); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})
}

// Write renders findings to w according to opts.
func Write(w io.Writer, findings []Finding, opts Options) error {
	prepared := Prepare(findings, opts.NoRedact)
	switch strings.ToLower(strings.TrimSpace(opts.Format)) {
	case "", "text":
		return writeText(w, prepared, opts.Color)
	case "json":
		return writeJSON(w, prepared)
	case "jsonl":
		return writeJSONL(w, prepared)
	case "md":
		return writeMarkdown(w, prepared)
	case "sarif":
		return writeSARIF(w, prepared, opts.Version)
	default:
		return fmt.Errorf("unsupported output format %q", opts.Format)
	}
}

func writeText(w io.Writer, findings []Finding, color bool) error {
	for _, f := range findings {
		if strings.EqualFold(f.Type, "endpoint") {
			method := strings.ToUpper(strings.TrimSpace(f.Method))
			if method == "" {
				method = "ANY"
			}
			line := fmt.Sprintf("%s %s\n", method, f.Value)
			if color {
				line = fmt.Sprintf("%s %s\n", colorSeverity(f.Severity, method), f.Value)
			}
			if _, err := io.WriteString(w, line); err != nil {
				return fmt.Errorf("write text output: %w", err)
			}
			continue
		}
		sev := strings.ToUpper(f.Severity)
		if sev == "" {
			sev = "INFO"
		}
		if color {
			sev = colorSeverity(f.Severity, sev)
		}
		loc := formatLocation(f.SourceURL, f.Line, f.Column)
		if _, err := fmt.Fprintf(w, "[%s] [%s] %s (%s, conf=%d)\n", sev, f.Type, f.Value, loc, f.Confidence); err != nil {
			return fmt.Errorf("write text output: %w", err)
		}
	}
	return nil
}

func writeJSON(w io.Writer, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(findings); err != nil {
		return fmt.Errorf("write json output: %w", err)
	}
	return nil
}

func writeJSONL(w io.Writer, findings []Finding) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, f := range findings {
		if err := enc.Encode(f); err != nil {
			return fmt.Errorf("write jsonl output: %w", err)
		}
	}
	return nil
}

func writeMarkdown(w io.Writer, findings []Finding) error {
	if len(findings) == 0 {
		if _, err := io.WriteString(w, "No findings.\n"); err != nil {
			return fmt.Errorf("write markdown output: %w", err)
		}
		return nil
	}

	// Summary counts by severity.
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	var b strings.Builder
	b.WriteString("# jsmine Scan Report\n\n")
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | ---: |\n")
	order := []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
	for _, sev := range order {
		fmt.Fprintf(&b, "| %s | %d |\n", strings.ToUpper(sev), counts[sev])
	}
	fmt.Fprintf(&b, "| **Total** | **%d** |\n\n", len(findings))

	// Group findings by severity descending.
	grouped := make(map[string][]Finding)
	for _, f := range findings {
		grouped[f.Severity] = append(grouped[f.Severity], f)
	}
	for _, sev := range order {
		list := grouped[sev]
		if len(list) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", strings.ToUpper(sev), len(list))
		b.WriteString("| Type | Rule | Confidence | Value | Location | Context |\n")
		b.WriteString("| --- | --- | ---: | --- | --- | --- |\n")
		for _, f := range list {
			loc := formatLocation(f.SourceURL, f.Line, f.Column)
			ctx := f.Context
			if len(ctx) > 120 {
				ctx = ctx[:120] + "..."
			}
			val := f.Value
			if f.Method != "" && strings.EqualFold(f.Type, "endpoint") {
				val = f.Method + " " + val
			}
			fmt.Fprintf(&b, "| %s | %s | %d | `%s` | %s | %s |\n",
				escapeMD(f.Type),
				escapeMD(f.RuleID),
				f.Confidence,
				escapeMD(val),
				escapeMD(loc),
				escapeMD(ctx),
			)
		}
		b.WriteString("\n")
	}

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write markdown output: %w", err)
	}
	return nil
}

// SARIF 2.1.0 minimal schema structures for GitHub code scanning and CI.
type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	DefaultConfig    sarifDefaultConf `json:"defaultConfiguration"`
}

type sarifDefaultConf struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

func sarifLevel(severity string) string {
	switch severity {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func writeSARIF(w io.Writer, findings []Finding, version string) error {
	ruleSeen := make(map[string]struct{})
	var rules []sarifRule
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = "jsmine-" + f.Type
		}
		if _, ok := ruleSeen[ruleID]; !ok {
			ruleSeen[ruleID] = struct{}{}
			rules = append(rules, sarifRule{
				ID:               ruleID,
				ShortDescription: sarifMessage{Text: ruleID},
				DefaultConfig:    sarifDefaultConf{Level: sarifLevel(f.Severity)},
			})
		}
		msg := fmt.Sprintf("[%s] %s", f.Type, f.Value)
		if f.Method != "" && strings.EqualFold(f.Type, "endpoint") {
			msg = fmt.Sprintf("[endpoint] %s %s", f.Method, f.Value)
		}
		props := map[string]any{
			"type":       f.Type,
			"severity":   f.Severity,
			"confidence": f.Confidence,
		}
		if f.Context != "" {
			props["context"] = f.Context
		}
		if f.FromSourceMap {
			props["from_sourcemap"] = true
		}
		if f.ArchivedAt != "" {
			props["archived_at"] = f.ArchivedAt
		}
		var locs []sarifLocation
		if f.SourceURL != "" {
			pl := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: f.SourceURL},
			}
			if f.Line > 0 {
				pl.Region = &sarifRegion{StartLine: f.Line, StartColumn: max(f.Column, 1)}
			}
			locs = append(locs, sarifLocation{PhysicalLocation: pl})
		}
		results = append(results, sarifResult{
			RuleID:     ruleID,
			Level:      sarifLevel(f.Severity),
			Message:    sarifMessage{Text: msg},
			Locations:  locs,
			Properties: props,
		})
	}

	logDoc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "jsmine",
						InformationURI: "https://github.com/jagath-sajjan/jsmine",
						Version:        version,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(logDoc); err != nil {
		return fmt.Errorf("write sarif output: %w", err)
	}
	return nil
}

func formatLocation(sourceURL string, line, col int) string {
	switch {
	case line > 0 && col > 0:
		return fmt.Sprintf("%s:%d:%d", sourceURL, line, col)
	case line > 0:
		return fmt.Sprintf("%s:%d", sourceURL, line)
	default:
		return sourceURL
	}
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "`", "'")
	return s
}

func colorSeverity(severity, label string) string {
	const reset = "\x1b[0m"
	var code string
	switch severity {
	case SeverityCritical:
		code = "\x1b[1;31m"
	case SeverityHigh:
		code = "\x1b[31m"
	case SeverityMedium:
		code = "\x1b[33m"
	case SeverityLow:
		code = "\x1b[36m"
	default:
		code = "\x1b[90m"
	}
	return code + label + reset
}

// ShouldColor reports whether ANSI color output should be enabled for w.
// It honors NO_COLOR, TERM=dumb, and explicit opt-out.
func ShouldColor(w io.Writer, noColor bool, lookupEnv func(string) (string, bool)) bool {
	if noColor {
		return false
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if v, ok := lookupEnv("NO_COLOR"); ok && v != "" {
		return false
	}
	if term, ok := lookupEnv("TERM"); ok && strings.EqualFold(term, "dumb") {
		return false
	}
	return IsTerminal(w)
}

// IsTerminal reports whether stream (for example os.Stdin, os.Stdout, or
// os.Stderr) is backed by a character device (TTY).
func IsTerminal(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
