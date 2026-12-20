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
	SourceURL     string     `json:"source_url"`
	Line          int        `json:"line,omitempty"`
	Column        int        `json:"col,omitempty"`
	Context       string     `json:"context,omitempty"`
	RuleID        string     `json:"rule_id,omitempty"`
	FromSourceMap bool       `json:"from_sourcemap,omitempty"`
	ArchivedAt    string     `json:"archived_at,omitempty"`
	Locations     []Location `json:"locations,omitempty"`
	FirstSeen     string     `json:"first_seen,omitempty"`
}

// Options configures finding formatting.
type Options struct {
	Format   string
	NoRedact bool
	Color    bool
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
	header := "| Severity | Type | Confidence | Rule | Value | Location |\n" +
		"| --- | --- | ---: | --- | --- | --- |\n"
	if _, err := io.WriteString(w, header); err != nil {
		return fmt.Errorf("write markdown header: %w", err)
	}
	for _, f := range findings {
		loc := formatLocation(f.SourceURL, f.Line, f.Column)
		row := fmt.Sprintf("| %s | %s | %d | %s | `%s` | %s |\n",
			escapeMD(strings.ToUpper(f.Severity)),
			escapeMD(f.Type),
			f.Confidence,
			escapeMD(f.RuleID),
			escapeMD(f.Value),
			escapeMD(loc),
		)
		if _, err := io.WriteString(w, row); err != nil {
			return fmt.Errorf("write markdown row: %w", err)
		}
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
