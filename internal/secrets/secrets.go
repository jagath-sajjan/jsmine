package secrets

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja/ast"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/jsast"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

// Options configures secret scanning behavior.
type Options struct {
	Limits limits.Limits
	Now    time.Time
}

// Finding represents a single detected secret (deduplicated by value hash).
type Finding struct {
	Hash          string
	RuleID        string
	RuleName      string
	Type          string
	Severity      string
	Confidence    int
	Entropy       float64
	Value         string
	Context       string
	Note          string
	SourceURL     string
	Line          int
	Column        int
	Extraction    string // "raw" or "ast"
	FromSourceMap bool
	ArchivedAt    string
	Locations     []output.Location
}

// Result contains deduplicated secret findings.
type Result struct {
	Findings []Finding
}

// Scan applies secret rules against raw asset text and AST-folded string
// literals (to catch concatenated/split keys) and deduplicates by SHA-256 hash.
// It never logs or validates secret values against live APIs.
func Scan(ctx context.Context, assets []collect.Asset, ruleList []rules.Rule, opts Options) (*Result, error) {
	lim := opts.Limits
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	active := make([]rules.Rule, 0, len(ruleList))
	for _, r := range ruleList {
		if r.Type == rules.TypeSecret {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return &Result{}, nil
	}

	var raw []Finding
	for _, asset := range assets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(asset.Content) == 0 {
			continue
		}
		parsed := jsast.Parse(ctx, asset.URL, asset.Content, jsast.ParseOptions{
			Timeout:  lim.ParseTimeout,
			MaxBytes: lim.MaxResponseBytes,
		})
		var resolver *jsast.Resolver
		if !parsed.Fallback && parsed.Program != nil {
			resolver = jsast.NewResolver(parsed.Program, lim.MaxASTDepth)
		}
		raw = append(raw, scanParsedWithNow(asset, parsed, resolver, active, lim, now)...)
	}

	return &Result{Findings: dedupeFindings(raw)}, nil
}

// ScanParsed applies secret rules against a single pre-parsed asset and
// optional resolver, avoiding duplicate AST parsing across pipeline stages.
func ScanParsed(asset collect.Asset, parsed *jsast.ParseResult, resolver *jsast.Resolver, active []rules.Rule, lim limits.Limits) []Finding {
	if len(asset.Content) == 0 || len(active) == 0 {
		return nil
	}
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	now := time.Now()
	return scanParsedWithNow(asset, parsed, resolver, active, lim, now)
}

// Dedupe merges secret findings globally by SHA-256 value hash.
func Dedupe(in []Finding) []Finding {
	return dedupeFindings(in)
}

func scanParsedWithNow(asset collect.Asset, parsed *jsast.ParseResult, resolver *jsast.Resolver, active []rules.Rule, lim limits.Limits, now time.Time) []Finding {
	var raw []Finding
	text := string(asset.Content)
	lineStarts := computeLineStarts(text)

	// 1. Scan raw source text (covers comments, JSON, multiline PEM blocks).
	raw = append(raw, scanText(text, lineStarts, asset, active, lim.MaxSnippetBytes, "raw", now, 0, 0)...)

	// 2. Scan AST-folded string literals to catch split/concatenated secrets.
	// Only scan synthesized strings that do not already appear verbatim in raw
	// text, avoiding redundant regex/keyword sweeps on thousands of normal literals.
	if parsed != nil && !parsed.Fallback && parsed.Program != nil {
		if resolver == nil {
			resolver = jsast.NewResolver(parsed.Program, lim.MaxASTDepth)
		}
		// Pre-filter rules allowed on this asset path once.
		pathRules := make([]rules.Rule, 0, len(active))
		for _, r := range active {
			if !r.Allowlist.IsAllowedPath(asset.URL) {
				pathRules = append(pathRules, r)
			}
		}
		if len(pathRules) == 0 {
			return raw
		}

		// Collect unique synthesized values >= 16 bytes (shortest built-in secret rule).
		var foldedLines []struct {
			val  string
			line int
			col  int
		}
		seenFolded := make(map[string]struct{})
		jsast.Walk(parsed.Program, lim.MaxASTDepth, func(n ast.Node, _ int) bool {
			switch expr := n.(type) {
			case *ast.BinaryExpression:
				if expr.Operator.String() != "+" {
					return true
				}
				if val, exact, ok := resolver.Resolve(expr); ok && exact && len(val) >= 16 {
					if _, dup := seenFolded[val]; dup {
						return false
					}
					seenFolded[val] = struct{}{}
					line, col := parsed.NodeLineCol(expr)
					foldedLines = append(foldedLines, struct {
						val  string
						line int
						col  int
					}{val: val, line: line, col: col})
					return false
				}
			case *ast.TemplateLiteral:
				if expr.Tag != nil {
					return true
				}
				if val, exact, ok := resolver.Resolve(expr); ok && exact && len(val) >= 16 {
					if _, dup := seenFolded[val]; dup {
						return false
					}
					seenFolded[val] = struct{}{}
					line, col := parsed.NodeLineCol(expr)
					foldedLines = append(foldedLines, struct {
						val  string
						line int
						col  int
					}{val: val, line: line, col: col})
					return false
				}
			}
			return true
		})

		if len(foldedLines) > 0 {
			// Batch all synthesized strings through a single keyword/regex pass.
			var buf strings.Builder
			for _, item := range foldedLines {
				buf.WriteString(item.val)
				buf.WriteByte('\n')
			}
			combined := buf.String()
			combinedStarts := computeLineStarts(combined)
			hits := scanText(combined, combinedStarts, asset, pathRules, lim.MaxSnippetBytes, "ast", now, 0, 0)
			for i := range hits {
				// Map combined synthetic line back to original AST line/col.
				idx := hits[i].Line - 1
				if idx >= 0 && idx < len(foldedLines) {
					hits[i].Line = foldedLines[idx].line
					hits[i].Column = foldedLines[idx].col
				}
			}
			raw = append(raw, hits...)
		}
	}
	return raw
}

// ScanSample tests a single rule against a raw text sample (used by `rules test`).
func ScanSample(rule rules.Rule, sourceName, sample string) []Finding {
	return scanText(sample, computeLineStarts(sample), collect.Asset{URL: sourceName}, []rules.Rule{rule}, limits.DefaultMaxSnippetBytes, "raw", time.Now(), 0, 0)
}

func scanText(text string, lineStarts []int, asset collect.Asset, ruleList []rules.Rule, maxSnippet int, extraction string, now time.Time, fixedLine, fixedCol int) []Finding {
	textLower := strings.ToLower(text)
	var out []Finding

	for _, r := range ruleList {
		if r.Allowlist.IsAllowedPath(asset.URL) {
			continue
		}
		for _, pat := range r.Patterns {
			if kws := pat.LowerKeywords(); len(kws) > 0 && !containsAny(textLower, kws) {
				continue
			}
			re := pat.Compiled()
			if re == nil {
				continue
			}
			matches := re.FindAllStringSubmatchIndex(text, -1)
			for _, m := range matches {
				gIdx := pat.Group * 2
				if gIdx+1 >= len(m) || m[gIdx] < 0 {
					continue
				}
				val := text[m[gIdx]:m[gIdx+1]]
				if val == "" || r.Allowlist.IsAllowedValue(val) {
					continue
				}
				ent := Entropy(val)
				if r.Entropy > 0 && ent < r.Entropy {
					continue
				}

				// Context window around the full match for confidence scoring & snippet.
				ctxStart := m[0] - 80
				if ctxStart < 0 {
					ctxStart = 0
				}
				ctxEnd := m[1] + 80
				if ctxEnd > len(text) {
					ctxEnd = len(text)
				}
				ctxSnippet := strings.TrimSpace(strings.ReplaceAll(text[ctxStart:ctxEnd], "\n", " "))
				if len(ctxSnippet) > maxSnippet {
					ctxSnippet = ctxSnippet[:maxSnippet]
				}

				sev := r.Severity
				note := ""
				conf := ScoreConfidence(ScoreInput{
					BaseConfidence: r.Confidence,
					Value:          val,
					Entropy:        ent,
					Context:        ctxSnippet,
					SourceURL:      asset.URL,
					FromSourceMap:  asset.FromSourceMap,
					ArchivedAt:     asset.ArchivedAt,
				})

				if r.ID == "jwt-token" {
					if info, ok := InspectJWT(val, now); ok {
						note = info.Summary()
						if info.AlgNone {
							sev = output.SeverityHigh
							if conf < 90 {
								conf = 90
							}
						} else if info.Expired && conf > 40 {
							conf -= 15
						}
					}
				}

				line, col := fixedLine, fixedCol
				if line == 0 {
					line, col = offsetLineCol(lineStarts, m[gIdx])
				}

				sum := sha256.Sum256([]byte(val))
				out = append(out, Finding{
					Hash:          hex.EncodeToString(sum[:]),
					RuleID:        r.ID,
					RuleName:      r.Name,
					Type:          r.Type,
					Severity:      sev,
					Confidence:    conf,
					Entropy:       ent,
					Value:         val,
					Context:       ctxSnippet,
					Note:          note,
					SourceURL:     asset.URL,
					Line:          line,
					Column:        col,
					Extraction:    extraction,
					FromSourceMap: asset.FromSourceMap,
					ArchivedAt:    asset.ArchivedAt,
				})
			}
		}
	}
	return out
}

func dedupeFindings(in []Finding) []Finding {
	idxMap := make(map[string]int, len(in))
	out := make([]Finding, 0, len(in))

	for _, f := range in {
		loc := output.Location{
			SourceURL:     f.SourceURL,
			Line:          f.Line,
			Column:        f.Column,
			FromSourceMap: f.FromSourceMap,
			ArchivedAt:    f.ArchivedAt,
		}
		if idx, exists := idxMap[f.Hash]; exists {
			cur := &out[idx]
			if output.SeverityRank(f.Severity) > output.SeverityRank(cur.Severity) ||
				(output.SeverityRank(f.Severity) == output.SeverityRank(cur.Severity) && f.Confidence > cur.Confidence) {
				cur.Severity = f.Severity
				cur.Confidence = f.Confidence
				cur.RuleID = f.RuleID
				cur.RuleName = f.RuleName
				cur.Note = f.Note
				cur.Extraction = f.Extraction
			}
			cur.FromSourceMap = cur.FromSourceMap || f.FromSourceMap
			if cur.ArchivedAt == "" && f.ArchivedAt != "" {
				cur.ArchivedAt = f.ArchivedAt
			}
			if !slices.Contains(cur.Locations, loc) {
				cur.Locations = append(cur.Locations, loc)
			}
			continue
		}
		f.Locations = []output.Location{loc}
		idxMap[f.Hash] = len(out)
		out = append(out, f)
	}

	slices.SortFunc(out, func(a, b Finding) int {
		if c := cmp.Compare(output.SeverityRank(b.Severity), output.SeverityRank(a.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
			return c
		}
		return cmp.Compare(a.RuleID, b.RuleID)
	})
	return out
}

// ToOutputFindings converts secret findings into output.Finding records.
// Values remain raw here so output.Write enforces redaction consistently
// (unless --no-redact is explicitly set).
func ToOutputFindings(list []Finding) []output.Finding {
	out := make([]output.Finding, 0, len(list))
	for _, f := range list {
		ctx := f.Context
		if f.Note != "" {
			if ctx != "" {
				ctx = f.Note + " | " + ctx
			} else {
				ctx = f.Note
			}
		}
		out = append(out, output.Finding{
			Type:          output.FindingTypeSecret,
			Severity:      f.Severity,
			Confidence:    f.Confidence,
			Value:         f.Value,
			Extraction:    f.Extraction,
			SourceURL:     f.SourceURL,
			Line:          f.Line,
			Column:        f.Column,
			Context:       ctx,
			RuleID:        f.RuleID,
			FromSourceMap: f.FromSourceMap,
			ArchivedAt:    f.ArchivedAt,
			Locations:     f.Locations,
		})
	}
	return out
}

func containsAny(haystackLower string, needlesLower []string) bool {
	for _, n := range needlesLower {
		if strings.Contains(haystackLower, n) {
			return true
		}
	}
	return false
}

func computeLineStarts(s string) []int {
	starts := []int{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func offsetLineCol(starts []int, offset int) (int, int) {
	if len(starts) == 0 || offset <= 0 {
		return 1, 1
	}
	lo, hi := 0, len(starts)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if starts[mid] <= offset {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo + 1, (offset - starts[lo]) + 1
}
