package flags

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dop251/goja/ast"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/jsast"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

var (
	reFlagIdent        = regexp.MustCompile(`(?i)^(?:is[_-]?admin|is[_-]?staff|is[_-]?super(?:user|admin)?|is[_-]?internal|is[_-]?beta|beta[_-]?user|feature[_-]?flags?|enable[_-]?admin|debug[_-]?mode|role|permissions?)$`)
	reSensitiveStorage = regexp.MustCompile(`(?i)(?:admin|staff|role|perm|privilege|auth|tier|flag|beta|debug|internal)`)
	reRouteLiteral     = regexp.MustCompile(`^/[a-zA-Z0-9_./:-]{1,80}$`)
)

// Scan evaluates flag rules and AST role/feature-gate heuristics over assets.
func Scan(ctx context.Context, assets []collect.Asset, ruleList []rules.Rule, lim limits.Limits) ([]output.Finding, error) {
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	active := filterFlagRules(ruleList)
	var out []output.Finding
	for _, a := range assets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parsed := jsast.Parse(ctx, a.URL, a.Content, jsast.ParseOptions{Timeout: lim.ParseTimeout, MaxBytes: lim.MaxResponseBytes})
		var resolver *jsast.Resolver
		if !parsed.Fallback && parsed.Program != nil {
			resolver = jsast.NewResolver(parsed.Program, lim.MaxASTDepth)
		}
		out = append(out, ScanParsed(a, parsed, resolver, active, lim)...)
	}
	return dedupe(out), nil
}

// ScanParsed evaluates feature-flag, role-gate, storage-authz, and debug/host
// rules against a pre-parsed asset and resolver.
func ScanParsed(asset collect.Asset, parsed *jsast.ParseResult, resolver *jsast.Resolver, ruleList []rules.Rule, lim limits.Limits) []output.Finding {
	if len(asset.Content) == 0 {
		return nil
	}
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	active := filterFlagRules(ruleList)
	var out []output.Finding
	text := string(asset.Content)
	textLower := strings.ToLower(text)

	// 1. Regex patterns from YAML flag rules (covers raw text + fallback files).
	for _, r := range active {
		if r.Allowlist.IsAllowedPath(asset.URL) {
			continue
		}
		cert := r.Certainty
		if cert == "" {
			cert = "lead"
		}
		for _, pat := range r.Patterns {
			if kws := pat.LowerKeywords(); len(kws) > 0 && !containsAny(textLower, kws) {
				continue
			}
			re := pat.Compiled()
			if re == nil {
				continue
			}
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				g := pat.Group * 2
				if g+1 >= len(m) || m[g] < 0 {
					continue
				}
				val := text[m[g]:m[g+1]]
				if val == "" || r.Allowlist.IsAllowedValue(val) {
					continue
				}
				line, col := 1, 1
				if parsed != nil {
					line, col = parsed.LineCol(m[g])
				}
				out = append(out, output.Finding{
					Type:          "flag",
					Severity:      r.Severity,
					Confidence:    r.Confidence,
					Certainty:     cert,
					Value:         val,
					Extraction:    "pattern",
					SourceURL:     asset.URL,
					Line:          line,
					Column:        col,
					Context:       snippetAt(parsed, line, lim.MaxSnippetBytes),
					RuleID:        r.ID,
					FromSourceMap: asset.FromSourceMap,
					ArchivedAt:    asset.ArchivedAt,
				})
			}
		}
	}

	if parsed == nil || parsed.Fallback || parsed.Program == nil {
		return dedupe(out)
	}

	// 2. AST matchers from YAML rules + gated-route inference.
	jsast.Walk(parsed.Program, lim.MaxASTDepth, func(n ast.Node, _ int) bool {
		switch node := n.(type) {
		case *ast.IfStatement:
			if label := flagTestLabel(node.Test); label != "" {
				gated := inferGatedAction(node.Consequent, resolver, lim.MaxASTDepth)
				val := label
				if gated != "" {
					val = fmt.Sprintf("%s -> %s", label, gated)
				}
				line, col := parsed.NodeLineCol(node.Test)
				out = append(out, output.Finding{
					Type:          "flag",
					Severity:      output.SeverityInfo,
					Confidence:    70,
					Certainty:     "lead",
					Value:         val,
					Extraction:    "ast",
					SourceURL:     asset.URL,
					Line:          line,
					Column:        col,
					Context:       parsed.Snippet(line, lim.MaxSnippetBytes),
					RuleID:        "flag-gated-branch",
					FromSourceMap: asset.FromSourceMap,
					ArchivedAt:    asset.ArchivedAt,
				})
			}
		case *ast.BinaryExpression:
			op := node.Operator.String()
			if op == "&&" {
				if label := flagTestLabel(node.Left); label != "" {
					if gated := inferGatedAction(node.Right, resolver, lim.MaxASTDepth); gated != "" {
						line, col := parsed.NodeLineCol(node)
						out = append(out, output.Finding{
							Type:          "flag",
							Severity:      output.SeverityInfo,
							Confidence:    68,
							Certainty:     "lead",
							Value:         fmt.Sprintf("%s -> %s", label, gated),
							Extraction:    "ast",
							SourceURL:     asset.URL,
							Line:          line,
							Column:        col,
							Context:       parsed.Snippet(line, lim.MaxSnippetBytes),
							RuleID:        "flag-gated-branch",
							FromSourceMap: asset.FromSourceMap,
							ArchivedAt:    asset.ArchivedAt,
						})
					}
				}
			}
			if op == "===" || op == "==" || op == "!==" || op == "!=" {
				for _, r := range active {
					for _, m := range r.ASTMatchers {
						if m.Kind == "compare" && matchesCompare(node, m.Value, resolver) {
							line, col := parsed.NodeLineCol(node)
							out = append(out, output.Finding{
								Type:          "flag",
								Severity:      r.Severity,
								Confidence:    r.Confidence,
								Certainty:     orLead(r.Certainty),
								Value:         fmt.Sprintf("%s %s %q", exprLabel(node.Left), op, m.Value),
								Extraction:    "ast",
								SourceURL:     asset.URL,
								Line:          line,
								Column:        col,
								Context:       parsed.Snippet(line, lim.MaxSnippetBytes),
								RuleID:        r.ID,
								FromSourceMap: asset.FromSourceMap,
								ArchivedAt:    asset.ArchivedAt,
							})
						}
					}
				}
			}
		case *ast.CallExpression:
			chain := memberChain(node.Callee)
			short := shortCallName(node.Callee)
			for _, r := range active {
				for _, m := range r.ASTMatchers {
					if m.Kind != "call" {
						continue
					}
					if m.Call != "" && chain != m.Call && short != m.Call {
						continue
					}
					if m.Member != "" && chain != m.Member {
						continue
					}
					argVal := ""
					if m.ArgIndex != nil {
						if *m.ArgIndex >= len(node.ArgumentList) {
							continue
						}
						arg := node.ArgumentList[*m.ArgIndex]
						if m.ArgType == "string" {
							v, ok := literalOrResolved(arg, resolver)
							if !ok {
								continue
							}
							argVal = v
						}
						if m.Member == "localStorage.getItem" || m.Member == "sessionStorage.getItem" {
							if !reSensitiveStorage.MatchString(argVal) {
								continue
							}
						}
					}
					val := chain
					if argVal != "" {
						val = fmt.Sprintf("%s(%q)", chain, argVal)
					} else if len(node.ArgumentList) > 0 {
						if v, ok := literalOrResolved(node.ArgumentList[0], resolver); ok {
							val = fmt.Sprintf("%s(%q)", chain, v)
						}
					}
					line, col := parsed.NodeLineCol(node)
					out = append(out, output.Finding{
						Type:          "flag",
						Severity:      r.Severity,
						Confidence:    r.Confidence,
						Certainty:     orLead(r.Certainty),
						Value:         val,
						Extraction:    "ast",
						SourceURL:     asset.URL,
						Line:          line,
						Column:        col,
						Context:       parsed.Snippet(line, lim.MaxSnippetBytes),
						RuleID:        r.ID,
						FromSourceMap: asset.FromSourceMap,
						ArchivedAt:    asset.ArchivedAt,
					})
				}
			}
		case *ast.DotExpression:
			chain := memberChain(node)
			if chain == "document.cookie" {
				for _, r := range active {
					for _, m := range r.ASTMatchers {
						if m.Kind == "member" && m.Member == "document.cookie" {
							line, col := parsed.NodeLineCol(node)
							out = append(out, output.Finding{
								Type:          "flag",
								Severity:      r.Severity,
								Confidence:    r.Confidence,
								Certainty:     orLead(r.Certainty),
								Value:         "document.cookie",
								Extraction:    "ast",
								SourceURL:     asset.URL,
								Line:          line,
								Column:        col,
								Context:       parsed.Snippet(line, lim.MaxSnippetBytes),
								RuleID:        r.ID,
								FromSourceMap: asset.FromSourceMap,
								ArchivedAt:    asset.ArchivedAt,
							})
						}
					}
				}
			}
		}
		return true
	})

	return dedupe(out)
}

func matchesCompare(bin *ast.BinaryExpression, target string, resolver *jsast.Resolver) bool {
	if lv, ok := literalOrResolved(bin.Left, resolver); ok && strings.EqualFold(lv, target) {
		return true
	}
	if rv, ok := literalOrResolved(bin.Right, resolver); ok && strings.EqualFold(rv, target) {
		return true
	}
	return false
}

func flagTestLabel(expr ast.Expression) string {
	switch e := expr.(type) {
	case *ast.Identifier:
		if reFlagIdent.MatchString(e.Name.String()) {
			return e.Name.String()
		}
	case *ast.DotExpression:
		prop := e.Identifier.Name.String()
		if reFlagIdent.MatchString(prop) {
			return memberChain(e)
		}
		chain := memberChain(e)
		if strings.Contains(strings.ToLower(chain), "featureflags.") || strings.Contains(strings.ToLower(chain), "flags.") {
			return chain
		}
	case *ast.UnaryExpression:
		if e.Operator.String() == "!" {
			if l := flagTestLabel(e.Operand); l != "" {
				return "!" + l
			}
		}
	case *ast.CallExpression:
		name := shortCallName(e.Callee)
		if name == "hasPermission" || name == "hasRole" || name == "isEnabled" || name == "isOn" || name == "useFlag" || name == "useFeature" {
			return memberChain(e.Callee) + "()"
		}
	}
	return ""
}

func inferGatedAction(node ast.Node, resolver *jsast.Resolver, maxDepth int) string {
	var route string
	var action string
	jsast.Walk(node, maxDepth, func(n ast.Node, _ int) bool {
		if route != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.StringLiteral:
			v := x.Value.String()
			if reRouteLiteral.MatchString(v) {
				route = v
				return false
			}
		case *ast.CallExpression:
			if action == "" {
				action = memberChain(x.Callee) + "()"
			}
			if len(x.ArgumentList) > 0 {
				if v, ok := literalOrResolved(x.ArgumentList[0], resolver); ok && reRouteLiteral.MatchString(v) {
					route = v
					return false
				}
			}
		}
		return true
	})
	if route != "" {
		return route
	}
	return action
}

func filterFlagRules(list []rules.Rule) []rules.Rule {
	out := make([]rules.Rule, 0, len(list))
	for _, r := range list {
		if r.Type == rules.TypeFlag {
			out = append(out, r)
		}
	}
	return out
}

func memberChain(expr ast.Expression) string {
	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name.String()
	case *ast.DotExpression:
		left := memberChain(e.Left)
		if left == "" {
			return e.Identifier.Name.String()
		}
		return left + "." + e.Identifier.Name.String()
	default:
		return ""
	}
}

func shortCallName(expr ast.Expression) string {
	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name.String()
	case *ast.DotExpression:
		return e.Identifier.Name.String()
	default:
		return ""
	}
}

func exprLabel(expr ast.Expression) string {
	if c := memberChain(expr); c != "" {
		return c
	}
	return "expr"
}

func literalOrResolved(expr ast.Expression, resolver *jsast.Resolver) (string, bool) {
	if lit, ok := expr.(*ast.StringLiteral); ok {
		return lit.Value.String(), true
	}
	if resolver != nil {
		if val, exact, ok := resolver.Resolve(expr); ok && exact {
			return val, true
		}
	}
	return "", false
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func snippetAt(parsed *jsast.ParseResult, line, maxBytes int) string {
	if parsed == nil {
		return ""
	}
	return parsed.Snippet(line, maxBytes)
}

func orLead(cert string) string {
	if cert == "" {
		return "lead"
	}
	return cert
}

func dedupe(in []output.Finding) []output.Finding {
	seen := make(map[string]struct{}, len(in))
	out := make([]output.Finding, 0, len(in))
	for _, f := range in {
		k := f.RuleID + "|" + f.Value + "|" + f.SourceURL
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b output.Finding) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.RuleID, b.RuleID)
	})
	return out
}
