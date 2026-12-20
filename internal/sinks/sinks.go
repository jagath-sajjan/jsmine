package sinks

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/dop251/goja/ast"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/jsast"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

// Scan evaluates DOM sink rules, postMessage origin checks, and intra-function
// source->sink flows over assets.
func Scan(ctx context.Context, assets []collect.Asset, ruleList []rules.Rule, lim limits.Limits) ([]output.Finding, error) {
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	active := filterSinkRules(ruleList)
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

// ScanParsed inspects a pre-parsed asset for DOM sinks, missing postMessage
// origin validation, and intra-function source->sink dataflow leads.
func ScanParsed(asset collect.Asset, parsed *jsast.ParseResult, resolver *jsast.Resolver, ruleList []rules.Rule, lim limits.Limits) []output.Finding {
	if len(asset.Content) == 0 {
		return nil
	}
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	active := filterSinkRules(ruleList)
	var out []output.Finding
	text := string(asset.Content)
	textLower := strings.ToLower(text)

	// 1. Regex patterns from YAML sink rules (e.g. Vue template v-html="...").
	for _, r := range active {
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
					Type:          "sink",
					Severity:      r.Severity,
					Confidence:    r.Confidence,
					Certainty:     orLead(r.Certainty),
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

	emit := func(node ast.Node, ruleID, sev string, conf int, cert, val, note string) {
		line, col := parsed.NodeLineCol(node)
		ctx := parsed.Snippet(line, lim.MaxSnippetBytes)
		if note != "" {
			ctx = note + " | " + ctx
		}
		out = append(out, output.Finding{
			Type:          "sink",
			Severity:      sev,
			Confidence:    conf,
			Certainty:     cert,
			Value:         val,
			Extraction:    "ast",
			SourceURL:     asset.URL,
			Line:          line,
			Column:        col,
			Context:       ctx,
			RuleID:        ruleID,
			FromSourceMap: asset.FromSourceMap,
			ArchivedAt:    asset.ArchivedAt,
		})
	}

	// 2. Declarative AST matchers + jQuery .html() + postMessage origin check.
	jsast.Walk(parsed.Program, lim.MaxASTDepth, func(n ast.Node, _ int) bool {
		switch node := n.(type) {
		case *ast.AssignExpression:
			chain := memberChain(node.Left)
			prop := lastProp(node.Left)
			if prop == "onmessage" {
				if handler := node.Right; handler != nil && !hasOriginCheck(handler, lim.MaxASTDepth) {
					emit(node, "sink-postmessage-no-origin", output.SeverityMedium, 72, "confirmed",
						"onmessage handler without .origin check", "postMessage listener lacks origin validation")
				}
			}
			for _, r := range active {
				for _, m := range r.ASTMatchers {
					if m.Kind == "assign" && (chain == m.Member || prop == m.Member) {
						emit(node, r.ID, r.Severity, r.Confidence, orLead(r.Certainty), chain, "lead, not proof")
					}
				}
			}
		case *ast.CallExpression:
			chain := memberChain(node.Callee)
			short := lastProp(node.Callee)
			// jQuery .html(arg) sink (ignore getter `.html()` with 0 args).
			if short == "html" && len(node.ArgumentList) >= 1 && looksLikeJQueryReceiver(node.Callee) {
				emit(node, "sink-framework-html", output.SeverityMedium, 66, "lead",
					chain+"(...)", "lead, not proof")
			}
			// addEventListener("message", handler) origin check.
			if short == "addEventListener" && len(node.ArgumentList) >= 2 {
				if ev, ok := litString(node.ArgumentList[0], resolver); ok && strings.EqualFold(ev, "message") {
					if !hasOriginCheck(node.ArgumentList[1], lim.MaxASTDepth) {
						emit(node, "sink-postmessage-no-origin", output.SeverityMedium, 74, "confirmed",
							`addEventListener("message") without .origin check`, "postMessage listener lacks origin validation")
					}
					return true
				}
			}
			for _, r := range active {
				for _, m := range r.ASTMatchers {
					if m.Kind != "call" {
						continue
					}
					if m.Call != "" && chain != m.Call && short != m.Call {
						continue
					}
					if m.ArgIndex != nil {
						if *m.ArgIndex >= len(node.ArgumentList) {
							continue
						}
						arg := node.ArgumentList[*m.ArgIndex]
						if m.ArgType == "not_function" && isFunctionExpr(arg) {
							continue
						}
						if m.ArgType == "string" {
							v, ok := litString(arg, resolver)
							if !ok || (m.Value != "" && !strings.EqualFold(v, m.Value)) {
								continue
							}
						}
					}
					emit(node, r.ID, r.Severity, r.Confidence, orLead(r.Certainty), chain+"(...)", "lead, not proof")
				}
			}
		case *ast.NewExpression:
			chain := memberChain(node.Callee)
			for _, r := range active {
				for _, m := range r.ASTMatchers {
					if m.Kind == "new" && m.Call == chain {
						emit(node, r.ID, r.Severity, r.Confidence, orLead(r.Certainty), "new "+chain+"(...)", "")
					}
				}
			}
		case *ast.PropertyKeyed:
			key := jsast.PropertyKeyName(node.Key)
			for _, r := range active {
				for _, m := range r.ASTMatchers {
					if m.Kind == "property" && m.Member == key {
						emit(node, r.ID, r.Severity, r.Confidence, orLead(r.Certainty), key, "lead, not proof")
					}
				}
			}
		}
		return true
	})

	// 3. Simple intra-function source -> sink flow detection (lead, not proof).
	scanSourceToSink(parsed.Program, lim.MaxASTDepth, emit)
	jsast.Walk(parsed.Program, lim.MaxASTDepth, func(n ast.Node, _ int) bool {
		switch fn := n.(type) {
		case *ast.FunctionLiteral:
			if fn.Body != nil {
				scanSourceToSink(fn.Body, lim.MaxASTDepth, emit)
			}
			return false
		case *ast.ArrowFunctionLiteral:
			if fn.Body != nil {
				scanSourceToSink(fn.Body, lim.MaxASTDepth, emit)
			}
			return false
		}
		return true
	})

	return dedupe(out)
}

func scanSourceToSink(scope ast.Node, maxDepth int, emit func(ast.Node, string, string, int, string, string, string)) {
	tainted := make(map[string]string) // local var name -> source label
	var recordBinding func(name string, init ast.Expression)
	recordBinding = func(name string, init ast.Expression) {
		if name == "" || init == nil {
			return
		}
		if src := findSource(init, tainted, maxDepth); src != "" {
			tainted[name] = src
		}
	}

	// Pass 1: collect variables assigned from DOM sources inside this scope.
	jsast.Walk(scope, maxDepth, func(n ast.Node, depth int) bool {
		if depth > 0 {
			switch n.(type) {
			case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
				return false
			}
		}
		switch x := n.(type) {
		case *ast.Binding:
			if id, ok := x.Target.(*ast.Identifier); ok {
				recordBinding(id.Name.String(), x.Initializer)
			}
		case *ast.AssignExpression:
			if id, ok := x.Left.(*ast.Identifier); ok {
				recordBinding(id.Name.String(), x.Right)
			}
		}
		return true
	})

	// Pass 2: check whether a source or tainted variable flows into a sink.
	jsast.Walk(scope, maxDepth, func(n ast.Node, depth int) bool {
		if depth > 0 {
			switch n.(type) {
			case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
				return false
			}
		}
		switch x := n.(type) {
		case *ast.AssignExpression:
			prop := lastProp(x.Left)
			if prop == "innerHTML" || prop == "outerHTML" || prop == "href" || prop == "location" {
				if src := findSource(x.Right, tainted, maxDepth); src != "" {
					emit(x, "sink-source-to-sink", output.SeverityMedium, 62, "lead",
						fmt.Sprintf("%s -> %s", src, memberChain(x.Left)),
						"intra-function flow (lead, not proof)")
				}
			}
		case *ast.CallExpression:
			short := lastProp(x.Callee)
			chain := memberChain(x.Callee)
			if (short == "write" && chain == "document.write") ||
				short == "writeln" || short == "insertAdjacentHTML" ||
				short == "eval" || short == "assign" || short == "replace" ||
				(short == "open" && chain == "window.open") ||
				(short == "html" && looksLikeJQueryReceiver(x.Callee)) {
				for _, arg := range x.ArgumentList {
					if src := findSource(arg, tainted, maxDepth); src != "" {
						emit(x, "sink-source-to-sink", output.SeverityMedium, 62, "lead",
							fmt.Sprintf("%s -> %s()", src, chain),
							"intra-function flow (lead, not proof)")
						break
					}
				}
			}
		}
		return true
	})
}

func findSource(expr ast.Expression, tainted map[string]string, maxDepth int) string {
	var hit string
	jsast.Walk(expr, maxDepth, func(n ast.Node, _ int) bool {
		if hit != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.DotExpression:
			c := memberChain(x)
			if c == "location.hash" || c == "window.location.hash" ||
				c == "location.search" || c == "window.location.search" ||
				c == "location.href" || c == "window.location.href" ||
				c == "document.URL" || c == "document.referrer" || c == "window.name" {
				hit = c
				return false
			}
			if x.Identifier.Name.String() == "data" {
				if id, ok := x.Left.(*ast.Identifier); ok {
					ln := strings.ToLower(id.Name.String())
					if ln == "e" || ln == "ev" || ln == "evt" || ln == "event" || ln == "msg" || ln == "message" {
						hit = c
						return false
					}
				}
			}
		case *ast.Identifier:
			if src, ok := tainted[x.Name.String()]; ok {
				hit = src
				return false
			}
		}
		return true
	})
	return hit
}

func hasOriginCheck(node ast.Node, maxDepth int) bool {
	found := false
	jsast.Walk(node, maxDepth, func(n ast.Node, _ int) bool {
		if found {
			return false
		}
		if dot, ok := n.(*ast.DotExpression); ok && dot.Identifier.Name.String() == "origin" {
			found = true
			return false
		}
		return true
	})
	return found
}

func looksLikeJQueryReceiver(callee ast.Expression) bool {
	dot, ok := callee.(*ast.DotExpression)
	if !ok {
		return false
	}
	if call, ok := dot.Left.(*ast.CallExpression); ok {
		if id, ok := call.Callee.(*ast.Identifier); ok {
			return id.Name.String() == "$" || id.Name.String() == "jQuery"
		}
	}
	if id, ok := dot.Left.(*ast.Identifier); ok {
		return strings.HasPrefix(id.Name.String(), "$")
	}
	return false
}

func isFunctionExpr(expr ast.Expression) bool {
	switch expr.(type) {
	case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral, *ast.Identifier:
		return true
	default:
		return false
	}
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

func lastProp(expr ast.Expression) string {
	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name.String()
	case *ast.DotExpression:
		return e.Identifier.Name.String()
	default:
		return ""
	}
}

func litString(expr ast.Expression, resolver *jsast.Resolver) (string, bool) {
	if lit, ok := expr.(*ast.StringLiteral); ok {
		return lit.Value.String(), true
	}
	if resolver != nil {
		if v, exact, ok := resolver.Resolve(expr); ok && exact {
			return v, true
		}
	}
	return "", false
}

func filterSinkRules(list []rules.Rule) []rules.Rule {
	out := make([]rules.Rule, 0, len(list))
	for _, r := range list {
		if r.Type == rules.TypeSink {
			out = append(out, r)
		}
	}
	return out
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
		k := fmt.Sprintf("%s|%s|%s|%d", f.RuleID, f.Value, f.SourceURL, f.Line)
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
