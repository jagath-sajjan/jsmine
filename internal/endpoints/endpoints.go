package endpoints

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/dop251/goja/ast"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/jsast"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/output"
)

// Location identifies where an endpoint was observed.
type Location struct {
	SourceURL     string `json:"source_url"`
	Line          int    `json:"line,omitempty"`
	Column        int    `json:"col,omitempty"`
	FromSourceMap bool   `json:"from_sourcemap,omitempty"`
	ArchivedAt    string `json:"archived_at,omitempty"`
}

// Endpoint represents a normalized API endpoint or operation extracted from JS.
type Endpoint struct {
	URL           string     `json:"url"`
	ResolvedURL   string     `json:"resolved_url,omitempty"`
	Method        string     `json:"method"`
	Params        []string   `json:"params,omitempty"`
	Headers       []string   `json:"headers,omitempty"`
	SourceURL     string     `json:"source_url"`
	Line          int        `json:"line,omitempty"`
	Column        int        `json:"col,omitempty"`
	Context       string     `json:"context,omitempty"`
	Confidence    int        `json:"confidence"`
	Extraction    string     `json:"extraction"` // "ast" or "heuristic"
	RuleID        string     `json:"rule_id"`
	FromSourceMap bool       `json:"from_sourcemap,omitempty"`
	ArchivedAt    string     `json:"archived_at,omitempty"`
	Locations     []Location `json:"locations,omitempty"`
}

// Options configures endpoint extraction limits.
type Options struct {
	Limits limits.Limits
}

// Result contains deduplicated endpoints and parser fallback warnings.
type Result struct {
	Endpoints []Endpoint
	Warnings  []string
}

var (
	reGraphQLOp     = regexp.MustCompile(`\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[({]`)
	reBaseConstName = regexp.MustCompile(`(?i)(?:api[_-]?base|base[_-]?url|api[_-]?url|api[_-]?root|endpoint[_-]?base|gateway[_-]?url)`)
	httpMethods     = map[string]string{
		"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH",
		"delete": "DELETE", "del": "DELETE", "head": "HEAD", "options": "OPTIONS",
	}
	fallbackCallHints = map[string]struct {
		method string
		rule   string
		conf   int
	}{
		"fetch":       {method: "GET", rule: "endpoint-fetch", conf: 82},
		"sendBeacon":  {method: "POST", rule: "endpoint-sendbeacon", conf: 85},
		"WebSocket":   {method: "WS", rule: "endpoint-websocket", conf: 90},
		"EventSource": {method: "SSE", rule: "endpoint-eventsource", conf: 88},
		"import":      {method: "IMPORT", rule: "endpoint-import", conf: 78},
		"axios":       {method: "GET", rule: "endpoint-axios", conf: 85},
		"ky":          {method: "GET", rule: "endpoint-ky", conf: 85},
		"got":         {method: "GET", rule: "endpoint-got", conf: 82},
	}
)

// Extract analyzes collected JavaScript assets using AST traversal (with
// tolerant token-based fallback on parse failure) and returns globally
// deduplicated endpoints.
func Extract(ctx context.Context, assets []collect.Asset, opts Options) (*Result, error) {
	lim := opts.Limits
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}

	res := &Result{}
	var raw []Endpoint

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
		if parsed.Warning != "" {
			res.Warnings = append(res.Warnings, asset.URL+": "+parsed.Warning)
		}

		if parsed.Fallback {
			raw = append(raw, extractFromTokens(parsed, asset, lim.MaxSnippetBytes)...)
			continue
		}
		resolver := jsast.NewResolver(parsed.Program, lim.MaxASTDepth)
		raw = append(raw, extractFromASTWithResolver(parsed, resolver, asset, lim)...)
	}

	res.Endpoints = dedupeEndpoints(raw)
	return res, nil
}

// ExtractParsed extracts endpoints from a pre-parsed asset and resolver so
// callers scanning multiple detectors parse each file only once.
func ExtractParsed(asset collect.Asset, parsed *jsast.ParseResult, resolver *jsast.Resolver, lim limits.Limits) []Endpoint {
	if parsed == nil || len(asset.Content) == 0 {
		return nil
	}
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	if parsed.Fallback || parsed.Program == nil {
		return extractFromTokens(parsed, asset, lim.MaxSnippetBytes)
	}
	if resolver == nil {
		resolver = jsast.NewResolver(parsed.Program, lim.MaxASTDepth)
	}
	return extractFromASTWithResolver(parsed, resolver, asset, lim)
}

// Dedupe merges raw endpoints globally by (method, url), combining locations,
// params, and headers while preserving highest confidence and AST attribution.
func Dedupe(raw []Endpoint) []Endpoint {
	return dedupeEndpoints(raw)
}

func extractFromASTWithResolver(parsed *jsast.ParseResult, resolver *jsast.Resolver, asset collect.Asset, lim limits.Limits) []Endpoint {
	baseURL := detectBaseURL(parsed.Program, resolver, lim.MaxASTDepth)

	var out []Endpoint
	emittedNodes := make(map[ast.Node]bool)

	record := func(node ast.Node, method, rawURL string, conf int, rule, extraction string, params, headers []string, allowJS bool) {
		rawURL = strings.TrimSpace(rawURL)
		if isNoise(rawURL, allowJS) {
			return
		}
		norm, qp := normalizeEndpoint(rawURL)
		if norm == "" || isNoise(norm, allowJS) {
			return
		}
		if !allowJS && isStaticAssetPath(norm) {
			return
		}
		line, col := parsed.NodeLineCol(node)
		allParams := uniqueSorted(append(qp, params...))
		allHeaders := uniqueSorted(headers)
		resolved := resolveAgainstBase(norm, baseURL)

		out = append(out, Endpoint{
			URL:           norm,
			ResolvedURL:   resolved,
			Method:        strings.ToUpper(strings.TrimSpace(method)),
			Params:        allParams,
			Headers:       allHeaders,
			SourceURL:     asset.URL,
			Line:          line,
			Column:        col,
			Context:       parsed.Snippet(line, lim.MaxSnippetBytes),
			Confidence:    clampConf(conf),
			Extraction:    extraction,
			RuleID:        rule,
			FromSourceMap: asset.FromSourceMap,
			ArchivedAt:    asset.ArchivedAt,
		})
	}

	jsast.Walk(parsed.Program, lim.MaxASTDepth, func(n ast.Node, _ int) bool {
		switch node := n.(type) {
		case *ast.CallExpression:
			handleCallExpr(node, resolver, record, emittedNodes)
		case *ast.NewExpression:
			handleNewExpr(node, resolver, record, emittedNodes)
		case *ast.ObjectLiteral:
			handleRouteObject(node, resolver, record, emittedNodes)
		case *ast.StringLiteral:
			if emittedNodes[node] {
				return true
			}
			val := node.Value.String()
			if ops := extractGraphQLOps(val); len(ops) > 0 {
				for _, op := range ops {
					record(node, "GRAPHQL", op, 84, "endpoint-graphql-op", "ast", nil, nil, false)
				}
				return true
			}
			if ok, conf := isPlainAPIString(val); ok {
				method := "ANY"
				if strings.HasPrefix(strings.ToLower(val), "ws://") || strings.HasPrefix(strings.ToLower(val), "wss://") {
					method = "WS"
				}
				record(node, method, val, conf, "endpoint-string-heuristic", "heuristic", nil, nil, false)
			}
		case *ast.TemplateLiteral:
			if emittedNodes[node] {
				return true
			}
			// Check raw GraphQL template tags (e.g. gql`query GetUser { ... }`).
			var joined strings.Builder
			for _, elem := range node.Elements {
				joined.WriteString(elem.Parsed.String())
				joined.WriteByte(' ')
			}
			if ops := extractGraphQLOps(joined.String()); len(ops) > 0 {
				for _, op := range ops {
					record(node, "GRAPHQL", op, 88, "endpoint-graphql-op", "ast", nil, nil, false)
				}
				return true
			}
			if node.Tag == nil {
				if val, _, ok := resolver.Resolve(node); ok {
					if ok2, conf := isPlainAPIString(val); ok2 {
						record(node, "ANY", val, conf-5, "endpoint-template-heuristic", "heuristic", nil, nil, false)
					}
				}
			}
		}
		return true
	})

	return out
}

type recordFn func(node ast.Node, method, rawURL string, conf int, rule, extraction string, params, headers []string, allowJS bool)

func handleCallExpr(call *ast.CallExpression, resolver *jsast.Resolver, record recordFn, emitted map[ast.Node]bool) {
	if len(call.ArgumentList) == 0 {
		return
	}

	// Dynamic import("...").
	if id, ok := call.Callee.(*ast.Identifier); ok && id.Name.String() == "import" {
		if val, _, ok := resolver.Resolve(call.ArgumentList[0]); ok {
			emitted[call.ArgumentList[0]] = true
			record(call, "IMPORT", val, 82, "endpoint-import", "ast", nil, nil, true)
		}
		return
	}

	// Bare identifier calls: fetch, axios, ky, got, superagent, request.
	if id, ok := call.Callee.(*ast.Identifier); ok {
		name := id.Name.String()
		switch name {
		case "fetch":
			urlArg := call.ArgumentList[0]
			method, params, headers := "GET", []string(nil), []string(nil)
			if len(call.ArgumentList) > 1 {
				m, p, h := parseRequestOptions(call.ArgumentList[1], resolver)
				if m != "" {
					method = m
				}
				params, headers = p, h
			}
			if val, exact, ok := resolver.Resolve(urlArg); ok {
				emitted[urlArg] = true
				conf := 92
				if !exact {
					conf = 84
				}
				record(call, method, val, conf, "endpoint-fetch", "ast", params, headers, false)
			}
		case "axios":
			if obj, ok := call.ArgumentList[0].(*ast.ObjectLiteral); ok {
				handleConfigCall(call, obj, resolver, "GET", "endpoint-axios", 92, record, emitted)
			} else if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok {
				emitted[call.ArgumentList[0]] = true
				method, params, headers := "GET", []string(nil), []string(nil)
				if len(call.ArgumentList) > 1 {
					if m, p, h := parseRequestOptions(call.ArgumentList[1], resolver); m != "" {
						method, params, headers = m, p, h
					} else {
						params, headers = p, h
					}
				}
				record(call, method, val, confOr(exact, 90, 82), "endpoint-axios", "ast", params, headers, false)
			}
		case "ky", "got":
			urlArg := call.ArgumentList[0]
			method, params, headers := "GET", []string(nil), []string(nil)
			if len(call.ArgumentList) > 1 {
				m, p, h := parseRequestOptions(call.ArgumentList[1], resolver)
				if m != "" {
					method = m
				}
				params, headers = p, h
			}
			if val, exact, ok := resolver.Resolve(urlArg); ok {
				emitted[urlArg] = true
				record(call, method, val, confOr(exact, 90, 82), "endpoint-"+name, "ast", params, headers, false)
			}
		}
		return
	}

	// Member calls: axios.get, $.ajax, xhr.open, navigator.sendBeacon, app.get, router.post, ky.post, etc.
	dot, ok := call.Callee.(*ast.DotExpression)
	if !ok {
		return
	}
	prop := dot.Identifier.Name.String()
	propLower := strings.ToLower(prop)
	recv := receiverName(dot.Left)
	recvLower := strings.ToLower(recv)

	switch {
	case recv == "navigator" && prop == "sendBeacon":
		if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok {
			emitted[call.ArgumentList[0]] = true
			record(call, "POST", val, confOr(exact, 92, 84), "endpoint-sendbeacon", "ast", nil, nil, false)
		}
	case prop == "open" && len(call.ArgumentList) >= 2:
		m, mExact, mok := resolver.Resolve(call.ArgumentList[0])
		u, exact, uok := resolver.Resolve(call.ArgumentList[1])
		if mok && mExact && uok && isHTTPMethodWord(m) && (strings.HasPrefix(u, "/") || strings.Contains(u, "://")) {
			emitted[call.ArgumentList[0]] = true
			emitted[call.ArgumentList[1]] = true
			conf := confOr(exact, 88, 80)
			if strings.Contains(recvLower, "xhr") || strings.Contains(recvLower, "request") || recv == "req" {
				conf = confOr(exact, 92, 84)
			}
			record(call, strings.ToUpper(m), u, conf, "endpoint-xhr", "ast", nil, nil, false)
		}
	case (recv == "$" || recv == "jQuery") && prop == "ajax":
		if obj, ok := call.ArgumentList[0].(*ast.ObjectLiteral); ok {
			handleConfigCall(call, obj, resolver, "GET", "endpoint-jquery-ajax", 90, record, emitted)
		} else if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok {
			emitted[call.ArgumentList[0]] = true
			record(call, "GET", val, confOr(exact, 88, 80), "endpoint-jquery-ajax", "ast", nil, nil, false)
		}
	case (recv == "$" || recv == "jQuery") && (prop == "get" || prop == "post" || prop == "getJSON"):
		method := "GET"
		if prop == "post" {
			method = "POST"
		}
		if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok {
			emitted[call.ArgumentList[0]] = true
			var params []string
			if len(call.ArgumentList) > 1 {
				params = extractObjectKeys(call.ArgumentList[1])
			}
			record(call, method, val, confOr(exact, 88, 80), "endpoint-jquery", "ast", params, nil, false)
		}
	case recvLower == "axios" && propLower == "request":
		if obj, ok := call.ArgumentList[0].(*ast.ObjectLiteral); ok {
			handleConfigCall(call, obj, resolver, "GET", "endpoint-axios", 92, record, emitted)
		}
	default:
		method, isMethod := httpMethods[propLower]
		if !isMethod {
			return
		}
		switch {
		case recvLower == "axios" || recvLower == "ky" || recvLower == "got" || recvLower == "superagent" || recvLower == "request":
			if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok {
				emitted[call.ArgumentList[0]] = true
				var params, headers []string
				if len(call.ArgumentList) > 1 {
					_, p, h := parseRequestOptions(call.ArgumentList[1], resolver)
					params, headers = p, h
					if len(params) == 0 {
						params = extractObjectKeys(call.ArgumentList[1])
					}
				}
				record(call, method, val, confOr(exact, 92, 84), "endpoint-"+recvLower, "ast", params, headers, false)
			}
		case recvLower == "app" || recvLower == "router" || strings.HasSuffix(recvLower, "router"):
			if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok && strings.HasPrefix(val, "/") {
				emitted[call.ArgumentList[0]] = true
				record(call, method, val, confOr(exact, 86, 78), "endpoint-express-route", "ast", nil, nil, false)
			}
		case recvLower == "api" || recvLower == "http" || recvLower == "client" || recvLower == "httpclient" || strings.HasSuffix(recvLower, "api"):
			if val, exact, ok := resolver.Resolve(call.ArgumentList[0]); ok && (strings.HasPrefix(val, "/") || strings.Contains(val, "://")) {
				emitted[call.ArgumentList[0]] = true
				var params, headers []string
				if len(call.ArgumentList) > 1 {
					_, p, h := parseRequestOptions(call.ArgumentList[1], resolver)
					params, headers = p, h
				}
				record(call, method, val, confOr(exact, 84, 76), "endpoint-http-client", "ast", params, headers, false)
			}
		}
	}
}

func handleConfigCall(call *ast.CallExpression, obj *ast.ObjectLiteral, resolver *jsast.Resolver, defaultMethod, rule string, baseConf int, record recordFn, emitted map[ast.Node]bool) {
	urlExpr := findObjProp(obj, "url")
	if urlExpr == nil {
		return
	}
	val, exact, ok := resolver.Resolve(urlExpr)
	if !ok {
		return
	}
	emitted[urlExpr] = true
	method, params, headers := parseRequestOptions(obj, resolver)
	if method == "" {
		method = defaultMethod
	}
	record(call, method, val, confOr(exact, baseConf, baseConf-8), rule, "ast", params, headers, false)
}

func handleNewExpr(ne *ast.NewExpression, resolver *jsast.Resolver, record recordFn, emitted map[ast.Node]bool) {
	if len(ne.ArgumentList) == 0 {
		return
	}
	name := ""
	switch c := ne.Callee.(type) {
	case *ast.Identifier:
		name = c.Name.String()
	case *ast.DotExpression:
		name = c.Identifier.Name.String()
	}
	switch name {
	case "WebSocket":
		if val, exact, ok := resolver.Resolve(ne.ArgumentList[0]); ok {
			emitted[ne.ArgumentList[0]] = true
			record(ne, "WS", val, confOr(exact, 92, 84), "endpoint-websocket", "ast", nil, nil, false)
		}
	case "EventSource":
		if val, exact, ok := resolver.Resolve(ne.ArgumentList[0]); ok {
			emitted[ne.ArgumentList[0]] = true
			record(ne, "SSE", val, confOr(exact, 90, 82), "endpoint-eventsource", "ast", nil, nil, false)
		}
	}
}

func handleRouteObject(obj *ast.ObjectLiteral, resolver *jsast.Resolver, record recordFn, emitted map[ast.Node]bool) {
	pathExpr := findObjProp(obj, "path")
	if pathExpr == nil {
		return
	}
	// Require a sibling router marker so random `{ path: "..." }` config objects
	// don't flood results.
	if findObjProp(obj, "element") == nil &&
		findObjProp(obj, "component") == nil &&
		findObjProp(obj, "components") == nil &&
		findObjProp(obj, "loadChildren") == nil &&
		findObjProp(obj, "loadComponent") == nil &&
		findObjProp(obj, "redirectTo") == nil &&
		findObjProp(obj, "children") == nil {
		return
	}
	val, exact, ok := resolver.Resolve(pathExpr)
	if !ok || val == "" || val == "*" || val == "/" {
		return
	}
	emitted[pathExpr] = true
	if !strings.HasPrefix(val, "/") {
		val = "/" + val
	}
	record(obj, "ROUTE", val, confOr(exact, 74, 66), "endpoint-route-def", "ast", nil, nil, false)
}

func parseRequestOptions(expr ast.Expression, resolver *jsast.Resolver) (method string, params []string, headers []string) {
	obj, ok := expr.(*ast.ObjectLiteral)
	if !ok {
		return "", nil, nil
	}
	for _, prop := range obj.Value {
		pk, ok := prop.(*ast.PropertyKeyed)
		if !ok {
			continue
		}
		key := strings.ToLower(jsast.PropertyKeyName(pk.Key))
		switch key {
		case "method", "type":
			if val, exact, ok := resolver.Resolve(pk.Value); ok && exact && isHTTPMethodWord(val) {
				method = strings.ToUpper(val)
			}
		case "headers":
			headers = append(headers, extractObjectKeys(pk.Value)...)
		case "params", "searchparams", "data", "json":
			params = append(params, extractObjectKeys(pk.Value)...)
		case "body":
			if k := extractObjectKeys(pk.Value); len(k) > 0 {
				params = append(params, k...)
			} else if call, ok := pk.Value.(*ast.CallExpression); ok && len(call.ArgumentList) > 0 {
				// JSON.stringify({ email, password })
				if dot, ok := call.Callee.(*ast.DotExpression); ok && dot.Identifier.Name.String() == "stringify" {
					params = append(params, extractObjectKeys(call.ArgumentList[0])...)
				}
			}
		}
	}
	return method, uniqueSorted(params), uniqueSorted(headers)
}

func detectBaseURL(prog *ast.Program, resolver *jsast.Resolver, maxDepth int) string {
	// 1. axios.create({ baseURL: "..." })
	var found string
	jsast.Walk(prog, maxDepth, func(n ast.Node, _ int) bool {
		if found != "" {
			return false
		}
		if call, ok := n.(*ast.CallExpression); ok && len(call.ArgumentList) > 0 {
			if dot, ok := call.Callee.(*ast.DotExpression); ok && dot.Identifier.Name.String() == "create" {
				if obj, ok := call.ArgumentList[0].(*ast.ObjectLiteral); ok {
					if bExpr := findObjProp(obj, "baseURL"); bExpr != nil {
						if val, exact, ok := resolver.Resolve(bExpr); ok && exact && strings.HasPrefix(strings.ToLower(val), "http") {
							found = val
							return false
						}
					}
				}
			}
		}
		return true
	})
	if found != "" {
		return found
	}
	// 2. const API_BASE = "https://..."
	for name, val := range resolver.AllStrings() {
		if reBaseConstName.MatchString(name) && strings.HasPrefix(strings.ToLower(val), "http") {
			return val
		}
	}
	// 3. Minified bundles: infer base URL when a string constant holding an
	// http(s) origin/prefix is concatenated in a fetch/axios/ky/got call.
	jsast.Walk(prog, maxDepth, func(n ast.Node, _ int) bool {
		if found != "" {
			return false
		}
		call, ok := n.(*ast.CallExpression)
		if !ok || len(call.ArgumentList) == 0 {
			return true
		}
		id, ok := call.Callee.(*ast.Identifier)
		if !ok {
			return true
		}
		switch id.Name.String() {
		case "fetch", "axios", "ky", "got":
			if bin, ok := call.ArgumentList[0].(*ast.BinaryExpression); ok && bin.Operator.String() == "+" {
				if lv, lexact, lok := resolver.Resolve(bin.Left); lok && lexact && strings.HasPrefix(strings.ToLower(lv), "http") {
					found = lv
					return false
				}
			}
		}
		return true
	})
	return found
}

func extractFromTokens(parsed *jsast.ParseResult, asset collect.Asset, maxSnippet int) []Endpoint {
	var out []Endpoint
	toks := parsed.Tokens
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		// Check known call keywords followed by `(` and a string/template token.
		if tok.Kind == jsast.TokenIdent {
			if hint, ok := fallbackCallHints[tok.Value]; ok {
				if i+2 < len(toks) && toks[i+1].Value == "(" && (toks[i+2].Kind == jsast.TokenString || toks[i+2].Kind == jsast.TokenTemplate) {
					val := toks[i+2].Value
					allowJS := tok.Value == "import"
					if !isNoise(val, allowJS) {
						norm, qp := normalizeEndpoint(val)
						out = append(out, Endpoint{
							URL:           norm,
							Method:        hint.method,
							Params:        uniqueSorted(qp),
							SourceURL:     asset.URL,
							Line:          tok.Line,
							Column:        tok.Column,
							Context:       parsed.Snippet(tok.Line, maxSnippet),
							Confidence:    hint.conf - 10,
							Extraction:    "heuristic",
							RuleID:        hint.rule + "-fallback",
							FromSourceMap: asset.FromSourceMap,
							ArchivedAt:    asset.ArchivedAt,
						})
						i += 2
						continue
					}
				}
			}
		}
		if tok.Kind == jsast.TokenString || tok.Kind == jsast.TokenTemplate {
			if ops := extractGraphQLOps(tok.Value); len(ops) > 0 {
				for _, op := range ops {
					out = append(out, Endpoint{
						URL:           op,
						Method:        "GRAPHQL",
						SourceURL:     asset.URL,
						Line:          tok.Line,
						Column:        tok.Column,
						Context:       parsed.Snippet(tok.Line, maxSnippet),
						Confidence:    75,
						Extraction:    "heuristic",
						RuleID:        "endpoint-graphql-op-fallback",
						FromSourceMap: asset.FromSourceMap,
						ArchivedAt:    asset.ArchivedAt,
					})
				}
				continue
			}
			if ok, conf := isPlainAPIString(tok.Value); ok {
				norm, qp := normalizeEndpoint(tok.Value)
				out = append(out, Endpoint{
					URL:           norm,
					Method:        "ANY",
					Params:        uniqueSorted(qp),
					SourceURL:     asset.URL,
					Line:          tok.Line,
					Column:        tok.Column,
					Context:       parsed.Snippet(tok.Line, maxSnippet),
					Confidence:    conf - 5,
					Extraction:    "heuristic",
					RuleID:        "endpoint-string-fallback",
					FromSourceMap: asset.FromSourceMap,
					ArchivedAt:    asset.ArchivedAt,
				})
			}
		}
	}
	return out
}

func dedupeEndpoints(in []Endpoint) []Endpoint {
	type key struct {
		method string
		url    string
	}
	idxMap := make(map[key]int, len(in))
	out := make([]Endpoint, 0, len(in))

	for _, ep := range in {
		k := key{method: ep.Method, url: ep.URL}
		loc := Location{
			SourceURL:     ep.SourceURL,
			Line:          ep.Line,
			Column:        ep.Column,
			FromSourceMap: ep.FromSourceMap,
			ArchivedAt:    ep.ArchivedAt,
		}
		if idx, exists := idxMap[k]; exists {
			cur := &out[idx]
			if ep.Confidence > cur.Confidence || (ep.Extraction == "ast" && cur.Extraction != "ast") {
				cur.Confidence = ep.Confidence
				cur.Extraction = ep.Extraction
				cur.RuleID = ep.RuleID
				cur.SourceURL = ep.SourceURL
				cur.Line = ep.Line
				cur.Column = ep.Column
				cur.Context = ep.Context
			}
			if cur.ResolvedURL == "" && ep.ResolvedURL != "" {
				cur.ResolvedURL = ep.ResolvedURL
			}
			if cur.ArchivedAt == "" && ep.ArchivedAt != "" {
				cur.ArchivedAt = ep.ArchivedAt
			}
			cur.FromSourceMap = cur.FromSourceMap || ep.FromSourceMap
			cur.Params = uniqueSorted(append(cur.Params, ep.Params...))
			cur.Headers = uniqueSorted(append(cur.Headers, ep.Headers...))
			if !slices.Contains(cur.Locations, loc) {
				cur.Locations = append(cur.Locations, loc)
			}
			continue
		}
		ep.Locations = []Location{loc}
		idxMap[k] = len(out)
		out = append(out, ep)
	}

	slices.SortFunc(out, func(a, b Endpoint) int {
		if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
			return c
		}
		if c := cmp.Compare(a.URL, b.URL); c != 0 {
			return c
		}
		return cmp.Compare(a.Method, b.Method)
	})
	return out
}

// ToFindings converts extracted Endpoints into output.Finding records.
func ToFindings(eps []Endpoint) []output.Finding {
	findings := make([]output.Finding, 0, len(eps))
	for _, ep := range eps {
		locs := make([]output.Location, 0, len(ep.Locations))
		for _, l := range ep.Locations {
			locs = append(locs, output.Location{
				SourceURL:     l.SourceURL,
				Line:          l.Line,
				Column:        l.Column,
				FromSourceMap: l.FromSourceMap,
				ArchivedAt:    l.ArchivedAt,
			})
		}
		val := ep.URL
		if ep.ResolvedURL != "" {
			val = ep.ResolvedURL
		}
		sev := output.SeverityInfo
		if strings.Contains(strings.ToLower(ep.URL), "/admin") || strings.Contains(strings.ToLower(ep.URL), "/internal") {
			sev = output.SeverityLow
		}
		findings = append(findings, output.Finding{
			Type:          "endpoint",
			Severity:      sev,
			Confidence:    ep.Confidence,
			Value:         val,
			Method:        ep.Method,
			ResolvedURL:   ep.ResolvedURL,
			Params:        ep.Params,
			Headers:       ep.Headers,
			Extraction:    ep.Extraction,
			SourceURL:     ep.SourceURL,
			Line:          ep.Line,
			Column:        ep.Column,
			Context:       ep.Context,
			RuleID:        ep.RuleID,
			FromSourceMap: ep.FromSourceMap,
			ArchivedAt:    ep.ArchivedAt,
			Locations:     locs,
		})
	}
	return findings
}

func extractGraphQLOps(s string) []string {
	matches := reGraphQLOp.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.ToLower(m[1])+":"+m[2])
	}
	return out
}

func findObjProp(obj *ast.ObjectLiteral, name string) ast.Expression {
	for _, prop := range obj.Value {
		if pk, ok := prop.(*ast.PropertyKeyed); ok {
			if strings.EqualFold(jsast.PropertyKeyName(pk.Key), name) {
				return pk.Value
			}
		}
	}
	return nil
}

func extractObjectKeys(expr ast.Expression) []string {
	obj, ok := expr.(*ast.ObjectLiteral)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(obj.Value))
	for _, prop := range obj.Value {
		if pk, ok := prop.(*ast.PropertyKeyed); ok {
			if k := jsast.PropertyKeyName(pk.Key); k != "" {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

func receiverName(expr ast.Expression) string {
	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name.String()
	case *ast.DotExpression:
		return e.Identifier.Name.String()
	default:
		return ""
	}
}

func isHTTPMethodWord(s string) bool {
	_, ok := httpMethods[strings.ToLower(strings.TrimSpace(s))]
	return ok
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func confOr(exact bool, hi, lo int) int {
	if exact {
		return hi
	}
	return lo
}

func clampConf(c int) int {
	if c < 0 {
		return 0
	}
	if c > 100 {
		return 100
	}
	return c
}
