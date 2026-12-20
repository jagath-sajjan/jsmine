package chunks

import (
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

const maxASTDepth = 128

// ExtractResult holds reconstructed chunk URLs and whether AST parsing fell
// back to pattern matching.
type ExtractResult struct {
	URLs         []string
	UsedFallback bool
}

var (
	reWebpackP     = regexp.MustCompile(`(?:\b__webpack_require__\b|\b[a-zA-Z_$][\w$]*)\.p\s*=\s*["']([^"'\r\n]{0,200})["']`)
	reWebpackU     = regexp.MustCompile(`\.u\s*=\s*(?:function\s*\([^)]*\)\s*\{([^}]{1,1000})\}|\([^)]*\)\s*=>\s*([^\r\n;]{1,1000}))`)
	reObjEntry     = regexp.MustCompile(`(?:["']?([a-zA-Z0-9_.-]+)["']?)\s*:\s*["']([a-zA-Z0-9_./-]+)["']`)
	reQuotedJS     = regexp.MustCompile(`["']([^"'\r\n]{1,240}\.(?:js|mjs|cjs))["']`)
	reViteMapDeps  = regexp.MustCompile(`__vite__mapDeps\s*=`)
	reNextChunk    = regexp.MustCompile(`["']((?:/)?_next/static/chunks/[^"'\r\n]+?\.(?:js|mjs))["']`)
	reNextStatic   = regexp.MustCompile(`["']((?:/)?static/chunks/[^"'\r\n]+?\.(?:js|mjs))["']`)
	reEsbuildChunk = regexp.MustCompile(`["'](\.{0,2}/[^"'\r\n]*chunk-[a-zA-Z0-9_-]+\.(?:js|mjs))["']`)
	reImportMeta   = regexp.MustCompile(`new\s+URL\s*\(\s*["']([^"'\r\n]+?\.(?:js|mjs|cjs))["']\s*,\s*import\.meta\.url\s*\)`)
)

// Extract reconstructs lazy-loaded chunk URLs from a JS runtime or manifest
// asset. It parses the JS AST with goja/parser when possible and falls back to
// RE2-safe patterns when parsing fails.
func Extract(body []byte, baseURL *url.URL) ExtractResult {
	res := ExtractResult{}
	if len(body) == 0 || baseURL == nil {
		return res
	}
	src := string(body)

	// Fast guard: avoid spending AST parse time on files with zero bundler hints.
	if !hasBundlerHint(src) {
		return res
	}

	seen := make(map[string]struct{})
	add := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || !looksLikeJS(ref) {
			return
		}
		parsed, err := url.Parse(ref)
		if err != nil {
			return
		}
		resolved := baseURL.ResolveReference(parsed)
		scheme := strings.ToLower(resolved.Scheme)
		if scheme != "http" && scheme != "https" {
			return
		}
		resolved.Fragment = ""
		u := resolved.String()
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		res.URLs = append(res.URLs, u)
	}

	prog, err := parser.ParseFile(nil, baseURL.Path, src, 0)
	if err != nil {
		res.UsedFallback = true
		extractFallback(src, baseURL, add)
		return res
	}

	extractFromAST(prog, baseURL, add)
	// Supplement AST results with generic Next/esbuild/import.meta scans so
	// minified/unusual idioms still resolve cleanly.
	extractManifestPatterns(src, baseURL, add)
	return res
}

func hasBundlerHint(src string) bool {
	return strings.Contains(src, "__webpack_require__") ||
		strings.Contains(src, ".u=") || strings.Contains(src, ".u =") ||
		strings.Contains(src, "__vite__mapDeps") ||
		strings.Contains(src, "import.meta.url") ||
		strings.Contains(src, "__BUILD_MANIFEST") ||
		strings.Contains(src, "_next/static/") ||
		strings.Contains(src, "static/chunks/") ||
		strings.Contains(src, "parcelRequire") ||
		strings.Contains(src, "chunk-")
}

func extractFromAST(prog *ast.Program, baseURL *url.URL, add func(string)) {
	publicPaths := make(map[string]string) // receiver identifier -> publicPath
	var chunkFns []struct {
		recv string
		fn   *ast.FunctionLiteral
	}
	var arrowFns []struct {
		recv string
		fn   *ast.ArrowFunctionLiteral
	}

	walkAST(prog, 0, func(node ast.Node) {
		assign, ok := node.(*ast.AssignExpression)
		if !ok {
			return
		}
		dot, ok := assign.Left.(*ast.DotExpression)
		if !ok {
			return
		}
		prop := dot.Identifier.Name.String()
		recv := ""
		if id, ok := dot.Left.(*ast.Identifier); ok {
			recv = id.Name.String()
		}

		switch prop {
		case "p":
			if lit, ok := assign.Right.(*ast.StringLiteral); ok {
				if recv != "" {
					publicPaths[recv] = lit.Value.String()
				}
			}
		case "u":
			switch fn := assign.Right.(type) {
			case *ast.FunctionLiteral:
				chunkFns = append(chunkFns, struct {
					recv string
					fn   *ast.FunctionLiteral
				}{recv: recv, fn: fn})
			case *ast.ArrowFunctionLiteral:
				arrowFns = append(arrowFns, struct {
					recv string
					fn   *ast.ArrowFunctionLiteral
				}{recv: recv, fn: fn})
			}
		case "__BUILD_MANIFEST":
			collectStringJS(assign.Right, 0, func(s string) {
				add(normalizeNextChunkPath(s))
			})
		}

		// Handle __vite__mapDeps = (i, m=..., d=(m.f || (m.f = [...]))) => ...
		if leftID, ok := assign.Left.(*ast.Identifier); ok && leftID.Name.String() == "__vite__mapDeps" {
			collectStringJS(assign.Right, 0, add)
		}
	})

	for _, item := range chunkFns {
		pp := publicPaths[item.recv]
		for _, ref := range evalWebpackChunkFunc(item.fn.Body) {
			add(joinPublicPath(pp, ref))
		}
	}
	for _, item := range arrowFns {
		pp := publicPaths[item.recv]
		for _, ref := range evalWebpackArrowBody(item.fn.Body) {
			add(joinPublicPath(pp, ref))
		}
	}

	// Also catch `const __vite__mapDeps = ...` (VariableExpression / Binding).
	walkAST(prog, 0, func(node ast.Node) {
		binding, ok := node.(*ast.Binding)
		if !ok {
			return
		}
		if id, ok := binding.Target.(*ast.Identifier); ok && id.Name.String() == "__vite__mapDeps" {
			collectStringJS(binding.Initializer, 0, add)
		}
	})

	// Handle `parcelRequire` manifest calls.
	walkAST(prog, 0, func(node ast.Node) {
		call, ok := node.(*ast.CallExpression)
		if !ok {
			return
		}
		if id, ok := call.Callee.(*ast.Identifier); ok && id.Name.String() == "parcelRequire" {
			for _, arg := range call.ArgumentList {
				collectStringJS(arg, 0, add)
			}
		}
	})
	_ = baseURL
}

func evalWebpackChunkFunc(body *ast.BlockStatement) []string {
	if body == nil {
		return nil
	}
	var out []string
	walkAST(body, 0, func(node ast.Node) {
		if ret, ok := node.(*ast.ReturnStatement); ok && ret.Argument != nil {
			out = append(out, evalChunkExpr(ret.Argument)...)
		}
	})
	return out
}

func evalWebpackArrowBody(body ast.ConciseBody) []string {
	if body == nil {
		return nil
	}
	switch b := body.(type) {
	case *ast.ExpressionBody:
		return evalChunkExpr(b.Expression)
	case *ast.BlockStatement:
		return evalWebpackChunkFunc(b)
	default:
		return nil
	}
}

// evalChunkExpr symbolically evaluates webpack chunk filename expressions of
// the form `"prefix/" + ({id: "name"}[e] || e) + "." + {id: "hash"}[e] + ".js"`.
func evalChunkExpr(expr ast.Expression) []string {
	parts := flattenConcat(expr)
	if len(parts) == 0 {
		return nil
	}

	maps := make([]map[string]string, 0, len(parts))
	ids := make(map[string]struct{})
	for _, p := range parts {
		m := extractChunkLookupMap(p)
		maps = append(maps, m)
		for k := range m {
			ids[k] = struct{}{}
		}
	}
	if len(ids) == 0 {
		return nil
	}

	var out []string
	for id := range ids {
		var b strings.Builder
		valid := true
		for i, p := range parts {
			if lit, ok := p.(*ast.StringLiteral); ok {
				b.WriteString(lit.Value.String())
				continue
			}
			if m := maps[i]; len(m) > 0 {
				if v, ok := m[id]; ok {
					b.WriteString(v)
				} else if hasFallbackToID(p) {
					b.WriteString(id)
				} else {
					valid = false
					break
				}
				continue
			}
			if _, ok := p.(*ast.Identifier); ok {
				b.WriteString(id)
				continue
			}
			valid = false
			break
		}
		if valid {
			candidate := b.String()
			if looksLikeJS(candidate) {
				out = append(out, candidate)
			}
		}
	}
	return out
}

func flattenConcat(expr ast.Expression) []ast.Expression {
	if expr == nil {
		return nil
	}
	if bin, ok := expr.(*ast.BinaryExpression); ok && bin.Operator.String() == "+" {
		return append(flattenConcat(bin.Left), flattenConcat(bin.Right)...)
	}
	return []ast.Expression{expr}
}

func extractChunkLookupMap(expr ast.Expression) map[string]string {
	// Unwrap `({101:"admin"}[e] || e)`
	if bin, ok := expr.(*ast.BinaryExpression); ok && bin.Operator.String() == "||" {
		if m := extractChunkLookupMap(bin.Left); len(m) > 0 {
			return m
		}
	}
	br, ok := expr.(*ast.BracketExpression)
	if !ok {
		return nil
	}
	obj, ok := br.Left.(*ast.ObjectLiteral)
	if !ok {
		return nil
	}
	m := make(map[string]string, len(obj.Value))
	for _, prop := range obj.Value {
		pk, ok := prop.(*ast.PropertyKeyed)
		if !ok {
			continue
		}
		val, ok := pk.Value.(*ast.StringLiteral)
		if !ok {
			continue
		}
		key := ""
		switch k := pk.Key.(type) {
		case *ast.StringLiteral:
			key = k.Value.String()
		case *ast.NumberLiteral:
			key = k.Literal
		case *ast.Identifier:
			key = k.Name.String()
		}
		if key != "" {
			m[key] = val.Value.String()
		}
	}
	return m
}

func hasFallbackToID(expr ast.Expression) bool {
	bin, ok := expr.(*ast.BinaryExpression)
	if !ok || bin.Operator.String() != "||" {
		return false
	}
	_, ok = bin.Right.(*ast.Identifier)
	return ok
}

func collectStringJS(node ast.Node, depth int, add func(string)) {
	if node == nil || depth > maxASTDepth {
		return
	}
	walkAST(node, depth, func(n ast.Node) {
		if lit, ok := n.(*ast.StringLiteral); ok {
			val := lit.Value.String()
			if looksLikeJS(val) {
				add(val)
			}
		}
	})
}

func extractFallback(src string, baseURL *url.URL, add func(string)) {
	pp := ""
	if m := reWebpackP.FindStringSubmatch(src); m != nil {
		pp = m[1]
	}
	for _, m := range reWebpackU.FindAllStringSubmatch(src, -1) {
		body := m[1]
		if body == "" {
			body = m[2]
		}
		// Collect quoted literals and map entries inside `.u`.
		var names = make(map[string]string)
		for _, em := range reObjEntry.FindAllStringSubmatch(body, -1) {
			names[em[1]] = em[2]
		}
		for _, qm := range reQuotedJS.FindAllStringSubmatch(body, -1) {
			add(joinPublicPath(pp, qm[1]))
		}
		_ = names
	}
	if reViteMapDeps.MatchString(src) {
		for _, qm := range reQuotedJS.FindAllStringSubmatch(src, -1) {
			add(qm[1])
		}
	}
	extractManifestPatterns(src, baseURL, add)
}

func extractManifestPatterns(src string, _ *url.URL, add func(string)) {
	for _, m := range reImportMeta.FindAllStringSubmatch(src, -1) {
		add(m[1])
	}
	for _, m := range reNextChunk.FindAllStringSubmatch(src, -1) {
		add(normalizeNextChunkPath(m[1]))
	}
	if strings.Contains(src, "__BUILD_MANIFEST") {
		for _, m := range reNextStatic.FindAllStringSubmatch(src, -1) {
			add(normalizeNextChunkPath(m[1]))
		}
	}
	for _, m := range reEsbuildChunk.FindAllStringSubmatch(src, -1) {
		add(m[1])
	}
}

func normalizeNextChunkPath(p string) string {
	s := strings.TrimSpace(p)
	if strings.HasPrefix(s, "static/chunks/") {
		return "/_next/" + s
	}
	if strings.HasPrefix(s, "/static/chunks/") {
		return "/_next" + s
	}
	return s
}

func joinPublicPath(publicPath, chunk string) string {
	if publicPath == "" || strings.HasPrefix(chunk, "/") || strings.Contains(chunk, "://") {
		return chunk
	}
	if strings.HasSuffix(publicPath, "/") {
		return publicPath + strings.TrimPrefix(chunk, "./")
	}
	return publicPath + "/" + strings.TrimPrefix(chunk, "./")
}

func looksLikeJS(raw string) bool {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "?#"); idx != -1 {
		s = s[:idx]
	}
	ext := strings.ToLower(path.Ext(s))
	return ext == ".js" || ext == ".mjs" || ext == ".cjs"
}

// walkAST traverses common goja/ast node types up to maxASTDepth.
func walkAST(node ast.Node, depth int, visit func(ast.Node)) {
	if node == nil || depth > maxASTDepth {
		return
	}
	visit(node)
	next := depth + 1

	switch n := node.(type) {
	case *ast.Program:
		for _, stmt := range n.Body {
			walkAST(stmt, next, visit)
		}
	case *ast.BlockStatement:
		for _, stmt := range n.List {
			walkAST(stmt, next, visit)
		}
	case *ast.ExpressionStatement:
		walkAST(n.Expression, next, visit)
	case *ast.SequenceExpression:
		for _, e := range n.Sequence {
			walkAST(e, next, visit)
		}
	case *ast.AssignExpression:
		walkAST(n.Left, next, visit)
		walkAST(n.Right, next, visit)
	case *ast.BinaryExpression:
		walkAST(n.Left, next, visit)
		walkAST(n.Right, next, visit)
	case *ast.ConditionalExpression:
		walkAST(n.Test, next, visit)
		walkAST(n.Consequent, next, visit)
		walkAST(n.Alternate, next, visit)
	case *ast.UnaryExpression:
		walkAST(n.Operand, next, visit)
	case *ast.CallExpression:
		walkAST(n.Callee, next, visit)
		for _, arg := range n.ArgumentList {
			walkAST(arg, next, visit)
		}
	case *ast.NewExpression:
		walkAST(n.Callee, next, visit)
		for _, arg := range n.ArgumentList {
			walkAST(arg, next, visit)
		}
	case *ast.DotExpression:
		walkAST(n.Left, next, visit)
	case *ast.BracketExpression:
		walkAST(n.Left, next, visit)
		walkAST(n.Member, next, visit)
	case *ast.FunctionLiteral:
		walkAST(n.ParameterList, next, visit)
		walkAST(n.Body, next, visit)
	case *ast.ArrowFunctionLiteral:
		walkAST(n.ParameterList, next, visit)
		walkAST(n.Body, next, visit)
	case *ast.ParameterList:
		for _, p := range n.List {
			walkAST(p, next, visit)
		}
	case *ast.ExpressionBody:
		walkAST(n.Expression, next, visit)
	case *ast.ReturnStatement:
		walkAST(n.Argument, next, visit)
	case *ast.VariableStatement:
		for _, b := range n.List {
			walkAST(b, next, visit)
		}
	case *ast.LexicalDeclaration:
		for _, b := range n.List {
			walkAST(b, next, visit)
		}
	case *ast.Binding:
		walkAST(n.Target, next, visit)
		walkAST(n.Initializer, next, visit)
	case *ast.ArrayLiteral:
		for _, e := range n.Value {
			walkAST(e, next, visit)
		}
	case *ast.ObjectLiteral:
		for _, prop := range n.Value {
			if pk, ok := prop.(*ast.PropertyKeyed); ok {
				walkAST(pk.Value, next, visit)
			}
		}
	case *ast.IfStatement:
		walkAST(n.Test, next, visit)
		walkAST(n.Consequent, next, visit)
		walkAST(n.Alternate, next, visit)
	case *ast.TryStatement:
		walkAST(n.Body, next, visit)
		if n.Catch != nil {
			walkAST(n.Catch.Body, next, visit)
		}
		walkAST(n.Finally, next, visit)
	case *ast.ForStatement:
		walkAST(n.Body, next, visit)
	case *ast.WhileStatement:
		walkAST(n.Body, next, visit)
	}
}
