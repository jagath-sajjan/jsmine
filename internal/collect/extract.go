package collect

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// HTMLExtraction holds script URLs and inline script bodies discovered in an HTML document.
type HTMLExtraction struct {
	BaseURL       *url.URL
	ScriptURLs    []string
	InlineScripts []string
	LinkURLs      []string // generic <a href> / script-like links used for directory listings
}

// RE2-safe patterns for discovering further JavaScript module/worker references.
// Full AST-based extraction lands in a later phase; these fast scans keep
// Phase 2 discovery self-contained and safe against backtracking.
var (
	reDynamicImport = regexp.MustCompile(`\bimport\s*\(\s*["'\x60]([^"'\x60\r\n]+)["'\x60]\s*[,)]`)
	reStaticFrom    = regexp.MustCompile(`\b(?:import|export)\s+(?:[\s\S]{0,160}?\s+from\s+)?["']([^"'\r\n]+)["']`)
	reImportScripts = regexp.MustCompile(`\bimportScripts\s*\(([^)]{1,1000})\)`)
	reQuotedArg     = regexp.MustCompile(`["']([^"'\r\n]+)["']`)
	reSWRegister    = regexp.MustCompile(`serviceWorker\s*\.\s*register\s*\(\s*["'\x60]([^"'\x60\r\n]+)["'\x60]`)
)

// ExtractHTML parses an HTML document using golang.org/x/net/html and returns
// resolved script references, preload/modulepreload script links, and inline
// JavaScript blocks, honoring any <base href> element.
func ExtractHTML(body []byte, pageURL *url.URL) HTMLExtraction {
	res := HTMLExtraction{BaseURL: pageURL}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return res
	}

	baseSet := false
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "base":
				if !baseSet {
					if href := getAttr(n, "href"); href != "" {
						if resolved := resolveRef(pageURL, href); resolved != nil {
							res.BaseURL = resolved
							baseSet = true
						}
					}
				}
			case "script":
				scriptType := strings.ToLower(strings.TrimSpace(getAttr(n, "type")))
				if !isJavaScriptScriptType(scriptType) {
					return
				}
				if src := getAttr(n, "src"); src != "" {
					if resolved := resolveRef(res.BaseURL, src); resolved != nil {
						res.ScriptURLs = append(res.ScriptURLs, resolved.String())
					}
				} else if inline := extractText(n); strings.TrimSpace(inline) != "" {
					res.InlineScripts = append(res.InlineScripts, inline)
				}
			case "link":
				rel := strings.ToLower(getAttr(n, "rel"))
				asAttr := strings.ToLower(strings.TrimSpace(getAttr(n, "as")))
				href := getAttr(n, "href")
				if href != "" && isPreloadScriptLink(rel, asAttr) {
					if resolved := resolveRef(res.BaseURL, href); resolved != nil {
						res.ScriptURLs = append(res.ScriptURLs, resolved.String())
					}
				}
			case "a":
				if href := getAttr(n, "href"); href != "" && looksLikeJSPath(href) {
					if resolved := resolveRef(res.BaseURL, href); resolved != nil {
						res.LinkURLs = append(res.LinkURLs, resolved.String())
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return res
}

// ExtractJSRefs extracts JavaScript URL references from static/dynamic imports,
// importScripts calls, and service worker registrations, resolving them against baseURL.
func ExtractJSRefs(body []byte, baseURL *url.URL) []string {
	text := string(body)
	seen := make(map[string]struct{})
	var out []string
	add := func(spec string) {
		spec = strings.TrimSpace(spec)
		if spec == "" || strings.Contains(spec, "${") {
			return
		}
		// Skip bare package specifiers like "react" or "@scope/pkg" unless they
		// look like a path, URL, or JS filename.
		if !isResolvableJSSpecifier(spec) {
			return
		}
		resolved := resolveRef(baseURL, spec)
		if resolved == nil {
			return
		}
		u := resolved.String()
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}

	for _, m := range reDynamicImport.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reStaticFrom.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reImportScripts.FindAllStringSubmatch(text, -1) {
		for _, q := range reQuotedArg.FindAllStringSubmatch(m[1], -1) {
			add(q[1])
		}
	}
	for _, m := range reSWRegister.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	return out
}

// ExtractManifestJS extracts JavaScript asset paths from JSON manifests such as
// asset-manifest.json or manifest.json.
func ExtractManifestJS(body []byte, baseURL *url.URL) []string {
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 16 {
			return
		}
		switch x := v.(type) {
		case string:
			if looksLikeJSPath(x) {
				if resolved := resolveRef(baseURL, x); resolved != nil {
					u := resolved.String()
					if _, ok := seen[u]; !ok {
						seen[u] = struct{}{}
						out = append(out, u)
					}
				}
			}
		case []any:
			for _, elem := range x {
				walk(elem, depth+1)
			}
		case map[string]any:
			for _, elem := range x {
				walk(elem, depth+1)
			}
		}
	}
	walk(parsed, 0)
	return out
}

func isJavaScriptScriptType(scriptType string) bool {
	if scriptType == "" {
		return true
	}
	// Strip parameters such as "; charset=utf-8".
	if idx := strings.IndexByte(scriptType, ';'); idx != -1 {
		scriptType = strings.TrimSpace(scriptType[:idx])
	}
	switch scriptType {
	case "module",
		"text/javascript",
		"application/javascript",
		"text/ecmascript",
		"application/ecmascript",
		"text/jscript":
		return true
	default:
		return false
	}
}

func isPreloadScriptLink(rel, asAttr string) bool {
	for _, tok := range strings.Fields(rel) {
		if tok == "modulepreload" {
			return true
		}
		if tok == "preload" && asAttr == "script" {
			return true
		}
	}
	return false
}

func isResolvableJSSpecifier(spec string) bool {
	lower := strings.ToLower(spec)
	if strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(spec, "//") ||
		strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "./") ||
		strings.HasPrefix(spec, "../") {
		return true
	}
	return looksLikeJSPath(spec)
}

func looksLikeJSPath(raw string) bool {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "?#"); idx != -1 {
		s = s[:idx]
	}
	ext := strings.ToLower(path.Ext(s))
	return ext == ".js" || ext == ".mjs" || ext == ".cjs"
}

func resolveRef(base *url.URL, rawRef string) *url.URL {
	if base == nil {
		return nil
	}
	ref := strings.TrimSpace(rawRef)
	if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "blob:") {
		return nil
	}
	parsed, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	resolved := base.ResolveReference(parsed)
	scheme := strings.ToLower(resolved.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil
	}
	// Strip fragment so duplicate URLs differing only in #hash coalesce.
	resolved.Fragment = ""
	return resolved
}

func getAttr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func extractText(n *html.Node) string {
	var b strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
	}
	return b.String()
}
