package endpoints

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

var (
	reMultiSlash     = regexp.MustCompile(`/{2,}`)
	reDateFormat     = regexp.MustCompile(`(?i)^/?(?:y{2,4}|m{1,4}|d{1,4})(?:[/-](?:y{2,4}|m{1,4}|d{1,4})){1,3}$`)
	reParamBraced    = regexp.MustCompile(`\{[^}]+\}`)
	reColonParam     = regexp.MustCompile(`/:([a-zA-Z_][a-zA-Z0-9_]*)`)
	reAPIPathHint    = regexp.MustCompile(`(?i)^/(?:api|v\d+|graphql|gql|rest|rpc|oauth|auth|login|logout|token|register|signup|users?|admin|internal|webhooks?|upload|download|export|import|billing|payments?|orders?|settings?|account|profile|search|health|metrics|status|debug|config|ws|wss|socket|events?)(?:/|$|\?)`)
	reFullURL        = regexp.MustCompile(`(?i)^(?:https?|wss?)://[a-zA-Z0-9.-]+(?::\d+)?(?:/[^\s"'<>]*)?$`)
	reStaticExt      = regexp.MustCompile(`(?i)\.(?:css|scss|less|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|eot|otf|mp3|mp4|webm|pdf|zip|map)(?:$|\?)`)
	reMimeType       = regexp.MustCompile(`(?i)^(?:application|text|image|audio|video|font|multipart|model|message)/[a-z0-9.+-]+$`)
	reEnglishSlashes = regexp.MustCompile(`(?i)^(?:and/or|true/false|yes/no|on/off|read/write|min/max|http/https|get/post|asc/desc|day/month|month/year)$`)
)

var noiseHostSuffixes = []string{
	"w3.org",
	"schemas.xmlsoap.org",
	"schemas.openxmlformats.org",
	"schemas.microsoft.com",
	"purl.org",
	"ns.adobe.com",
	"xmlns.com",
	"json-schema.org",
	"example.org",
}

func isNoise(raw string, allowJSExt bool) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) < 2 || len(s) > 2048 {
		return true
	}
	if strings.ContainsAny(s, " \t\r\n<>\"'\\") {
		return true
	}
	if s == "/" || s == "//" || s == "/#" || s == "/*" || s == "/." || s == "/.." {
		return true
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") ||
		strings.HasPrefix(lower, "blob:") ||
		strings.HasPrefix(lower, "about:") ||
		strings.HasPrefix(lower, "#") {
		return true
	}
	if reMimeType.MatchString(s) || reDateFormat.MatchString(s) || reEnglishSlashes.MatchString(s) {
		return true
	}
	if !allowJSExt && reStaticExt.MatchString(s) {
		return true
	}
	// Reject regex-like strings starting with "/^" or ending with "/g", "/i".
	if strings.HasPrefix(s, "/^") || strings.HasPrefix(s, "/\\") {
		return true
	}
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return true
		}
		host := strings.ToLower(u.Hostname())
		for _, bad := range noiseHostSuffixes {
			if host == bad || strings.HasSuffix(host, "."+bad) {
				return true
			}
		}
	}
	return false
}

// isPlainAPIString reports whether a plain string literal (with no HTTP client
// call context) looks plausibly like an API path or URL, returning a heuristic
// confidence score.
func isPlainAPIString(raw string) (ok bool, conf int) {
	s := strings.TrimSpace(raw)
	if isNoise(s, false) {
		return false, 0
	}
	if strings.HasPrefix(s, "ws://") || strings.HasPrefix(s, "wss://") {
		if reFullURL.MatchString(s) {
			return true, 60
		}
		return false, 0
	}
	if reFullURL.MatchString(s) {
		u, err := url.Parse(s)
		if err != nil {
			return false, 0
		}
		if reAPIPathHint.MatchString(u.Path) {
			return true, 65
		}
		if len(u.Path) > 1 {
			return true, 45
		}
		return false, 0
	}
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") {
		return false, 0
	}
	if reAPIPathHint.MatchString(s) {
		return true, 62
	}
	// Multi-segment lowercase-ish path like /foo/bar (exclude obvious comments/regex).
	segs := strings.Split(strings.Trim(strings.Split(s, "?")[0], "/"), "/")
	if len(segs) >= 2 && len(segs) <= 6 {
		allClean := true
		for _, seg := range segs {
			if seg == "" || strings.ContainsAny(seg, "()[]+*^$|") {
				allClean = false
				break
			}
		}
		if allClean {
			return true, 42
		}
	}
	return false, 0
}

// normalizeEndpoint cleans duplicate slashes, converts `:id` and `${...}` style
// dynamic segments into `{param}`, and separates query parameter names.
func normalizeEndpoint(raw string) (cleaned string, queryParams []string) {
	s := strings.TrimSpace(raw)
	// Strip fragments.
	if idx := strings.IndexByte(s, '#'); idx != -1 {
		s = s[:idx]
	}
	// Extract query parameter names without losing the path.
	if qIdx := strings.IndexByte(s, '?'); qIdx != -1 {
		rawQuery := s[qIdx+1:]
		s = s[:qIdx]
		for _, pair := range strings.Split(rawQuery, "&") {
			if pair == "" {
				continue
			}
			k, _, _ := strings.Cut(pair, "=")
			k = strings.TrimSpace(k)
			if k != "" && !strings.Contains(k, "{param}") {
				queryParams = append(queryParams, k)
			}
		}
	}

	// Normalize template-expression placeholders and Express `:param` segments.
	s = reColonParam.ReplaceAllString(s, "/{param}")
	s = reParamBraced.ReplaceAllString(s, "{param}")

	if idx := strings.Index(s, "://"); idx != -1 {
		scheme := strings.ToLower(s[:idx+3])
		rest := s[idx+3:]
		host, p, hasSlash := strings.Cut(rest, "/")
		if hasSlash {
			p = "/" + reMultiSlash.ReplaceAllString(p, "/")
			s = scheme + host + p
		} else {
			s = scheme + host
		}
		return s, queryParams
	}

	s = reMultiSlash.ReplaceAllString(s, "/")
	if len(s) > 1 && strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return s, queryParams
}

func resolveAgainstBase(endpoint, base string) string {
	if base == "" || endpoint == "" {
		return ""
	}
	lower := strings.ToLower(endpoint)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return ""
	}
	if !strings.HasPrefix(endpoint, "/") {
		return ""
	}
	baseTrim := strings.TrimRight(base, "/")
	// Avoid duplicating shared version prefixes (e.g. base ".../api/v1" + "/api/v1/users").
	if u, err := url.Parse(baseTrim); err == nil && u.Path != "" && u.Path != "/" {
		bp := strings.TrimRight(u.Path, "/")
		if strings.HasPrefix(endpoint, bp+"/") || endpoint == bp {
			return u.Scheme + "://" + u.Host + endpoint
		}
	}
	return baseTrim + endpoint
}

func isStaticAssetPath(raw string) bool {
	p := raw
	if idx := strings.IndexAny(p, "?#"); idx != -1 {
		p = p[:idx]
	}
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf":
		return true
	default:
		return false
	}
}
