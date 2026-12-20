package scope

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"

	"golang.org/x/net/idna"
)

// Rule represents a single allow or deny entry in a scope gate.
type Rule struct {
	Raw        string
	Negated    bool
	Wildcard   bool   // true when host pattern starts with "*."
	Scheme     string // optional: "http" or "https"
	Host       string // normalized ASCII host (or base domain when Wildcard is true)
	Port       string // optional normalized non-default port
	PathPrefix string // optional normalized path prefix starting with "/"
}

// Gate enforces outbound URL scope checks. All network requests—including
// HTTP redirects—must pass through Allowed before contacting a host.
type Gate struct {
	allow []Rule
	deny  []Rule
}

// New constructs a Gate from parsed rules.
func New(rules []Rule) *Gate {
	g := &Gate{}
	for _, r := range rules {
		if r.Negated {
			g.deny = append(g.deny, r)
		} else {
			g.allow = append(g.allow, r)
		}
	}
	return g
}

// BuildGate constructs a Gate from target URLs, explicitly included hosts, and
// an optional scope file path.
//
// If scopeFile contains at least one allow rule, the allowlist consists of
// those rules plus includeHosts (so out-of-scope targets are rejected). If
// scopeFile is empty or contains only negations, the allowlist defaults to the
// hosts of targets plus includeHosts. Negation rules always apply.
func BuildGate(targets []string, includeHosts []string, scopeFile string) (*Gate, error) {
	var fileRules []Rule
	hasFileAllow := false
	if scopeFile != "" {
		parsed, err := ParseFile(scopeFile)
		if err != nil {
			return nil, fmt.Errorf("load scope file %q: %w", scopeFile, err)
		}
		fileRules = parsed
		for _, r := range fileRules {
			if !r.Negated {
				hasFileAllow = true
				break
			}
		}
	}

	rules := make([]Rule, 0, len(fileRules)+len(includeHosts)+len(targets))
	rules = append(rules, fileRules...)

	for _, h := range includeHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		r, err := ParseRule(h)
		if err != nil {
			return nil, fmt.Errorf("invalid --include-host %q: %w", h, err)
		}
		if r.Negated {
			return nil, fmt.Errorf("invalid --include-host %q: negation not allowed here", h)
		}
		rules = append(rules, r)
	}

	if !hasFileAllow {
		seen := make(map[string]struct{}, len(targets))
		for _, raw := range targets {
			u, err := parseStrictURL(raw)
			if err != nil {
				continue
			}
			host, port, err := normalizeHostPort(u.Hostname(), u.Port(), u.Scheme)
			if err != nil {
				continue
			}
			entry := host
			if port != "" {
				entry = joinHostPort(host, port)
			}
			if _, ok := seen[entry]; ok {
				continue
			}
			seen[entry] = struct{}{}
			rules = append(rules, Rule{
				Raw:  entry,
				Host: host,
				Port: port,
			})
		}
	}

	return New(rules), nil
}

// ParseFile reads scope rules from a file path.
func ParseFile(filepath string) ([]Rule, error) {
	f, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("open scope file: %w", err)
	}
	defer f.Close()
	return ParseReader(f)
}

// ParseReader reads line-delimited scope rules, ignoring blank lines and lines
// starting with '#'.
func ParseReader(r io.Reader) ([]Rule, error) {
	var rules []Rule
	scanner := bufio.NewScanner(r)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rule, err := ParseRule(line)
		if err != nil {
			return nil, fmt.Errorf("scope line %d (%q): %w", lineNum, line, err)
		}
		rules = append(rules, rule)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan scope rules: %w", err)
	}
	return rules, nil
}

// ParseRule parses a single scope rule. Supported forms include:
//   - exact host: example.com, api.example.com:8443
//   - wildcard host: *.example.com
//   - negation prefix: !excluded.example.com, !*.internal.example.com
//   - optional scheme and path prefix: https://example.com/api, example.com/v1
func ParseRule(raw string) (Rule, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return Rule{}, errors.New("empty scope rule")
	}

	rule := Rule{Raw: line}
	if strings.HasPrefix(line, "!") {
		rule.Negated = true
		line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
		if line == "" {
			return Rule{}, errors.New("empty negated scope rule")
		}
	}

	if strings.Contains(line, `\`) || strings.Contains(line, "@") {
		return Rule{}, errors.New("scope rule must not contain backslashes or userinfo")
	}

	var scheme, hostPart, pathPart string
	if idx := strings.Index(line, "://"); idx != -1 {
		scheme = strings.ToLower(line[:idx])
		if scheme != "http" && scheme != "https" {
			return Rule{}, fmt.Errorf("unsupported scheme %q", scheme)
		}
		rest := line[idx+3:]
		hostPart, pathPart = splitHostPath(rest)
	} else {
		hostPart, pathPart = splitHostPath(line)
	}

	if hostPart == "" {
		return Rule{}, errors.New("missing host in scope rule")
	}
	if strings.ContainsAny(hostPart, "?#") {
		return Rule{}, errors.New("scope rule host must not contain query or fragment")
	}

	if strings.HasPrefix(hostPart, "*.") {
		rule.Wildcard = true
		hostPart = strings.TrimPrefix(hostPart, "*.")
		if hostPart == "" || strings.Contains(hostPart, "*") {
			return Rule{}, errors.New("invalid wildcard host")
		}
	} else if strings.Contains(hostPart, "*") {
		return Rule{}, errors.New("wildcard is only supported as leading '*.' prefix")
	}

	u, err := url.Parse("http://" + hostPart)
	if err != nil {
		return Rule{}, fmt.Errorf("parse rule host: %w", err)
	}
	if u.User != nil {
		return Rule{}, errors.New("scope rule must not contain userinfo")
	}

	normHost, normPort, err := normalizeHostPort(u.Hostname(), u.Port(), scheme)
	if err != nil {
		return Rule{}, err
	}
	if rule.Wildcard {
		if _, isIP := parseCanonicalIP(normHost); isIP {
			return Rule{}, errors.New("wildcard rules cannot target IP addresses")
		}
	}

	rule.Scheme = scheme
	rule.Host = normHost
	rule.Port = normPort

	if pathPart != "" {
		rule.PathPrefix = normalizePathPrefix(pathPart)
	}
	return rule, nil
}

// Allowed checks whether rawURL is permitted by this scope gate. It returns
// whether the URL is allowed along with a short human-readable reason.
func (g *Gate) Allowed(rawURL string) (bool, string) {
	if g == nil {
		return false, "scope gate is nil"
	}
	u, err := parseStrictURL(rawURL)
	if err != nil {
		return false, err.Error()
	}
	return g.AllowedURL(u)
}

// AllowedURL checks whether a parsed URL is permitted by this scope gate.
func (g *Gate) AllowedURL(u *url.URL) (bool, string) {
	if g == nil {
		return false, "scope gate is nil"
	}
	if u == nil {
		return false, "URL is nil"
	}
	if err := validateURLSafety(u); err != nil {
		return false, err.Error()
	}

	scheme := strings.ToLower(u.Scheme)
	host, port, err := normalizeHostPort(u.Hostname(), u.Port(), scheme)
	if err != nil {
		return false, err.Error()
	}
	cleanPath := cleanURLPath(u.Path)

	for _, r := range g.deny {
		if r.matches(scheme, host, port, cleanPath) {
			return false, fmt.Sprintf("excluded by rule %q", r.Raw)
		}
	}

	if len(g.allow) == 0 {
		return false, "no allow rules configured"
	}
	for _, r := range g.allow {
		if r.matches(scheme, host, port, cleanPath) {
			return true, fmt.Sprintf("matched rule %q", r.Raw)
		}
	}

	return false, fmt.Sprintf("host %q not in scope", host)
}

// HasAllowRules reports whether the gate has at least one allow rule.
func (g *Gate) HasAllowRules() bool {
	return g != nil && len(g.allow) > 0
}

// RuleCount returns the number of allow and deny rules in the gate.
func (g *Gate) RuleCount() (allow, deny int) {
	if g == nil {
		return 0, 0
	}
	return len(g.allow), len(g.deny)
}

func (r Rule) matches(scheme, host, port, cleanPath string) bool {
	if r.Scheme != "" && r.Scheme != scheme {
		return false
	}
	if r.Port != "" && r.Port != port {
		return false
	}
	if r.Wildcard {
		// "*.example.com" matches subdomains only (e.g., "a.example.com"),
		// never the apex "example.com" or "example.com.evil.com".
		if !strings.HasSuffix(host, "."+r.Host) {
			return false
		}
	} else if host != r.Host {
		return false
	}
	if r.PathPrefix != "" {
		return hasPathPrefix(cleanPath, r.PathPrefix)
	}
	return true
}

func splitHostPath(s string) (hostPart, pathPart string) {
	idx := strings.IndexByte(s, '/')
	if idx == -1 {
		return s, ""
	}
	return s[:idx], s[idx:]
}

func parseStrictURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("empty URL")
	}
	if strings.ContainsAny(trimmed, "\r\n\t ") {
		return nil, errors.New("URL contains whitespace or control characters")
	}
	// Reject backslashes before parsing to prevent authority confusion across
	// HTTP clients and browsers (e.g. https://evil.com\@example.com).
	if schemeEnd := strings.Index(trimmed, "://"); schemeEnd != -1 {
		rest := trimmed[schemeEnd+3:]
		authority := rest
		if slash := strings.IndexAny(rest, "/?#"); slash != -1 {
			authority = rest[:slash]
		}
		if strings.Contains(authority, `\`) {
			return nil, errors.New("URL authority contains backslash")
		}
		if strings.Contains(authority, "@") {
			return nil, errors.New("URL contains userinfo")
		}
		if strings.Contains(authority, "%") {
			return nil, errors.New("URL authority contains percent-encoding")
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if err := validateURLSafety(u); err != nil {
		return nil, err
	}
	return u, nil
}

func validateURLSafety(u *url.URL) error {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Opaque != "" {
		return errors.New("opaque URLs are not allowed")
	}
	if u.User != nil {
		return errors.New("URL contains userinfo")
	}
	rawHost := u.Hostname()
	if rawHost == "" {
		return errors.New("URL missing host")
	}
	if strings.ContainsAny(rawHost, "\\/@?# \t\r\n%") {
		return errors.New("URL host contains forbidden characters")
	}
	return nil
}

// NormalizeHost normalizes a hostname by lowercasing, stripping a single
// trailing FQDN dot, converting IPv4-mapped IPv6 addresses to canonical IPv4,
// rejecting ambiguous numeric IP forms (decimal/octal/hex/shortened), and
// converting Unicode domains to lowercase ASCII punycode via UTS#46 lookup.
func NormalizeHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", errors.New("empty host")
	}
	if strings.ContainsAny(h, "\\/@?# \t\r\n%") {
		return "", errors.New("host contains forbidden characters")
	}
	// Strip surrounding IPv6 brackets if passed directly.
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}

	// Fast path for valid canonical IP literals (rejects octal, hex, decimal,
	// and shortened IPv4 forms via netip.ParseAddr).
	if addr, ok := parseCanonicalIP(h); ok {
		return addr.String(), nil
	}

	// Reject malformed trailing double dots before stripping a single FQDN dot.
	if strings.HasSuffix(h, "..") {
		return "", errors.New("invalid host: consecutive trailing dots")
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", errors.New("empty host")
	}

	// Convert fullwidth dots and Unicode labels to punycode ASCII first.
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil {
		return "", fmt.Errorf("invalid IDNA host %q: %w", raw, err)
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if ascii == "" {
		return "", errors.New("empty normalized host")
	}
	if strings.ContainsAny(ascii, "\\/@?# \t\r\n%") {
		return "", errors.New("normalized host contains forbidden characters")
	}

	// Catch IP literals that might emerge after IDNA normalization (e.g.
	// fullwidth digits like １２７.０.０.１) or ambiguous numeric forms.
	if addr, ok := parseCanonicalIP(ascii); ok {
		return addr.String(), nil
	}
	if isAmbiguousNumericHost(ascii) {
		return "", fmt.Errorf("ambiguous numeric IP host %q", raw)
	}
	return ascii, nil
}

func normalizeHostPort(rawHost, rawPort, scheme string) (string, string, error) {
	host, err := NormalizeHost(rawHost)
	if err != nil {
		return "", "", err
	}
	port := strings.TrimSpace(rawPort)
	if port != "" {
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return "", "", fmt.Errorf("invalid port %q", rawPort)
			}
		}
		// Strip leading zeros on numeric ports for canonical comparison.
		port = strings.TrimLeft(port, "0")
		if port == "" {
			return "", "", fmt.Errorf("invalid port %q", rawPort)
		}
		scheme = strings.ToLower(scheme)
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			port = ""
		}
	}
	return host, port, nil
}

func parseCanonicalIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// isAmbiguousNumericHost returns true for decimal (2130706433), hex
// (0x7f000001), octal (0177.0.0.1), shortened (127.1), or mixed numeric IPv4
// representations that can bypass naive hostname comparisons.
func isAmbiguousNumericHost(host string) bool {
	if strings.Contains(host, ":") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
		if strings.HasPrefix(lbl, "0x") || strings.HasPrefix(lbl, "0X") {
			if len(lbl) == 2 {
				return false
			}
			for _, c := range lbl[2:] {
				if !isHexDigit(byte(c)) {
					return false
				}
			}
			continue
		}
		for i := 0; i < len(lbl); i++ {
			if lbl[i] < '0' || lbl[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

func normalizePathPrefix(p string) string {
	// Cut query/fragment if accidentally included in a scope entry.
	if idx := strings.IndexAny(p, "?#"); idx != -1 {
		p = p[:idx]
	}
	cleaned := cleanURLPath(p)
	return cleaned
}

func cleanURLPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	hadTrailingSlash := strings.HasSuffix(p, "/") && len(p) > 1
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if hadTrailingSlash && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
}

func hasPathPrefix(cleanPath, prefix string) bool {
	if prefix == "/" {
		return true
	}
	trimmedPrefix := strings.TrimSuffix(prefix, "/")
	if cleanPath == trimmedPrefix {
		return true
	}
	return strings.HasPrefix(cleanPath, trimmedPrefix+"/")
}
