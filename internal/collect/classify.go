package collect

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

var thirdPartyHostSuffixes = []string{
	"googletagmanager.com",
	"google-analytics.com",
	"analytics.google.com",
	"googlesyndication.com",
	"doubleclick.net",
	"connect.facebook.net",
	"cdn.jsdelivr.net",
	"unpkg.com",
	"cdnjs.cloudflare.com",
	"ajax.googleapis.com",
	"code.jquery.com",
	"stackpath.bootstrapcdn.com",
	"maxcdn.bootstrapcdn.com",
	"js.stripe.com",
	"cdn.segment.com",
	"static.hotjar.com",
	"browser.sentry-cdn.com",
	"js.intercomcdn.com",
	"cdn.cookielaw.org",
	"cdn.amplitude.com",
	"cdn.mxpnl.com",
	"static.cloudflareinsights.com",
}

// RE2-safe vendor filename patterns to reduce noise from common libraries even
// when self-hosted on a first-party origin.
var thirdPartyFilePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^jquery([-._]\d+(\.\d+)*)?(\.slim)?(\.min)?\.js$`),
	regexp.MustCompile(`(?i)^(gtm|ga|analytics|fbevents|gtag)\.js$`),
	regexp.MustCompile(`(?i)^bootstrap(\.bundle)?(\.min)?\.js$`),
	regexp.MustCompile(`(?i)^lodash(\.core)?(\.min)?\.js$`),
	regexp.MustCompile(`(?i)^moment(-with-locales)?(\.min)?\.js$`),
	regexp.MustCompile(`(?i)^react(-dom)?(\.production|\.development)?(\.min)?\.js$`),
	regexp.MustCompile(`(?i)^vue(\.runtime)?(\.global)?(\.prod|\.min)?\.js$`),
}

// ClassifyThirdParty reports whether rawURL looks like a known third-party CDN
// host or common vendored library, returning a short reason when matched.
func ClassifyThirdParty(rawURL string) (bool, string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	for _, suffix := range thirdPartyHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true, "known third-party host " + suffix
		}
	}
	p := strings.ToLower(u.Path)
	if strings.Contains(p, "/gtag/js") {
		return true, "known analytics script /gtag/js"
	}
	base := path.Base(p)
	for _, re := range thirdPartyFilePatterns {
		if re.MatchString(base) {
			return true, "known vendor library " + base
		}
	}
	return false, ""
}
