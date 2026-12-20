package sinks

import (
	"context"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

func TestSinksVulnerableAndSafePairs(t *testing.T) {
	allRules, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		js          string
		wantRule    string
		wantCert    string
		wantCtxPart string
		wantHit     bool
	}{
		{
			name:     "innerHTML assignment flagged as lead",
			js:       `el.innerHTML = userInput;`,
			wantRule: "sink-inner-html",
			wantCert: "lead",
			wantHit:  true,
		},
		{
			name:     "textContent assignment safe",
			js:       `el.textContent = userInput;`,
			wantRule: "sink-inner-html",
			wantHit:  false,
		},
		{
			name:     "eval flagged as confirmed",
			js:       `eval(payload);`,
			wantRule: "sink-eval-function",
			wantCert: "confirmed",
			wantHit:  true,
		},
		{
			name:     "new Function flagged as confirmed",
			js:       `const fn = new Function("a", body);`,
			wantRule: "sink-eval-function",
			wantCert: "confirmed",
			wantHit:  true,
		},
		{
			name:     "setTimeout string flagged",
			js:       `setTimeout("doWork()", 100);`,
			wantRule: "sink-settimeout-string",
			wantCert: "lead",
			wantHit:  true,
		},
		{
			name:     "setTimeout arrow function safe",
			js:       `setTimeout(() => doWork(), 100);`,
			wantRule: "sink-settimeout-string",
			wantHit:  false,
		},
		{
			name:     "jQuery .html(arg) flagged",
			js:       `$("#box").html(data);`,
			wantRule: "sink-framework-html",
			wantCert: "lead",
			wantHit:  true,
		},
		{
			name:     "jQuery .html() getter safe",
			js:       `const cur = $("#box").html();`,
			wantRule: "sink-framework-html",
			wantHit:  false,
		},
		{
			name:     "dangerouslySetInnerHTML flagged",
			js:       `const props = { dangerouslySetInnerHTML: { __html: body } };`,
			wantRule: "sink-framework-html",
			wantCert: "lead",
			wantHit:  true,
		},
		{
			name:     "Angular bypassSecurityTrustHtml flagged",
			js:       `sanitizer.bypassSecurityTrustHtml(raw);`,
			wantRule: "sink-framework-html",
			wantCert: "lead",
			wantHit:  true,
		},
		{
			name:     "postMessage listener missing origin check flagged",
			js:       `window.addEventListener("message", (ev) => { handle(ev.data); });`,
			wantRule: "sink-postmessage-no-origin",
			wantCert: "confirmed",
			wantHit:  true,
		},
		{
			name:     "postMessage listener with origin check safe",
			js:       `window.addEventListener("message", (ev) => { if (ev.origin !== "https://trusted.example") return; handle(ev.data); });`,
			wantRule: "sink-postmessage-no-origin",
			wantHit:  false,
		},
		{
			name:        "intra-function source to sink flow labeled lead not proof",
			js:          `function render() { const h = location.hash; el.innerHTML = h; }`,
			wantRule:    "sink-source-to-sink",
			wantCert:    "lead",
			wantCtxPart: "lead, not proof",
			wantHit:     true,
		},
		{
			name:     "location.href redirect sink flagged",
			js:       `location.href = nextUrl;`,
			wantRule: "sink-location-redirect",
			wantCert: "lead",
			wantHit:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := Scan(context.Background(), []collect.Asset{
				{URL: "https://example.com/app.js", Content: []byte(tc.js)},
			}, allRules, limits.Default())
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, f := range findings {
				if f.RuleID == tc.wantRule {
					if tc.wantCert != "" && f.Certainty != tc.wantCert {
						t.Errorf("certainty = %q, want %q", f.Certainty, tc.wantCert)
					}
					if tc.wantCtxPart != "" && !strings.Contains(f.Context, tc.wantCtxPart) {
						t.Errorf("context %q missing %q", f.Context, tc.wantCtxPart)
					}
					found = true
					break
				}
			}
			if found != tc.wantHit {
				t.Fatalf("rule %q found=%v, want %v (findings=%+v)", tc.wantRule, found, tc.wantHit, findings)
			}
		})
	}
}
