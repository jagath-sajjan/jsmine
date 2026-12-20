package chunks

import (
	"slices"
	"strings"

	"github.com/jagath-sajjan/jsmine/internal/collect"
)

type frameworkSig struct {
	name     string
	markers  []string
	urlHints []string
}

var frameworkSignatures = []frameworkSig{
	{
		name:     "Next.js",
		markers:  []string{"__NEXT_DATA__", "__BUILD_MANIFEST", "next/dist/", "_next/static/"},
		urlHints: []string{"/_next/static/", "_buildmanifest.js"},
	},
	{
		name:     "Nuxt",
		markers:  []string{"__NUXT__", "__NUXT_DATA__", "_nuxt/", "nuxt.config"},
		urlHints: []string{"/_nuxt/"},
	},
	{
		name:    "React",
		markers: []string{"__REACT_DEVTOOLS_GLOBAL_HOOK__", "react.element", "react.fragment", "ReactDOM.createRoot", "react-dom", "jsxRuntime"},
	},
	{
		name:    "Vue",
		markers: []string{"__VUE__", "__VUE_OPTIONS_API__", "createVNode", "vue.runtime"},
	},
	{
		name:    "Angular",
		markers: []string{"ng-version", "angular.module", "ɵɵelementStart", "@angular/core", "getAllAngularRootElements"},
	},
	{
		name:    "Svelte",
		markers: []string{"__sveltekit_", "svelte-announcer", "safe_not_equal", "create_fragment"},
	},
}

// DetectFrameworks fingerprints common frontend frameworks from collected JS
// asset URLs and contents. Results are deduplicated and sorted alphabetically.
func DetectFrameworks(assets []collect.Asset) []string {
	found := make(map[string]struct{})
	for _, a := range assets {
		lowerURL := strings.ToLower(a.URL)
		content := string(a.Content)
		for _, sig := range frameworkSignatures {
			if _, ok := found[sig.name]; ok {
				continue
			}
			matched := false
			for _, hint := range sig.urlHints {
				if strings.Contains(lowerURL, hint) {
					matched = true
					break
				}
			}
			if !matched {
				for _, m := range sig.markers {
					if strings.Contains(content, m) {
						matched = true
						break
					}
				}
			}
			if matched {
				found[sig.name] = struct{}{}
			}
		}
	}

	out := make([]string, 0, len(found))
	for name := range found {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
