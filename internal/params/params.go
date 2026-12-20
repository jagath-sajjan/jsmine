package params

import (
	"cmp"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jagath-sajjan/jsmine/internal/output"
)

// Parameter location values.
const (
	InQuery  = "query"
	InBody   = "body"
	InPath   = "path"
	InHeader = "header"
)

var (
	rePathBrace = regexp.MustCompile(`\{([^}]+)\}`)
	reIntHint   = regexp.MustCompile(`(?i)(?:^|_|-)(?:id|ids|page|limit|offset|count|num|size|index|port|year|month|day|qty|amount|age|timeout|ttl)(?:$|_|-)`)
	reBoolHint  = regexp.MustCompile(`(?i)^(?:is|has|can|enable|enabled|disable|disabled|allow|show|hide|active|dry|force|debug|verbose|beta|admin|flag|confirmed|verified)(?:$|_|[A-Z])`)
)

// Param records a single discovered parameter with provenance and type hint.
type Param struct {
	Name         string `json:"name"`
	In           string `json:"in"`            // query, body, path, header
	InferredType string `json:"inferred_type"` // string, integer, boolean
	Source       string `json:"source"`
	Confidence   int    `json:"confidence"`
}

// EndpointInventory holds classified parameters for one endpoint finding.
type EndpointInventory struct {
	Method      string  `json:"method"`
	URL         string  `json:"url"`
	ResolvedURL string  `json:"resolved_url,omitempty"`
	SourceURL   string  `json:"source_url"`
	Confidence  int     `json:"confidence"`
	Params      []Param `json:"params"`
}

// WordlistEntry holds a parameter name and its observed frequency across endpoints.
type WordlistEntry struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Inventory aggregates per-endpoint parameter inventories and global frequencies.
type Inventory struct {
	Endpoints []EndpointInventory `json:"endpoints"`
	Wordlist  []WordlistEntry     `json:"wordlist"`
}

// BuildInventory builds a per-endpoint parameter inventory and frequency-sorted
// global parameter wordlist from output findings.
func BuildInventory(findings []output.Finding) Inventory {
	var inv Inventory
	freq := make(map[string]int)

	for _, f := range findings {
		if !strings.EqualFold(f.Type, "endpoint") {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(f.Method))
		if method == "" {
			method = "GET"
		}
		ei := EndpointInventory{
			Method:      method,
			URL:         f.Value,
			ResolvedURL: f.ResolvedURL,
			SourceURL:   f.SourceURL,
			Confidence:  f.Confidence,
		}
		seen := make(map[string]struct{})
		addParam := func(name, loc, source string, conf int) {
			name = strings.TrimSpace(name)
			if name == "" {
				return
			}
			key := loc + ":" + name
			if _, dup := seen[key]; dup {
				return
			}
			seen[key] = struct{}{}
			ei.Params = append(ei.Params, Param{
				Name:         name,
				In:           loc,
				InferredType: InferType(name),
				Source:       source,
				Confidence:   conf,
			})
			if loc == InQuery || loc == InBody {
				freq[name]++
			}
		}

		// Path template parameters (e.g. /users/{param} -> unique names).
		pathOnly := f.Value
		if u, err := url.Parse(f.Value); err == nil {
			pathOnly = u.Path
		}
		paramIdx := 0
		for _, m := range rePathBrace.FindAllStringSubmatch(pathOnly, -1) {
			pname := m[1]
			if pname == "param" {
				paramIdx++
				if paramIdx > 1 {
					pname = fmt.Sprintf("param%d", paramIdx)
				}
			}
			addParam(pname, InPath, f.RuleID, f.Confidence)
		}

		// Query vs body classification based on HTTP method.
		defaultLoc := InQuery
		if method == "POST" || method == "PUT" || method == "PATCH" {
			defaultLoc = InBody
		}
		for _, p := range f.Params {
			addParam(p, defaultLoc, f.RuleID, f.Confidence)
		}

		// Header names (never values).
		for _, h := range f.Headers {
			addParam(h, InHeader, f.RuleID, f.Confidence)
		}

		inv.Endpoints = append(inv.Endpoints, ei)
	}

	inv.Wordlist = make([]WordlistEntry, 0, len(freq))
	for name, count := range freq {
		inv.Wordlist = append(inv.Wordlist, WordlistEntry{Name: name, Count: count})
	}
	slices.SortFunc(inv.Wordlist, func(a, b WordlistEntry) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return inv
}

// InferType guesses a JSON Schema primitive type from a parameter name.
func InferType(name string) string {
	s := strings.TrimSpace(name)
	if reBoolHint.MatchString(s) {
		return "boolean"
	}
	if reIntHint.MatchString(s) {
		return "integer"
	}
	return "string"
}

// WriteWordlist emits one parameter name per line sorted by frequency descending.
func WriteWordlist(w io.Writer, inv Inventory) error {
	for _, entry := range inv.Wordlist {
		if _, err := fmt.Fprintln(w, entry.Name); err != nil {
			return fmt.Errorf("write wordlist: %w", err)
		}
	}
	return nil
}
