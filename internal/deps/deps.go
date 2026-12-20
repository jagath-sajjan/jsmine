package deps

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/output"
)

//go:embed signatures.yaml
var signaturesYAML []byte

//go:embed advisories.yaml
var advisoriesYAML []byte

// DefaultOSVURL is the public OSV API query endpoint (used only with --osv-online).
const DefaultOSVURL = "https://api.osv.dev/v1/query"

const maxOSVRespBytes = 2 << 20 // 2 MiB

var (
	rePackageJSON = regexp.MustCompile(`"name"\s*:\s*"(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)"[\s\S]{0,160}?"version"\s*:\s*"(\d+\.\d+\.\d+(?:[-+.\w]+)?)"`)
	reNodeModVer  = regexp.MustCompile(`(?i)node_modules/(?:\.pnpm/)?(@?[a-z0-9._-]+(?:[+/][a-z0-9._-]+)?)@(\d+\.\d+\.\d+(?:[-+.\w]+)?)`)
)

// Signature defines library version detection patterns.
type Signature struct {
	Name     string   `yaml:"name"`
	Patterns []string `yaml:"patterns"`
	compiled []*regexp.Regexp
}

// Advisory defines a curated offline vulnerability entry.
type Advisory struct {
	ID         string   `yaml:"id"`
	Package    string   `yaml:"package"`
	Affected   string   `yaml:"affected"`
	Fixed      string   `yaml:"fixed"`
	Severity   string   `yaml:"severity"`
	Summary    string   `yaml:"summary"`
	References []string `yaml:"references,omitempty"`
}

// AdvisoryDB stores the embedded offline advisory dataset metadata and entries.
type AdvisoryDB struct {
	DataDate   string     `yaml:"data_date"`
	Source     string     `yaml:"source"`
	Advisories []Advisory `yaml:"advisories"`
}

// Library represents a fingerprinted third-party library and version.
type Library struct {
	Name      string
	Version   string
	SourceURL string
	Method    string // banner/signature, package.json, sourcemap-path
}

// Options configures dependency fingerprinting and optional OSV lookups.
type Options struct {
	OSVOnline  bool
	OSVURL     string // optional override for tests
	HTTPClient *http.Client
	Logger     *slog.Logger
}

// LoadSignatures parses the embedded library signature database.
func LoadSignatures() ([]Signature, error) {
	var file struct {
		Signatures []Signature `yaml:"signatures"`
	}
	if err := yaml.Unmarshal(signaturesYAML, &file); err != nil {
		return nil, fmt.Errorf("parse embedded signatures: %w", err)
	}
	for i := range file.Signatures {
		for _, p := range file.Signatures[i].Patterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("signature %q invalid regex: %w", file.Signatures[i].Name, err)
			}
			file.Signatures[i].compiled = append(file.Signatures[i].compiled, re)
		}
	}
	return file.Signatures, nil
}

// LoadAdvisories parses the embedded offline advisory dataset.
func LoadAdvisories() (AdvisoryDB, error) {
	var db AdvisoryDB
	if err := yaml.Unmarshal(advisoriesYAML, &db); err != nil {
		return AdvisoryDB{}, fmt.Errorf("parse embedded advisories: %w", err)
	}
	return db, nil
}

// Scan fingerprints libraries across collected assets and matches them against
// embedded offline advisories (plus optional OSV online lookup when opted in).
func Scan(ctx context.Context, assets []collect.Asset, opts Options) ([]output.Finding, error) {
	sigs, err := LoadSignatures()
	if err != nil {
		return nil, err
	}
	db, err := LoadAdvisories()
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	libs := Fingerprint(assets, sigs)
	if len(libs) == 0 {
		return nil, nil
	}

	var findings []output.Finding
	seenAdv := make(map[string]struct{})

	for _, lib := range libs {
		findings = append(findings, output.Finding{
			Type:       "dep",
			Severity:   output.SeverityInfo,
			Confidence: 82,
			Certainty:  "confirmed",
			Value:      lib.Name + "@" + lib.Version,
			Extraction: lib.Method,
			SourceURL:  lib.SourceURL,
			RuleID:     "dep-fingerprint",
		})

		matches := matchOffline(lib, db.Advisories)
		if opts.OSVOnline {
			online, oerr := queryOSV(ctx, lib, opts, logger)
			if oerr != nil {
				logger.Warn("OSV online lookup failed", "pkg", lib.Name, "version", lib.Version, "err", oerr)
			} else {
				matches = append(matches, online...)
			}
		}

		for _, adv := range matches {
			key := lib.Name + "@" + lib.Version + "|" + adv.ID
			if _, dup := seenAdv[key]; dup {
				continue
			}
			seenAdv[key] = struct{}{}
			sev := strings.ToLower(strings.TrimSpace(adv.Severity))
			if !output.ValidSeverity(sev) {
				sev = output.SeverityMedium
			}
			ctxParts := []string{
				adv.ID,
				"version-match is a lead, not proof of exploitability",
			}
			if adv.Affected != "" {
				ctxParts = append(ctxParts, "affected="+adv.Affected)
			}
			if adv.Fixed != "" {
				ctxParts = append(ctxParts, "fixed="+adv.Fixed)
			}
			if adv.Summary != "" {
				ctxParts = append(ctxParts, adv.Summary)
			}
			if len(adv.References) > 0 {
				ctxParts = append(ctxParts, "refs="+strings.Join(adv.References, ", "))
			}
			findings = append(findings, output.Finding{
				Type:       "dep",
				Severity:   sev,
				Confidence: 70,
				Certainty:  "lead",
				Value:      fmt.Sprintf("%s@%s (%s)", lib.Name, lib.Version, adv.ID),
				Extraction: lib.Method,
				SourceURL:  lib.SourceURL,
				Context:    strings.Join(ctxParts, " | "),
				RuleID:     "vulnerable-dependency",
			})
		}
	}

	return findings, nil
}

// Fingerprint extracts deduplicated library name@version pairs from banners,
// version properties, node_modules paths, and package.json fragments.
func Fingerprint(assets []collect.Asset, sigs []Signature) []Library {
	seen := make(map[string]struct{})
	var out []Library
	add := func(name, ver, sourceURL, method string) {
		name = strings.ToLower(strings.TrimSpace(name))
		ver = strings.TrimPrefix(strings.TrimSpace(ver), "v")
		if name == "" || ver == "" {
			return
		}
		if _, ok := parseSemver(ver); !ok {
			return
		}
		key := name + "@" + ver
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, Library{
			Name:      name,
			Version:   ver,
			SourceURL: sourceURL,
			Method:    method,
		})
	}

	for _, a := range assets {
		// 1. Source map node_modules path with version.
		if m := reNodeModVer.FindStringSubmatch(a.URL); m != nil {
			add(strings.ReplaceAll(m[1], "+", "/"), m[2], a.URL, "sourcemap-path")
		}
		if len(a.Content) == 0 {
			continue
		}
		text := string(a.Content)

		// 2. package.json fragment inside JS or recovered source maps.
		for _, m := range rePackageJSON.FindAllStringSubmatch(text, -1) {
			add(m[1], m[2], a.URL, "package.json")
		}

		// 3. Banner / version property / signature patterns.
		for _, sig := range sigs {
			for _, re := range sig.compiled {
				if m := re.FindStringSubmatch(text); m != nil && len(m) >= 2 {
					add(sig.Name, m[1], a.URL, "signature")
					break
				}
			}
		}
	}

	slices.SortFunc(out, func(a, b Library) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return out
}

func matchOffline(lib Library, advisories []Advisory) []Advisory {
	var out []Advisory
	for _, adv := range advisories {
		if strings.EqualFold(adv.Package, lib.Name) && MatchesRange(lib.Version, adv.Affected) {
			out = append(out, adv)
		}
	}
	return out
}

func queryOSV(ctx context.Context, lib Library, opts Options, logger *slog.Logger) ([]Advisory, error) {
	endpoint := opts.OSVURL
	if endpoint == "" {
		endpoint = DefaultOSVURL
	}
	logger.Debug("OSV online explicit scope exception enabled (--osv-online)", "endpoint", endpoint, "pkg", lib.Name, "version", lib.Version)

	payload, err := json.Marshal(map[string]any{
		"package": map[string]string{
			"name":      lib.Name,
			"ecosystem": "npm",
		},
		"version": lib.Version,
	})
	if err != nil {
		return nil, err
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV API returned HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVRespBytes))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Vulns []struct {
			ID         string `json:"id"`
			Summary    string `json:"summary"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
			Affected []struct {
				Ranges []struct {
					Events []struct {
						Fixed string `json:"fixed"`
					} `json:"events"`
				} `json:"ranges"`
			} `json:"affected"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode OSV response: %w", err)
	}

	out := make([]Advisory, 0, len(doc.Vulns))
	for _, v := range doc.Vulns {
		fixed := ""
		affected := ""
		for _, a := range v.Affected {
			for _, r := range a.Ranges {
				for _, ev := range r.Events {
					if ev.Fixed != "" {
						fixed = ev.Fixed
						affected = "<" + ev.Fixed
					}
				}
			}
		}
		var refs []string
		for _, rf := range v.References {
			if strings.HasPrefix(rf.URL, "https://") && len(refs) < 3 {
				refs = append(refs, rf.URL)
			}
		}
		out = append(out, Advisory{
			ID:         v.ID,
			Package:    lib.Name,
			Affected:   affected,
			Fixed:      fixed,
			Severity:   output.SeverityMedium,
			Summary:    v.Summary,
			References: refs,
		})
	}
	return out, nil
}
