// Command generate_osv_advisories refreshes internal/deps/advisories.yaml from
// the public OSV API (https://api.osv.dev/v1/query). Run manually by maintainers
// when updating the curated offline advisory dataset.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type advisoryFile struct {
	DataDate   string     `yaml:"data_date"`
	Source     string     `yaml:"source"`
	Advisories []advisory `yaml:"advisories"`
}

type advisory struct {
	ID         string   `yaml:"id"`
	Package    string   `yaml:"package"`
	Affected   string   `yaml:"affected"`
	Fixed      string   `yaml:"fixed"`
	Severity   string   `yaml:"severity"`
	Summary    string   `yaml:"summary"`
	References []string `yaml:"references,omitempty"`
}

func main() {
	outPath := flag.String("out", "internal/deps/advisories.yaml", "Output YAML path")
	flag.Parse()

	packages := []struct {
		name    string
		version string
	}{
		{"jquery", "3.4.0"},
		{"lodash", "4.17.15"},
		{"moment", "2.24.0"},
		{"axios", "0.21.1"},
		{"handlebars", "4.5.3"},
		{"bootstrap", "4.0.0"},
		{"underscore", "1.12.0"},
		{"dompurify", "2.2.0"},
		{"marked", "4.0.0"},
	}

	client := &http.Client{Timeout: 15 * time.Second}
	out := advisoryFile{
		DataDate: time.Now().UTC().Format("2006-01-02"),
		Source:   "Generated from OSV API (https://api.osv.dev/v1/query)",
	}

	for _, pkg := range packages {
		body, _ := json.Marshal(map[string]any{
			"package": map[string]string{"name": pkg.name, "ecosystem": "npm"},
			"version": pkg.version,
		})
		resp, err := client.Post("https://api.osv.dev/v1/query", "application/json", bytes.NewReader(body))
		if err != nil {
			fmt.Fprintf(os.Stderr, "warn: %s: %v\n", pkg.name, err)
			continue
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
							Introduced string `json:"introduced"`
							Fixed      string `json:"fixed"`
						} `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
			} `json:"vulns"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()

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
			out.Advisories = append(out.Advisories, advisory{
				ID:         v.ID,
				Package:    pkg.name,
				Affected:   affected,
				Fixed:      fixed,
				Severity:   "medium",
				Summary:    v.Summary,
				References: refs,
			})
		}
	}

	data, err := yaml.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal yaml: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, data, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d advisories to %s\n", len(out.Advisories), *outPath)
}
