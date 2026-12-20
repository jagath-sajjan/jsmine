package diff

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/store"
)

var reSensitivePath = regexp.MustCompile(`(?i)/(?:admin|internal|private|secret|debug|backoffice|graphql|gql|oauth|token|billing|payments?|ops|infra)(?:/|$|\?)`)

// Change describes a single difference between two snapshots, ranked by interest.
type Change struct {
	Category      string   `json:"category"` // new_asset, removed_asset, changed_asset, new_endpoint, removed_endpoint, new_params, new_secret, removed_secret, changed_severity
	Interest      string   `json:"interest"` // high, medium, low
	InterestScore int      `json:"interest_score"`
	Summary       string   `json:"summary"`
	Method        string   `json:"method,omitempty"`
	URL           string   `json:"url,omitempty"`
	RuleID        string   `json:"rule_id,omitempty"`
	Params        []string `json:"params,omitempty"`
	OldValue      string   `json:"old_value,omitempty"`
	NewValue      string   `json:"new_value,omitempty"`
	IsNew         bool     `json:"is_new,omitempty"`
}

// Result contains the full structured comparison between two snapshots.
type Result struct {
	Target   string   `json:"target"`
	FromID   string   `json:"from_id"`
	ToID     string   `json:"to_id"`
	FromTime string   `json:"from_time"`
	ToTime   string   `json:"to_time"`
	Changes  []Change `json:"changes"`
}

// WriteOptions controls diff formatting.
type WriteOptions struct {
	Format           string // text, json, md
	OnlyNewEndpoints bool
}

// Compare computes all attack-surface changes between oldSnap and newSnap and
// returns them sorted by descending InterestScore.
func Compare(oldSnap, newSnap store.Snapshot) Result {
	res := Result{
		Target:   newSnap.Target,
		FromID:   oldSnap.ID,
		ToID:     newSnap.ID,
		FromTime: oldSnap.Timestamp.UTC().Format("2006-01-02T15:04:05Z"),
		ToTime:   newSnap.Timestamp.UTC().Format("2006-01-02T15:04:05Z"),
		Changes:  []Change{},
	}

	// 1. Assets (new, removed, hash changed).
	oldAssets := make(map[string]store.AssetRecord, len(oldSnap.Assets))
	newAssets := make(map[string]store.AssetRecord, len(newSnap.Assets))
	for _, a := range oldSnap.Assets {
		oldAssets[a.URL] = a
	}
	for _, a := range newSnap.Assets {
		newAssets[a.URL] = a
		prev, ok := oldAssets[a.URL]
		if !ok {
			res.Changes = append(res.Changes, Change{
				Category:      "new_asset",
				Interest:      "low",
				InterestScore: 20,
				Summary:       "new JS asset " + a.URL,
				URL:           a.URL,
				NewValue:      shortHash(a.Hash),
				IsNew:         true,
			})
			continue
		}
		if prev.Hash != a.Hash {
			res.Changes = append(res.Changes, Change{
				Category:      "changed_asset",
				Interest:      "low",
				InterestScore: 30,
				Summary:       fmt.Sprintf("JS asset changed: %s (%s -> %s)", a.URL, shortHash(prev.Hash), shortHash(a.Hash)),
				URL:           a.URL,
				OldValue:      shortHash(prev.Hash),
				NewValue:      shortHash(a.Hash),
			})
		}
	}
	for _, a := range oldSnap.Assets {
		if _, ok := newAssets[a.URL]; !ok {
			res.Changes = append(res.Changes, Change{
				Category:      "removed_asset",
				Interest:      "low",
				InterestScore: 10,
				Summary:       "removed JS asset " + a.URL,
				URL:           a.URL,
				OldValue:      shortHash(a.Hash),
			})
		}
	}

	// 2. Endpoints (new, removed, new params, severity changes).
	oldEPs := make(map[string]store.EndpointRecord, len(oldSnap.Endpoints))
	newEPs := make(map[string]store.EndpointRecord, len(newSnap.Endpoints))
	for _, ep := range oldSnap.Endpoints {
		oldEPs[epKey(ep)] = ep
	}
	for _, ep := range newSnap.Endpoints {
		k := epKey(ep)
		newEPs[k] = ep
		prev, ok := oldEPs[k]
		if !ok {
			score := 40
			interest := "medium"
			if reSensitivePath.MatchString(ep.URL) {
				score = 85
				interest = "high"
			}
			res.Changes = append(res.Changes, Change{
				Category:      "new_endpoint",
				Interest:      interest,
				InterestScore: score,
				Summary:       fmt.Sprintf("%s %s", strings.ToUpper(ep.Method), ep.URL),
				Method:        strings.ToUpper(ep.Method),
				URL:           ep.URL,
				Params:        ep.Params,
				IsNew:         true,
			})
			continue
		}
		if added := diffStrings(prev.Params, ep.Params); len(added) > 0 {
			score := 45
			if reSensitivePath.MatchString(ep.URL) {
				score = 65
			}
			res.Changes = append(res.Changes, Change{
				Category:      "new_params",
				Interest:      "medium",
				InterestScore: score,
				Summary:       fmt.Sprintf("new params on %s %s: %s", strings.ToUpper(ep.Method), ep.URL, strings.Join(added, ", ")),
				Method:        strings.ToUpper(ep.Method),
				URL:           ep.URL,
				Params:        added,
				IsNew:         true,
			})
		}
		if prev.Severity != "" && ep.Severity != "" && !strings.EqualFold(prev.Severity, ep.Severity) {
			score := 25
			interest := "low"
			if output.SeverityRank(ep.Severity) > output.SeverityRank(prev.Severity) {
				score = 75
				interest = "high"
			}
			res.Changes = append(res.Changes, Change{
				Category:      "changed_severity",
				Interest:      interest,
				InterestScore: score,
				Summary:       fmt.Sprintf("endpoint severity changed %s %s: %s -> %s", strings.ToUpper(ep.Method), ep.URL, prev.Severity, ep.Severity),
				Method:        strings.ToUpper(ep.Method),
				URL:           ep.URL,
				OldValue:      prev.Severity,
				NewValue:      ep.Severity,
			})
		}
	}
	for _, ep := range oldSnap.Endpoints {
		if _, ok := newEPs[epKey(ep)]; !ok {
			res.Changes = append(res.Changes, Change{
				Category:      "removed_endpoint",
				Interest:      "low",
				InterestScore: 15,
				Summary:       fmt.Sprintf("removed %s %s", strings.ToUpper(ep.Method), ep.URL),
				Method:        strings.ToUpper(ep.Method),
				URL:           ep.URL,
			})
		}
	}

	// 3. Secrets (compared by value hash only — never leaking plaintext).
	oldSecs := make(map[string]store.SecretRecord, len(oldSnap.Secrets))
	newSecs := make(map[string]store.SecretRecord, len(newSnap.Secrets))
	for _, sec := range oldSnap.Secrets {
		oldSecs[sec.ValueHash] = sec
	}
	for _, sec := range newSnap.Secrets {
		newSecs[sec.ValueHash] = sec
		prev, ok := oldSecs[sec.ValueHash]
		if !ok {
			score := 65
			interest := "medium"
			switch strings.ToLower(sec.Severity) {
			case output.SeverityCritical:
				score, interest = 100, "high"
			case output.SeverityHigh:
				score, interest = 90, "high"
			case output.SeverityMedium:
				score, interest = 80, "high"
			}
			res.Changes = append(res.Changes, Change{
				Category:      "new_secret",
				Interest:      interest,
				InterestScore: score,
				Summary:       fmt.Sprintf("%s [%s] sha256:%s", sec.RuleID, strings.ToUpper(sec.Severity), shortHash(sec.ValueHash)),
				RuleID:        sec.RuleID,
				URL:           sec.SourceURL,
				NewValue:      "sha256:" + shortHash(sec.ValueHash),
				IsNew:         true,
			})
			continue
		}
		if prev.Severity != "" && sec.Severity != "" && !strings.EqualFold(prev.Severity, sec.Severity) {
			score := 25
			interest := "low"
			if output.SeverityRank(sec.Severity) > output.SeverityRank(prev.Severity) {
				score = 75
				interest = "high"
			}
			res.Changes = append(res.Changes, Change{
				Category:      "changed_severity",
				Interest:      interest,
				InterestScore: score,
				Summary:       fmt.Sprintf("secret severity changed %s (sha256:%s): %s -> %s", sec.RuleID, shortHash(sec.ValueHash), prev.Severity, sec.Severity),
				RuleID:        sec.RuleID,
				OldValue:      prev.Severity,
				NewValue:      sec.Severity,
			})
		}
	}
	for _, sec := range oldSnap.Secrets {
		if _, ok := newSecs[sec.ValueHash]; !ok {
			res.Changes = append(res.Changes, Change{
				Category:      "removed_secret",
				Interest:      "low",
				InterestScore: 15,
				Summary:       fmt.Sprintf("removed secret %s sha256:%s", sec.RuleID, shortHash(sec.ValueHash)),
				RuleID:        sec.RuleID,
				OldValue:      "sha256:" + shortHash(sec.ValueHash),
			})
		}
	}

	slices.SortFunc(res.Changes, func(a, b Change) int {
		if c := cmp.Compare(b.InterestScore, a.InterestScore); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Category, b.Category); c != 0 {
			return c
		}
		return cmp.Compare(a.Summary, b.Summary)
	})
	return res
}

// Write renders a diff Result to w according to opts.
func Write(w io.Writer, res Result, opts WriteOptions) error {
	if opts.OnlyNewEndpoints {
		for _, ch := range res.Changes {
			if ch.Category == "new_endpoint" {
				if _, err := fmt.Fprintf(w, "%s %s\n", ch.Method, ch.URL); err != nil {
					return err
				}
			}
		}
		return nil
	}

	switch strings.ToLower(strings.TrimSpace(opts.Format)) {
	case "", "text":
		return writeText(w, res)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	case "md":
		return writeMarkdown(w, res)
	default:
		return fmt.Errorf("unsupported diff format %q (use text, json, or md)", opts.Format)
	}
}

func writeText(w io.Writer, res Result) error {
	if len(res.Changes) == 0 {
		_, err := io.WriteString(w, "No changes detected.\n")
		return err
	}
	for _, ch := range res.Changes {
		marker := "[-]"
		if ch.IsNew {
			marker = "[NEW]"
		} else if ch.Category == "changed_asset" || ch.Category == "changed_severity" {
			marker = "[CHG]"
		}
		if _, err := fmt.Fprintf(w, "%s [%s] (%s) %s\n", marker, strings.ToUpper(ch.Interest), ch.Category, ch.Summary); err != nil {
			return err
		}
	}
	return nil
}

func writeMarkdown(w io.Writer, res Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# jsmine Diff: %s\n\n", res.Target)
	fmt.Fprintf(&b, "- From: `%s` (%s)\n", res.FromID, res.FromTime)
	fmt.Fprintf(&b, "- To: `%s` (%s)\n", res.ToID, res.ToTime)
	fmt.Fprintf(&b, "- Total changes: **%d**\n\n", len(res.Changes))
	if len(res.Changes) == 0 {
		b.WriteString("No changes detected.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	b.WriteString("| Marker | Interest | Category | Summary |\n| --- | --- | --- | --- |\n")
	for _, ch := range res.Changes {
		marker := "REM"
		if ch.IsNew {
			marker = "**NEW**"
		} else if ch.Category == "changed_asset" || ch.Category == "changed_severity" {
			marker = "CHG"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", marker, strings.ToUpper(ch.Interest), ch.Category, strings.ReplaceAll(ch.Summary, "|", `\|`))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func epKey(ep store.EndpointRecord) string {
	return strings.ToUpper(strings.TrimSpace(ep.Method)) + " " + strings.TrimSpace(ep.URL)
}

func diffStrings(oldList, newList []string) []string {
	oldSet := make(map[string]struct{}, len(oldList))
	for _, s := range oldList {
		oldSet[s] = struct{}{}
	}
	var added []string
	seen := make(map[string]struct{})
	for _, s := range newList {
		if _, ok := oldSet[s]; ok {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		added = append(added, s)
	}
	slices.Sort(added)
	return added
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
