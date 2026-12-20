package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/config"
	"github.com/jagath-sajjan/jsmine/internal/diff"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/store"
)

func buildAndSaveSnapshot(
	cfg config.Config,
	target string,
	assets []collect.Asset,
	frameworks []string,
	findings []output.Finding,
	version string,
) ([]output.Finding, store.Snapshot, error) {
	st, err := store.Open(cfg.StoreDir)
	if err != nil {
		return findings, store.Snapshot{}, err
	}

	now := time.Now().UTC()
	snap := store.Snapshot{
		Target:    target,
		Timestamp: now,
		Metadata: map[string]string{
			"version": version,
		},
	}
	if len(frameworks) > 0 {
		snap.Metadata["frameworks"] = strings.Join(frameworks, ",")
	}
	for _, a := range assets {
		snap.Assets = append(snap.Assets, store.AssetRecord{
			URL:           a.URL,
			Hash:          a.Hash,
			SourceType:    a.SourceType,
			FromSourceMap: a.FromSourceMap,
			ArchivedAt:    a.ArchivedAt,
		})
	}

	paramSet := make(map[string]struct{})
	for _, f := range findings {
		switch f.Type {
		case "endpoint":
			snap.Endpoints = append(snap.Endpoints, store.EndpointRecord{
				Method:      f.Method,
				URL:         f.Value,
				ResolvedURL: f.ResolvedURL,
				Params:      f.Params,
				Headers:     f.Headers,
				Severity:    f.Severity,
				Confidence:  f.Confidence,
				SourceURL:   f.SourceURL,
			})
			for _, p := range f.Params {
				paramSet[p] = struct{}{}
			}
		case output.FindingTypeSecret:
			rec := store.SecretRecord{
				RuleID:     f.RuleID,
				Severity:   f.Severity,
				Confidence: f.Confidence,
				ValueHash:  store.HashSecret(f.Value),
				SourceURL:  f.SourceURL,
			}
			if cfg.StoreSecrets {
				rec.Value = f.Value
			}
			snap.Secrets = append(snap.Secrets, rec)
		}
	}
	for p := range paramSet {
		snap.Params = append(snap.Params, p)
	}
	slices.Sort(snap.Params)

	saved, err := st.Save(snap)
	if err != nil {
		return findings, store.Snapshot{}, err
	}

	// Attach FirstSeen / LastSeen back onto live findings.
	epSeen := make(map[string]store.EndpointRecord, len(saved.Endpoints))
	for _, ep := range saved.Endpoints {
		epSeen[strings.ToUpper(ep.Method)+" "+ep.URL] = ep
	}
	secSeen := make(map[string]store.SecretRecord, len(saved.Secrets))
	for _, sec := range saved.Secrets {
		secSeen[sec.ValueHash] = sec
	}
	updated := make([]output.Finding, len(findings))
	nowStr := saved.Timestamp.UTC().Format(time.RFC3339)
	for i, f := range findings {
		switch f.Type {
		case "endpoint":
			if rec, ok := epSeen[strings.ToUpper(f.Method)+" "+f.Value]; ok {
				f.FirstSeen = rec.FirstSeen
				f.LastSeen = rec.LastSeen
			}
		case output.FindingTypeSecret:
			if rec, ok := secSeen[store.HashSecret(f.Value)]; ok {
				f.FirstSeen = rec.FirstSeen
				f.LastSeen = rec.LastSeen
			}
		default:
			if f.FirstSeen == "" {
				f.FirstSeen = nowStr
			}
			f.LastSeen = nowStr
		}
		updated[i] = f
	}
	return updated, saved, nil
}

func applyFirstSeenFromPrev(findings []output.Finding, prev *store.Snapshot) {
	if prev == nil {
		return
	}
	epFirst := make(map[string]string, len(prev.Endpoints))
	for _, ep := range prev.Endpoints {
		if ep.FirstSeen != "" {
			epFirst[strings.ToUpper(ep.Method)+" "+ep.URL] = ep.FirstSeen
		}
	}
	secFirst := make(map[string]string, len(prev.Secrets))
	for _, sec := range prev.Secrets {
		if sec.FirstSeen != "" {
			secFirst[sec.ValueHash] = sec.FirstSeen
		}
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for i := range findings {
		switch findings[i].Type {
		case "endpoint":
			if fs, ok := epFirst[strings.ToUpper(findings[i].Method)+" "+findings[i].Value]; ok {
				findings[i].FirstSeen = fs
				findings[i].LastSeen = nowStr
			}
		case output.FindingTypeSecret:
			if fs, ok := secFirst[store.HashSecret(findings[i].Value)]; ok {
				findings[i].FirstSeen = fs
				findings[i].LastSeen = nowStr
			}
		}
	}
}

func newDiffCommand(opts Options) *cobra.Command {
	var (
		fromID   string
		toID     string
		storeDir string
		format   string
		only     string
	)
	cmd := &cobra.Command{
		Use:   "diff <target>",
		Short: "Compare two stored snapshots for a target",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			target := args[0]
			st, err := store.Open(storeDir)
			if err != nil {
				return runtimeErr(err)
			}
			list, warns, err := st.List(target)
			if err != nil {
				return runtimeErr(err)
			}
			for _, w := range warns {
				_, _ = fmt.Fprintf(opts.Stderr, "jsmine: warning: %s\n", w)
			}
			if len(list) == 0 {
				return usageErr(fmt.Errorf("no snapshots found for target %q", target))
			}

			var fromSnap, toSnap store.Snapshot
			if toID != "" {
				toSnap, err = st.Load(target, toID)
			} else {
				toSnap, err = st.Load(target, list[len(list)-1].ID)
			}
			if err != nil {
				return usageErr(err)
			}

			if fromID != "" {
				fromSnap, err = st.Load(target, fromID)
			} else {
				if len(list) < 2 {
					return usageErr(fmt.Errorf("need at least 2 snapshots for %q to diff (found %d)", target, len(list)))
				}
				fromSnap, err = st.Load(target, list[len(list)-2].ID)
			}
			if err != nil {
				return usageErr(err)
			}

			onlyNewEndpoints := false
			if only != "" {
				if t, ok := output.NormalizeTypeAlias(only); ok && t == "endpoint" {
					onlyNewEndpoints = true
				} else {
					return usageErr(fmt.Errorf("unsupported diff --only value %q (use 'endpoints')", only))
				}
			}

			res := diff.Compare(fromSnap, toSnap)
			if err := diff.Write(opts.Stdout, res, diff.WriteOptions{
				Format:           format,
				OnlyNewEndpoints: onlyNewEndpoints,
			}); err != nil {
				return usageErr(err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&fromID, "from", "", "Older snapshot ID (default: second-latest)")
	cmd.Flags().StringVar(&toID, "to", "", "Newer snapshot ID (default: latest)")
	cmd.Flags().StringVar(&storeDir, "store-dir", "", "Snapshot store directory (default: $XDG_DATA_HOME/jsmine)")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text|json|md")
	cmd.Flags().StringVar(&only, "only", "", "Pipe-friendly mode: 'endpoints' emits only new endpoints")
	return cmd
}

func newHistoryCommand(opts Options) *cobra.Command {
	var (
		storeDir string
		format   string
	)
	cmd := &cobra.Command{
		Use:   "history <target>",
		Short: "List stored snapshots for a target",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			target := args[0]
			st, err := store.Open(storeDir)
			if err != nil {
				return runtimeErr(err)
			}
			list, warns, err := st.List(target)
			if err != nil {
				return runtimeErr(err)
			}
			for _, w := range warns {
				_, _ = fmt.Fprintf(opts.Stderr, "jsmine: warning: %s\n", w)
			}
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				if list == nil {
					list = []store.Summary{}
				}
				enc := json.NewEncoder(opts.Stdout)
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(list); err != nil {
					return runtimeErr(err)
				}
			case "", "text":
				if len(list) == 0 {
					_, _ = fmt.Fprintf(opts.Stderr, "jsmine: no snapshots for %q\n", target)
					return nil
				}
				for _, s := range list {
					if _, err := fmt.Fprintf(opts.Stdout, "%s  %s  assets=%d endpoints=%d secrets=%d params=%d\n",
						s.ID, s.Timestamp.UTC().Format(time.RFC3339), s.AssetCount, s.EndpointCount, s.SecretCount, s.ParamCount); err != nil {
						return runtimeErr(err)
					}
				}
			default:
				return usageErr(fmt.Errorf("invalid format %q (use text or json)", format))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&storeDir, "store-dir", "", "Snapshot store directory (default: $XDG_DATA_HOME/jsmine)")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text|json")
	return cmd
}

func newSnapshotsCommand(opts Options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshots",
		Short: "Manage local scan snapshots",
		RunE: func(_ *cobra.Command, _ []string) error {
			return usageErr(errors.New("snapshots requires a subcommand: prune"))
		},
	}

	var (
		storeDir string
		target   string
		keep     int
	)
	pruneCmd := &cobra.Command{
		Use:   "prune",
		Short: "Remove older snapshots, keeping the most recent N per target",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if !c.Flags().Changed("keep") {
				return usageErr(errors.New("--keep N is required"))
			}
			st, err := store.Open(storeDir)
			if err != nil {
				return runtimeErr(err)
			}
			deleted, err := st.Prune(target, keep)
			if err != nil {
				return runtimeErr(err)
			}
			if _, err := fmt.Fprintf(opts.Stdout, "pruned %d snapshot(s)\n", deleted); err != nil {
				return runtimeErr(err)
			}
			return nil
		},
	}
	pruneCmd.Flags().StringVar(&storeDir, "store-dir", "", "Snapshot store directory (default: $XDG_DATA_HOME/jsmine)")
	pruneCmd.Flags().StringVar(&target, "target", "", "Limit pruning to a single target (default: all targets)")
	pruneCmd.Flags().IntVar(&keep, "keep", 0, "Number of most-recent snapshots to keep per target")

	cmd.AddCommand(pruneCmd)
	return cmd
}
