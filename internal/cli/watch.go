package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/jagath-sajjan/jsmine/internal/config"
	"github.com/jagath-sajjan/jsmine/internal/diff"
	"github.com/jagath-sajjan/jsmine/internal/notify"
	"github.com/jagath-sajjan/jsmine/internal/output"
	"github.com/jagath-sajjan/jsmine/internal/scope"
	"github.com/jagath-sajjan/jsmine/internal/store"
	"github.com/jagath-sajjan/jsmine/internal/tui"
)

const (
	defaultWatchInterval = 30 * time.Minute
	defaultWatchJitter   = 0.10
	maxWatchBackoff      = 2 * time.Hour
)

type watchState struct {
	Targets map[string]targetWatchState `json:"targets"`
}

type targetWatchState struct {
	LastRun           time.Time `json:"last_run"`
	LastSnapshotID    string    `json:"last_snapshot_id,omitempty"`
	ConsecutiveErrors int       `json:"consecutive_errors,omitempty"`
	NextDue           time.Time `json:"next_due,omitempty"`
}

func loadWatchState(storeDir string) watchState {
	path := filepath.Join(storeDir, "watch_state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return watchState{Targets: make(map[string]targetWatchState)}
	}
	var st watchState
	if err := json.Unmarshal(data, &st); err != nil || st.Targets == nil {
		return watchState{Targets: make(map[string]targetWatchState)}
	}
	return st
}

func saveWatchState(storeDir string, st watchState) error {
	path := filepath.Join(storeDir, "watch_state.json")
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(storeDir, ".watch-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func jitteredDuration(base time.Duration, fraction float64) time.Duration {
	if base <= 0 || fraction <= 0 {
		return base
	}
	spread := int64(float64(base) * fraction)
	if spread <= 0 {
		return base
	}
	// #nosec G404 -- non-cryptographic watch scheduling jitter
	offset := rand.Int64N(spread*2+1) - spread
	d := base + time.Duration(offset)
	if d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

func backoffDuration(base time.Duration, consecutiveErrors int, jitter float64) time.Duration {
	if consecutiveErrors <= 0 {
		return jitteredDuration(base, jitter)
	}
	shift := consecutiveErrors - 1
	if shift > 6 {
		shift = 6
	}
	d := base << shift
	if d > maxWatchBackoff || d <= 0 {
		d = maxWatchBackoff
	}
	return jitteredDuration(d, jitter)
}

func newWatchCommand(opts Options) *cobra.Command {
	var (
		interval      time.Duration
		jitter        float64
		storeDir      string
		scopeFile     string
		includeHosts  []string
		concurrency   int
		rate          float64
		timeout       time.Duration
		retries       int
		proxy         string
		insecure      bool
		quietFirst    bool
		notifyOn      []string
		discordHook   string
		slackHook     string
		genericHook   string
		telegramToken string
		telegramChat  string
		maxRuns       int
		tuiMode       bool
		noColor       bool
		quiet         bool
		verbose       bool
	)

	cmd := &cobra.Command{
		Use:   "watch <target...>",
		Short: "Continuously monitor targets, diff snapshots, and send opt-in alerts",
		Long: "Periodically scan targets, persist snapshots, diff attack-surface changes, and send optional webhook/bot alerts.\n\n" +
			authorizedUseNotice,
		Args: cobra.MinimumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if interval <= 0 {
				return usageErr(errors.New("--interval must be positive"))
			}
			if jitter < 0 || jitter > 0.5 {
				return usageErr(errors.New("--jitter must be between 0 and 0.5"))
			}
			notifyFilter, err := notify.ParseFilter(notifyOn)
			if err != nil {
				return usageErr(err)
			}

			defaultUA := fmt.Sprintf("jsmine/%s (+https://github.com/jagath-sajjan/jsmine)", opts.BuildInfo.Version)
			ov := config.Overrides{
				ScopeFile:    ptrIfChanged(c, "scope-file", scopeFile),
				Concurrency:  intPtrIfChanged(c, "concurrency", concurrency),
				Rate:         floatPtrIfChanged(c, "rate", rate),
				Timeout:      durPtrIfChanged(c, "timeout", timeout),
				Retries:      intPtrIfChanged(c, "retries", retries),
				Proxy:        ptrIfChanged(c, "proxy", proxy),
				Insecure:     boolPtrIfChanged(c, "insecure", insecure),
				StoreDir:     ptrIfChanged(c, "store-dir", storeDir),
				Quiet:        boolPtrIfChanged(c, "quiet", quiet),
				Verbose:      boolPtrIfChanged(c, "verbose", verbose),
				DiscordHook:  ptrIfChanged(c, "discord-webhook", discordHook),
				SlackHook:    ptrIfChanged(c, "slack-webhook", slackHook),
				GenericHook:  ptrIfChanged(c, "webhook", genericHook),
				TelegramTok:  ptrIfChanged(c, "telegram-token", telegramToken),
				TelegramChat: ptrIfChanged(c, "telegram-chat-id", telegramChat),
			}
			if c.Flags().Changed("include-host") {
				ov.IncludeHosts = includeHosts
				ov.HasInclude = true
			}

			cfg, err := config.Load(config.LoadOptions{
				ConfigPaths:      opts.ConfigPaths,
				LookupEnv:        opts.LookupEnv,
				Flags:            ov,
				DefaultUserAgent: defaultUA,
			})
			if err != nil {
				return usageErr(fmt.Errorf("configuration error: %w", err))
			}

			logger := NewLogger(opts.Stderr, cfg.Quiet, cfg.Verbose)
			st, err := store.Open(cfg.StoreDir)
			if err != nil {
				return runtimeErr(err)
			}
			cfg.StoreDir = st.RootDir()
			cfg.SaveSnapshot = true

			gate, err := scope.BuildGate(args, cfg.IncludeHosts, cfg.ScopeFile)
			if err != nil {
				return usageErr(err)
			}

			notifier := notify.New(notify.Config{
				DiscordWebhook: cfg.DiscordWebhook,
				SlackWebhook:   cfg.SlackWebhook,
				GenericWebhook: cfg.GenericWebhook,
				TelegramToken:  cfg.TelegramToken,
				TelegramChatID: cfg.TelegramChatID,
				Logger:         logger,
			})

			var tuiSend func(tea.Msg)
			if tuiMode && output.IsTerminal(opts.Stdin) && output.IsTerminal(opts.Stdout) {
				err := tui.Run(c.Context(), opts.Stdin, opts.Stdout, tui.Options{
					Mode:      "WATCH",
					Target:    strings.Join(args, ", "),
					NoRedact:  cfg.NoRedact,
					NoColor:   cfg.NoColor || noColor,
					LookupEnv: opts.LookupEnv,
				}, func(ctx context.Context, send func(tea.Msg)) {
					tuiSend = send
					runWatchLoop(ctx, args, cfg, gate, st, notifier, notifyFilter, interval, jitter, quietFirst, maxRuns, opts, logger, tuiSend)
					send(tui.ScanDoneMsg{})
				})
				if !errors.Is(err, tui.ErrNotTTY) {
					if err != nil {
						return runtimeErr(err)
					}
					return nil
				}
			} else if tuiMode {
				logger.Debug("--tui requested on non-TTY; falling back to standard output")
			}

			return runWatchLoop(c.Context(), args, cfg, gate, st, notifier, notifyFilter, interval, jitter, quietFirst, maxRuns, opts, logger, nil)
		},
	}

	f := cmd.Flags()
	f.DurationVar(&interval, "interval", defaultWatchInterval, "Polling interval between scan cycles")
	f.Float64Var(&jitter, "jitter", defaultWatchJitter, "Random jitter fraction applied to intervals (0-0.5)")
	f.StringVar(&storeDir, "store-dir", "", "Snapshot and watch state directory (default: $XDG_DATA_HOME/jsmine)")
	f.StringVar(&scopeFile, "scope-file", "", "Path to scope rules file")
	f.StringArrayVar(&includeHosts, "include-host", nil, "Additional host or scope rule to allow (repeatable)")
	f.IntVarP(&concurrency, "concurrency", "c", config.DefaultConcurrency, "Maximum concurrent workers")
	f.Float64Var(&rate, "rate", config.DefaultRate, "Maximum requests per second")
	f.DurationVar(&timeout, "timeout", config.DefaultTimeout, "Per-request timeout")
	f.IntVar(&retries, "retries", config.DefaultRetries, "Maximum retries for transient errors")
	f.StringVar(&proxy, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL")
	f.BoolVar(&insecure, "insecure", false, "Skip TLS certificate verification")
	f.BoolVar(&quietFirst, "quiet-first-run", false, "Do not send notifications on the initial baseline scan")
	f.StringSliceVar(&notifyOn, "notify-on", nil, "Notify only on matching severities/categories (e.g. high,critical,new_secret,new_endpoint)")
	f.StringVar(&discordHook, "discord-webhook", "", "Discord webhook URL (or JSMINE_DISCORD_WEBHOOK)")
	f.StringVar(&slackHook, "slack-webhook", "", "Slack webhook URL (or JSMINE_SLACK_WEBHOOK)")
	f.StringVar(&genericHook, "webhook", "", "Generic JSON webhook URL (or JSMINE_WEBHOOK_URL)")
	f.StringVar(&telegramToken, "telegram-token", "", "Telegram bot token (or JSMINE_TELEGRAM_TOKEN)")
	f.StringVar(&telegramChat, "telegram-chat-id", "", "Telegram chat ID (or JSMINE_TELEGRAM_CHAT_ID)")
	f.IntVar(&maxRuns, "max-runs", 0, "Stop after N cycles (0 = run until interrupted)")
	f.BoolVar(&tuiMode, "tui", false, "Launch interactive terminal UI (degrades to normal output when not a TTY)")
	f.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")
	f.BoolVarP(&quiet, "quiet", "q", false, "Suppress info and warning logs on stderr")
	f.BoolVarP(&verbose, "verbose", "v", false, "Enable debug logging on stderr")

	_ = strings.TrimSpace
	return cmd
}

func runWatchLoop(
	ctx context.Context,
	args []string,
	cfg config.Config,
	gate *scope.Gate,
	st *store.Store,
	notifier *notify.Notifier,
	notifyFilter notify.Filter,
	interval time.Duration,
	jitter float64,
	quietFirst bool,
	maxRuns int,
	opts Options,
	logger interface {
		Info(string, ...any)
		Warn(string, ...any)
		Debug(string, ...any)
	},
	send func(tea.Msg),
) error {
	state := loadWatchState(st.RootDir())
	runCount := 0

	for {
		if ctx.Err() != nil {
			logger.Info("watch shutting down gracefully")
			return nil
		}

		for _, target := range args {
			if ctx.Err() != nil {
				logger.Info("watch shutting down gracefully")
				return nil
			}
			ok, reason := gate.Allowed(target)
			if !ok {
				logger.Warn("watch target skipped (out of scope)", "target", target, "reason", reason)
				continue
			}

			ts := state.Targets[target]
			if !ts.NextDue.IsZero() && time.Now().Before(ts.NextDue) && runCount == 0 {
				wait := time.Until(ts.NextDue)
				if wait > interval {
					wait = interval
				}
				logger.Info("respecting persisted watch schedule", "target", target, "wait", wait.Round(time.Second))
				if !sleepCtx(ctx, wait) {
					return nil
				}
			}

			if send != nil {
				send(tui.ProgressMsg(fmt.Sprintf("cycle %d: scanning %s", runCount+1, target)))
			}
			prevSnap, _ := st.Latest(target)
			findings, scanErr := opts.Scanner.Scan(ctx, ScanRequest{
				Targets: []string{target},
				Config:  cfg,
				Scope:   gate,
				Logger:  NewLogger(opts.Stderr, cfg.Quiet, cfg.Verbose),
			})
			if scanErr != nil {
				ts.ConsecutiveErrors++
				ts.LastRun = time.Now().UTC()
				delay := backoffDuration(interval, ts.ConsecutiveErrors, jitter)
				ts.NextDue = time.Now().UTC().Add(delay)
				state.Targets[target] = ts
				_ = saveWatchState(st.RootDir(), state)
				logger.Warn("watch scan failed; backing off", "target", target, "errors", ts.ConsecutiveErrors, "next_delay", delay.Round(time.Second), "err", scanErr)
				continue
			}
			if send != nil {
				send(tui.FindingsMsg(findings))
			}

			newSnap, snapErr := st.Latest(target)
			if snapErr != nil || newSnap == nil {
				_, saved, saveErr := buildAndSaveSnapshot(cfg, target, nil, nil, findings, opts.BuildInfo.Version)
				if saveErr == nil {
					newSnap = &saved
				}
			} else if prevSnap != nil && newSnap.ID == prevSnap.ID {
				_, saved, saveErr := buildAndSaveSnapshot(cfg, target, nil, nil, findings, opts.BuildInfo.Version)
				if saveErr == nil {
					newSnap = &saved
				}
			}

			ts.ConsecutiveErrors = 0
			ts.LastRun = time.Now().UTC()
			ts.NextDue = time.Now().UTC().Add(jitteredDuration(interval, jitter))
			if newSnap != nil {
				ts.LastSnapshotID = newSnap.ID
			}
			state.Targets[target] = ts
			if err := saveWatchState(st.RootDir(), state); err != nil {
				logger.Warn("failed to persist watch state", "err", err)
			}

			if prevSnap == nil {
				if quietFirst {
					logger.Info("baseline snapshot saved (quiet-first-run)", "target", target)
				} else if notifier.Enabled() && newSnap != nil {
					msg := notify.Message{
						Target:   target,
						ToID:     newSnap.ID,
						Baseline: true,
						Summary:  fmt.Sprintf("%d endpoints, %d secrets", len(newSnap.Endpoints), len(newSnap.Secrets)),
					}
					if err := notifier.Send(ctx, msg); err != nil {
						logger.Warn("baseline notification failed", "target", target, "err", err)
					}
				}
				continue
			}
			if newSnap == nil {
				continue
			}
			diffRes := diff.Compare(*prevSnap, *newSnap)
			matched := notifyFilter.Match(diffRes.Changes)
			if send != nil {
				send(tui.DiffMsg(diffRes.Changes))
			}
			if len(matched) == 0 {
				logger.Info("watch scan complete (no matching changes)", "target", target)
				continue
			}

			if send == nil {
				if err := diff.Write(opts.Stdout, diff.Result{
					Target:   target,
					FromID:   prevSnap.ID,
					ToID:     newSnap.ID,
					FromTime: diffRes.FromTime,
					ToTime:   diffRes.ToTime,
					Changes:  matched,
				}, diff.WriteOptions{Format: "text"}); err != nil {
					logger.Warn("failed to write watch diff output", "err", err)
				}
			}

			if notifier.Enabled() {
				msg := notify.Message{
					Target:  target,
					FromID:  prevSnap.ID,
					ToID:    newSnap.ID,
					Summary: fmt.Sprintf("diff %s -> %s", prevSnap.ID, newSnap.ID),
					Changes: matched,
				}
				if err := notifier.Send(ctx, msg); err != nil {
					logger.Warn("notification delivery failed", "target", target, "err", err)
				}
			}
		}

		runCount++
		if maxRuns > 0 && runCount >= maxRuns {
			return nil
		}

		wait := jitteredDuration(interval, jitter)
		if send != nil {
			send(tui.ProgressMsg(fmt.Sprintf("cycle %d complete; next in %s", runCount, wait.Round(time.Second))))
		}
		logger.Debug("watch sleeping until next cycle", "delay", wait.Round(time.Second))
		if !sleepCtx(ctx, wait) {
			logger.Info("watch shutting down gracefully")
			return nil
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func ptrIfChanged(cmd *cobra.Command, name, val string) *string {
	if !cmd.Flags().Changed(name) {
		return nil
	}
	v := val
	return &v
}

func intPtrIfChanged(cmd *cobra.Command, name string, val int) *int {
	if !cmd.Flags().Changed(name) {
		return nil
	}
	v := val
	return &v
}

func floatPtrIfChanged(cmd *cobra.Command, name string, val float64) *float64 {
	if !cmd.Flags().Changed(name) {
		return nil
	}
	v := val
	return &v
}

func durPtrIfChanged(cmd *cobra.Command, name string, val time.Duration) *time.Duration {
	if !cmd.Flags().Changed(name) {
		return nil
	}
	v := val
	return &v
}

func boolPtrIfChanged(cmd *cobra.Command, name string, val bool) *bool {
	if !cmd.Flags().Changed(name) {
		return nil
	}
	v := val
	return &v
}
