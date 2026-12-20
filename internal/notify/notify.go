package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jagath-sajjan/jsmine/internal/diff"
)

const (
	maxMessageChanges = 10
	defaultTimeout    = 10 * time.Second
	defaultMinGap     = 500 * time.Millisecond
)

// Config holds opt-in notification destinations. Never log raw webhook URLs or
// bot tokens from this struct; use RedactURL for diagnostics.
type Config struct {
	DiscordWebhook string
	SlackWebhook   string
	GenericWebhook string
	TelegramToken  string
	TelegramChatID string
	TelegramAPIURL string // optional override for tests (default https://api.telegram.org)
	MinInterval    time.Duration
	Retries        int
	BackoffBase    time.Duration
	HTTPClient     *http.Client
	Logger         *slog.Logger
}

// Enabled reports whether at least one notification destination is configured.
func (c Config) Enabled() bool {
	return strings.TrimSpace(c.DiscordWebhook) != "" ||
		strings.TrimSpace(c.SlackWebhook) != "" ||
		strings.TrimSpace(c.GenericWebhook) != "" ||
		(strings.TrimSpace(c.TelegramToken) != "" && strings.TrimSpace(c.TelegramChatID) != "")
}

// Filter controls which diff changes trigger notifications (--notify-on).
// Empty filter allows all new/high-interest changes (IsNew or changed_severity).
type Filter struct {
	Severities map[string]bool
	Categories map[string]bool
}

// ParseFilter parses a comma-separated list of severities (`high`, `critical`,
// `medium`, `low`, `info`) and/or change categories (`new_secret`,
// `new_endpoint`, `new_params`, `changed_severity`, `changed_asset`, `new_asset`).
func ParseFilter(raw []string) (Filter, error) {
	f := Filter{
		Severities: make(map[string]bool),
		Categories: make(map[string]bool),
	}
	for _, item := range raw {
		for _, tok := range strings.Split(item, ",") {
			v := strings.ToLower(strings.TrimSpace(tok))
			if v == "" {
				continue
			}
			switch v {
			case "info", "low", "medium", "high", "critical":
				f.Severities[v] = true
			case "secret", "secrets", "new_secret":
				f.Categories["new_secret"] = true
			case "endpoint", "endpoints", "new_endpoint":
				f.Categories["new_endpoint"] = true
			case "param", "params", "new_params":
				f.Categories["new_params"] = true
			case "asset", "assets", "new_asset":
				f.Categories["new_asset"] = true
			case "changed_asset":
				f.Categories["changed_asset"] = true
			case "changed_severity":
				f.Categories["changed_severity"] = true
			default:
				return Filter{}, fmt.Errorf("invalid --notify-on filter value %q", tok)
			}
		}
	}
	return f, nil
}

// Match returns the subset of changes matching f.
func (f Filter) Match(changes []diff.Change) []diff.Change {
	noRules := len(f.Severities) == 0 && len(f.Categories) == 0
	var out []diff.Change
	for _, ch := range changes {
		if noRules {
			if ch.IsNew || ch.Category == "changed_severity" {
				out = append(out, ch)
			}
			continue
		}
		if f.Categories[ch.Category] {
			out = append(out, ch)
			continue
		}
		if len(f.Severities) > 0 && f.Severities[changeSeverity(ch)] {
			out = append(out, ch)
		}
	}
	return out
}

func changeSeverity(ch diff.Change) string {
	switch strings.ToLower(ch.Interest) {
	case "high":
		if ch.InterestScore >= 100 {
			return "critical"
		}
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

// Message represents a batched notification for a single target cycle.
type Message struct {
	Target   string        `json:"target"`
	FromID   string        `json:"from_id,omitempty"`
	ToID     string        `json:"to_id,omitempty"`
	Baseline bool          `json:"baseline,omitempty"`
	Summary  string        `json:"summary"`
	Changes  []diff.Change `json:"changes"`
}

// Notifier dispatches rate-limited, retried notifications to configured hooks.
type Notifier struct {
	cfg    Config
	client *http.Client
	logger *slog.Logger
	mu     sync.Mutex
	lastTx time.Time
}

// New constructs a Notifier from cfg.
func New(cfg Config) *Notifier {
	if cfg.MinInterval <= 0 {
		cfg.MinInterval = defaultMinGap
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	}
	if cfg.BackoffBase <= 0 {
		cfg.BackoffBase = 250 * time.Millisecond
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Notifier{cfg: cfg, client: client, logger: logger}
}

// Enabled reports whether any provider is configured.
func (n *Notifier) Enabled() bool {
	return n != nil && n.cfg.Enabled()
}

// Send dispatches a batched message to every configured provider, returning a
// joined error if any provider fails after retries. Webhook URLs and tokens
// are always redacted in logs and error strings.
func (n *Notifier) Send(ctx context.Context, msg Message) error {
	if !n.Enabled() {
		return nil
	}
	text := formatCompactText(msg)

	var errs []error
	if u := strings.TrimSpace(n.cfg.DiscordWebhook); u != "" {
		payload := map[string]any{"content": text}
		if err := n.postJSON(ctx, "discord", u, payload); err != nil {
			errs = append(errs, err)
		}
	}
	if u := strings.TrimSpace(n.cfg.SlackWebhook); u != "" {
		payload := map[string]any{"text": text}
		if err := n.postJSON(ctx, "slack", u, payload); err != nil {
			errs = append(errs, err)
		}
	}
	if u := strings.TrimSpace(n.cfg.GenericWebhook); u != "" {
		if err := n.postJSON(ctx, "webhook", u, msg); err != nil {
			errs = append(errs, err)
		}
	}
	if tok := strings.TrimSpace(n.cfg.TelegramToken); tok != "" && strings.TrimSpace(n.cfg.TelegramChatID) != "" {
		base := strings.TrimRight(n.cfg.TelegramAPIURL, "/")
		if base == "" {
			base = "https://api.telegram.org"
		}
		endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, tok)
		payload := map[string]any{
			"chat_id":                  strings.TrimSpace(n.cfg.TelegramChatID),
			"text":                     text,
			"disable_web_page_preview": true,
		}
		if err := n.postJSON(ctx, "telegram", endpoint, payload); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (n *Notifier) waitRate(ctx context.Context) error {
	n.mu.Lock()
	gap := n.cfg.MinInterval - time.Since(n.lastTx)
	if gap > 0 {
		n.mu.Unlock()
		t := time.NewTimer(gap)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		n.mu.Lock()
	}
	n.lastTx = time.Now()
	n.mu.Unlock()
	return nil
}

func (n *Notifier) postJSON(ctx context.Context, provider, targetURL string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("notify %s: marshal payload: %w", provider, err)
	}
	redacted := RedactURL(targetURL)

	var lastErr error
	for attempt := 0; attempt <= n.cfg.Retries; attempt++ {
		if err := n.waitRate(ctx); err != nil {
			return fmt.Errorf("notify %s (%s): cancelled: %w", provider, redacted, err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("notify %s (%s): build request: %w", provider, redacted, err)
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := n.client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				n.logger.Debug("notification delivered", "provider", provider, "target", redacted)
				return nil
			}
			lastErr = fmt.Errorf("notify %s (%s): HTTP %d", provider, redacted, resp.StatusCode)
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return lastErr
			}
		} else {
			// Strip the raw URL from *url.Error so webhook tokens never leak.
			var ue *url.Error
			if errors.As(err, &ue) {
				lastErr = fmt.Errorf("notify %s (%s): %s", provider, redacted, ue.Err)
			} else {
				lastErr = fmt.Errorf("notify %s (%s): request failed", provider, redacted)
			}
		}

		if attempt < n.cfg.Retries && ctx.Err() == nil {
			delay := n.cfg.BackoffBase << attempt
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return fmt.Errorf("notify %s (%s): cancelled", provider, redacted)
			case <-t.C:
			}
		}
	}
	return lastErr
}

// RedactURL strips path, query, and userinfo from a webhook/bot URL so secret
// tokens never appear in logs or error messages.
func RedactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[REDACTED_URL]"
	}
	return u.Scheme + "://" + u.Host + "/[REDACTED]"
}

func formatCompactText(msg Message) string {
	var b strings.Builder
	if msg.Baseline {
		fmt.Fprintf(&b, "jsmine baseline: %s (%s)\n", msg.Target, msg.Summary)
	} else {
		fmt.Fprintf(&b, "jsmine update: %s — %d change(s)\n", msg.Target, len(msg.Changes))
	}
	if msg.Summary != "" && !msg.Baseline {
		fmt.Fprintf(&b, "%s\n", msg.Summary)
	}
	limit := len(msg.Changes)
	if limit > maxMessageChanges {
		limit = maxMessageChanges
	}
	for i := 0; i < limit; i++ {
		ch := msg.Changes[i]
		marker := "[CHG]"
		if ch.IsNew {
			marker = "[NEW]"
		}
		fmt.Fprintf(&b, "%s [%s] %s\n", marker, strings.ToUpper(ch.Interest), ch.Summary)
	}
	if len(msg.Changes) > limit {
		fmt.Fprintf(&b, "...and %d more change(s)\n", len(msg.Changes)-limit)
	}
	return strings.TrimSpace(b.String())
}
