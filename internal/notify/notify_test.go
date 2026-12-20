package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jagath-sajjan/jsmine/internal/diff"
)

func TestSendAllProvidersAndBatching(t *testing.T) {
	var discordBody, slackBody, genericBody, telegramBody string
	var telegramPath string

	discordSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		discordBody = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer discordSrv.Close()

	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		slackBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	genericSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		genericBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer genericSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		telegramPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		telegramBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	n := New(Config{
		DiscordWebhook: discordSrv.URL + "/api/webhooks/123/secret-discord",
		SlackWebhook:   slackSrv.URL + "/services/T/B/secret-slack",
		GenericWebhook: genericSrv.URL + "/hook?token=secret-generic",
		TelegramToken:  "123456:FAKE_TG_TOKEN",
		TelegramChatID: "987654",
		TelegramAPIURL: tgSrv.URL,
		MinInterval:    time.Millisecond,
	})

	msg := Message{
		Target:  "https://target.example",
		FromID:  "s1",
		ToID:    "s2",
		Summary: "diff s1 -> s2",
		Changes: []diff.Change{
			{Category: "new_endpoint", Interest: "high", InterestScore: 85, Summary: "POST /api/admin/reset", IsNew: true},
			{Category: "new_secret", Interest: "high", InterestScore: 100, Summary: "stripe-secret-key [CRITICAL] sha256:abcd1234", IsNew: true},
		},
	}
	if err := n.Send(context.Background(), msg); err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if !strings.Contains(discordBody, "POST /api/admin/reset") {
		t.Errorf("unexpected discord payload: %s", discordBody)
	}
	if !strings.Contains(slackBody, "stripe-secret-key") {
		t.Errorf("unexpected slack payload: %s", slackBody)
	}
	var parsed Message
	if err := json.Unmarshal([]byte(genericBody), &parsed); err != nil || len(parsed.Changes) != 2 {
		t.Errorf("unexpected generic payload: %s (err=%v)", genericBody, err)
	}
	if telegramPath != "/bot123456:FAKE_TG_TOKEN/sendMessage" || !strings.Contains(telegramBody, `"chat_id":"987654"`) {
		t.Errorf("unexpected telegram request: path=%q body=%s", telegramPath, telegramBody)
	}
}

func TestRetriesAndRedactsWebhookURLsInErrors(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(Config{
		SlackWebhook: srv.URL + "/services/SUPERSECRET",
		MinInterval:  time.Millisecond,
		Retries:      2,
		BackoffBase:  5 * time.Millisecond,
	})
	if err := n.Send(context.Background(), Message{Target: "t", Summary: "s"}); err != nil {
		t.Fatalf("expected retry success, got %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempts.Load())
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer failSrv.Close()

	failN := New(Config{
		DiscordWebhook: failSrv.URL + "/api/webhooks/999/MY_TOP_SECRET_TOKEN",
		MinInterval:    time.Millisecond,
		Retries:        0,
	})
	err := failN.Send(context.Background(), Message{Target: "t"})
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if strings.Contains(err.Error(), "MY_TOP_SECRET_TOKEN") {
		t.Fatalf("webhook token leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in error: %v", err)
	}
}

func TestFilterMatch(t *testing.T) {
	f, err := ParseFilter([]string{"high,new_endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	changes := []diff.Change{
		{Category: "new_asset", Interest: "low", InterestScore: 20, IsNew: true},
		{Category: "new_endpoint", Interest: "medium", InterestScore: 40, IsNew: true},
		{Category: "new_secret", Interest: "high", InterestScore: 90, IsNew: true},
	}
	matched := f.Match(changes)
	if len(matched) != 2 {
		t.Fatalf("expected 2 matched changes, got %+v", matched)
	}
}
