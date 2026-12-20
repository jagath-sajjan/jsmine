# Continuous Monitoring (`watch`) & Notifications

> **Authorized testing only.** Only monitor targets you own or have explicit
> written permission to scan continuously.

## Quick Start

```sh
# Monitor two targets every 30m, suppress baseline alert, notify on high/critical
export JSMINE_SLACK_WEBHOOK="https://hooks.slack.com/services/..."
jsmine watch https://app.example.com https://api.example.com \
  --interval 30m \
  --quiet-first-run \
  --notify-on high,critical,new_secret,new_endpoint
```

Watch persists per-target schedule state in `<store-dir>/watch_state.json`, so
restarts honor remaining backoff/schedule timing cleanly.

## Notification Providers (`internal/notify`)

Notifications are **strictly opt-in** and batched per target cycle. Webhook
URLs and Telegram tokens are **redacted** in all logs and error messages.

| Provider | Flag | Env var |
| --- | --- | --- |
| Discord | `--discord-webhook` | `JSMINE_DISCORD_WEBHOOK` |
| Slack | `--slack-webhook` | `JSMINE_SLACK_WEBHOOK` |
| Generic JSON | `--webhook` | `JSMINE_WEBHOOK_URL` |
| Telegram | `--telegram-token`, `--telegram-chat-id` | `JSMINE_TELEGRAM_TOKEN`, `JSMINE_TELEGRAM_CHAT_ID` |

`--notify-on` accepts comma-separated severities (`info`, `low`, `medium`,
`high`, `critical`) and/or categories (`new_secret`, `new_endpoint`,
`new_params`, `new_asset`, `changed_asset`, `changed_severity`).

## systemd Unit Example

`/etc/systemd/system/jsmine-watch.service`:

```ini
[Unit]
Description=jsmine continuous JavaScript monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=jsmine
Group=jsmine
EnvironmentFile=/etc/jsmine/watch.env
ExecStart=/usr/local/bin/jsmine watch https://target.example \
  --interval 30m \
  --store-dir /var/lib/jsmine \
  --scope-file /etc/jsmine/scope.txt \
  --quiet-first-run \
  --notify-on high,critical,new_secret,new_endpoint
Restart=on-failure
RestartSec=30s
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/jsmine

[Install]
WantedBy=multi-user.target
```

## Docker Usage

Build the static non-root distroless image:

```sh
docker build -t jsmine:local .
```

Run `watch` with a persistent snapshot volume and env file (do not commit the
env file):

```sh
docker run --rm \
  --env-file ./watch.env \
  -v "$(pwd)/jsmine-data:/data" \
  jsmine:local watch https://target.example \
    --store-dir /data/store \
    --maps-dir /data/sources \
    --interval 30m \
    --quiet-first-run
```

## GitHub Actions Cron Example

```yaml
name: jsmine-monitor

on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      - name: Build jsmine
        run: CGO_ENABLED=0 go build -o jsmine ./cmd/jsmine
      - name: Restore snapshot cache
        uses: actions/cache@v4
        with:
          path: .jsmine-store
          key: jsmine-store-${{ github.run_id }}
          restore-keys: jsmine-store-
      - name: Run single watch cycle
        env:
          JSMINE_SLACK_WEBHOOK: ${{ secrets.JSMINE_SLACK_WEBHOOK }}
        run: |
          ./jsmine watch https://target.example \
            --store-dir .jsmine-store \
            --max-runs 1 \
            --quiet-first-run \
            --notify-on high,critical,new_secret,new_endpoint
```
