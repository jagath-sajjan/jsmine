# Configuration

`jsmine` works with **zero configuration**. Optional YAML configuration files and
environment variables let you customize defaults.

## Discovery & Precedence

Configuration values are resolved from highest to lowest precedence:

1. **CLI flags** (highest precedence)
2. **Environment variables** (`JSMINE_*`)
3. **Local config file**: `./jsmine.yaml`
4. **User config file**: `~/.config/jsmine/config.yaml`
5. **Built-in defaults** (lowest precedence)

Missing config files are silently ignored. Unknown YAML keys are rejected so
typos fail fast.

## Config Keys

| YAML key | Env var | Default | Description |
| --- | --- | --- | --- |
| `concurrency` | `JSMINE_CONCURRENCY` | `10` | Maximum concurrent worker goroutines (`1..limits.max_concurrency`). |
| `rate` | `JSMINE_RATE` | `10` | Maximum requests per second (`> 0`). |
| `timeout` | `JSMINE_TIMEOUT` | `15s` | Per-request timeout (Go duration string, e.g. `10s`, `1m`). |
| `retries` | `JSMINE_RETRIES` | `2` | Retry count for transient errors (`>= 0`). |
| `headers` | `JSMINE_HEADERS` | `[]` | Custom HTTP headers in `"Name: Value"` form. Env var is newline-separated. |
| `cookie` | `JSMINE_COOKIE` | `""` | Cookie header value attached to requests. |
| `user_agent` | `JSMINE_USER_AGENT` | `jsmine/<version> (+https://github.com/jagath-sajjan/jsmine)` | Custom HTTP `User-Agent` header. |
| `proxy` | `JSMINE_PROXY` | `""` | Proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`). |
| `insecure` | `JSMINE_INSECURE` | `false` | Skip TLS certificate verification. |
| `depth` | `JSMINE_DEPTH` | `2` | Max recursion depth for JS-to-JS reference discovery (`>= 0`). |
| `probe` | `JSMINE_PROBE` | `false` | Probe common JS and manifest paths on target origins. |
| `include_third_party` | `JSMINE_INCLUDE_THIRD_PARTY` | `false` | Include known third-party CDN/vendor JS libraries. |
| `probe_maps` | `JSMINE_PROBE_MAPS` | `true` | Probe `.map` suffix on first-party JS files for exposed source maps. |
| `maps_dir` | `JSMINE_MAPS_DIR` | `""` | Output directory for recovered source map trees (defaults to `./jsmine-out/<host>/sources/`). |
| `wayback` | `JSMINE_WAYBACK` | `false` | Opt in to querying `web.archive.org` Wayback CDX API for historical JS snapshots. |
| `wayback_limit` | `JSMINE_WAYBACK_LIMIT` | `50` | Maximum historical JS snapshots fetched when `wayback` is enabled (`>= 1`). |
| `osv_online` | `JSMINE_OSV_ONLINE` | `false` | Opt in to querying `api.osv.dev` for fresher npm vulnerability advisories. |
| `rules_dirs` | `JSMINE_RULES_DIRS` | `[]` | Extra YAML rule directories or files (comma-separated in env var). `~/.config/jsmine/rules/` is also loaded if present. |
| `save_dir` | `JSMINE_SAVE_DIR` | `""` | Directory to write collected JS assets using safe filenames. |
| `save` | `JSMINE_SAVE` | `false` | Persist a local snapshot after scanning (see [diff.md](diff.md)). |
| `store_dir` | `JSMINE_STORE_DIR` | `$XDG_DATA_HOME/jsmine` | Directory for local snapshot JSON files. |
| `store_secrets` | `JSMINE_STORE_SECRETS` | `false` | Store plaintext secret values in snapshots (default stores SHA-256 hashes only). |
| `discord_webhook` | `JSMINE_DISCORD_WEBHOOK` | `""` | Opt-in Discord webhook URL (redacted in logs/errors). |
| `slack_webhook` | `JSMINE_SLACK_WEBHOOK` | `""` | Opt-in Slack webhook URL (redacted in logs/errors). |
| `webhook` | `JSMINE_WEBHOOK_URL` | `""` | Opt-in generic JSON webhook URL (redacted in logs/errors). |
| `telegram_token` | `JSMINE_TELEGRAM_TOKEN` | `""` | Opt-in Telegram bot token (redacted in logs/errors). |
| `telegram_chat_id` | `JSMINE_TELEGRAM_CHAT_ID` | `""` | Target Telegram chat ID for bot alerts. |
| `scope_file` | `JSMINE_SCOPE_FILE` | `""` | Path to a scope rules file. |
| `include_hosts` | `JSMINE_INCLUDE_HOSTS` | `[]` | Extra hosts/scope rules to allow. Env var is comma-separated. |
| `output` | `JSMINE_OUTPUT` | `""` | Write results to this file instead of `stdout`. |
| `format` | `JSMINE_FORMAT` | `text` | Output format: `text`, `json`, `jsonl`, `md`, or `sarif`. |
| `only` | `JSMINE_ONLY` | `[]` | Limit output to finding types (comma-separated in env var). |
| `severities` | `JSMINE_SEVERITY` | `[]` | Limit output to severities (comma-separated: `info,low,medium,high,critical`). |
| `min_confidence` | `JSMINE_MIN_CONFIDENCE` | `0` | Hide findings with confidence below this threshold (`0..100`). |
| `no_redact` | `JSMINE_NO_REDACT` | `false` | Show full secret values instead of redacting them. |
| `quiet` | `JSMINE_QUIET` | `false` | Emit only error-level logs to `stderr`. Cannot be combined with `verbose`. |
| `verbose` | `JSMINE_VERBOSE` | `false` | Emit debug-level logs to `stderr`. Cannot be combined with `quiet`. |
| `no_color` | `JSMINE_NO_COLOR` | `false` | Disable ANSI colors even when `stdout` is a TTY (`NO_COLOR` and `TERM=dumb` are also honored). |
| `fail_on` | `JSMINE_FAIL_ON` | `""` | Exit with code `3` when findings exist at or above severity (`info`, `low`, `medium`, `high`, `critical`). |

### Safety Limits (`limits:`)

Optional nested block controlling hostile-content ceilings (defaults shown):

| YAML key | Default | Description |
| --- | --- | --- |
| `limits.max_response_bytes` | `10485760` (10 MiB) | Maximum raw HTTP response body size. |
| `limits.max_decompressed_bytes` | `52428800` (50 MiB) | Maximum decompressed response body size (`>= max_response_bytes`). |
| `limits.max_decompressed_ratio` | `20` | Maximum decompressed-to-compressed ratio. |
| `limits.max_source_map_bytes` | `20971520` (20 MiB) | Maximum source map file size. |
| `limits.max_source_map_files` | `5000` | Maximum files recovered from a source map. |
| `limits.parse_timeout` | `5s` | Per-file JavaScript parse time budget. |
| `limits.max_ast_depth` | `256` | Maximum AST traversal recursion depth. |
| `limits.max_concurrency` | `64` | Upper bound enforced on `concurrency`. |
| `limits.max_redirects` | `5` | Maximum HTTP redirects followed (each checked against the scope gate). |
| `limits.max_targets` | `10000` | Maximum targets accepted from flags, list files, or `stdin`. |
| `limits.max_snippet_bytes` | `240` | Maximum byte length for finding context snippets. |

## Example `jsmine.yaml`

```yaml
concurrency: 12
rate: 8
timeout: 20s
retries: 2
proxy: http://127.0.0.1:8080
format: jsonl
min_confidence: 60
fail_on: high
include_hosts:
  - cdn.example.com
headers:
  - "X-Bug-Bounty: authorized-research"
limits:
  max_response_bytes: 10485760
  parse_timeout: 5s
```

## Scope File Format

Lines starting with `#` and blank lines are ignored.

- Exact host: `example.com` or `api.example.com:8443`
- Wildcard subdomain: `*.example.com` (matches subdomains only, never apex `example.com` or `example.com.evil.com`)
- Negation: `!admin.example.com`, `!*.internal.example.com` (negations always override allow rules)
- Scheme and/or path prefix: `https://example.com/api`, `example.com/v1`

When `--scope-file` contains at least one allow rule, only hosts matched by the
scope file (plus `--include-host`) are permitted. When no scope file is given
(or it contains only negations), default scope is the target hosts plus
`--include-host`.

Hosts are normalized (lowercase, single trailing dot stripped, UTS#46 IDNA
punycode, IPv4-mapped IPv6 unmapped, default ports stripped). Ambiguous numeric
IP literals (decimal, octal, hex, shortened IPv4), userinfo (`user@host`),
backslashes in authorities, percent-encoded hosts, and non-HTTP(S) schemes are
rejected.
