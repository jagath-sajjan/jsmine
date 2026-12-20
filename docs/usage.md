# Usage

> **Authorized testing only.** Only use `jsmine` against targets you own or have
> explicit written permission to test. `jsmine` performs static analysis only.

## Commands

| Command | Description |
| --- | --- |
| `jsmine scan` | Scan target URLs for JavaScript attack surface (use `--save` to persist a snapshot). |
| `jsmine watch <target...>` | Continuously monitor targets, diff changes, and send optional alerts (see [watch.md](watch.md)). |
| `jsmine diff <target>` | Compare two stored snapshots (`--from`, `--to`, `-f text\|json\|md`, `--only endpoints`). |
| `jsmine history <target>` | List stored snapshots for a target (`-f text\|json`). |
| `jsmine snapshots prune` | Delete older snapshots keeping `--keep N` per target. |
| `jsmine version` | Print version, commit, and build date. |
| `jsmine rules list` | List built-in and custom YAML rules (`--rules`, `-f text\|json`). |
| `jsmine rules validate <path>` | Strictly validate a YAML rule file or directory with `file:line` errors. |
| `jsmine rules test <rule> <sample>` | Test a rule ID or file against a sample string or file (redacted by default). |
| `jsmine completion [bash\|zsh\|fish\|powershell]` | Generate shell completion scripts. |

## Targets & Piping

Targets can be provided via:

- Repeatable `-u` / `--url` flags
- A target file via `-l` / `--list` (lines starting with `#` and blank lines are ignored)
- Standard input via `-l -` or piped stdin when no `-u` flag is passed

`stdout` carries results only. Logs, progress, and warnings are emitted to
`stderr`, so pipelines stay clean:

```sh
# Current Phase 1 smoke test (stub collector emits empty JSON array)
jsmine scan -u https://example.com -f json

# Pipe target list from stdin
printf 'https://example.com\n' | jsmine scan -f jsonl -q

# Write markdown report to file while keeping logs on stderr
jsmine scan -l targets.txt -f md -o report.md
```

## Key `scan` Flags

```text
-u, --url stringArray       Target URL to scan (repeatable)
-l, --list string           Target list file ('-' for stdin)
    --scope-file string     Path to scope rules file
    --include-host strings  Additional host or scope rule to allow (repeatable)
-c, --concurrency int       Maximum concurrent workers (default 10)
    --rate float            Maximum requests per second (default 10)
    --timeout duration      Per-request timeout (default 15s)
    --retries int           Maximum retries for transient errors (default 2)
-H, --header stringArray    Custom HTTP header 'Name: Value' (repeatable)
    --cookie string         Cookie header value
    --user-agent string     Custom HTTP User-Agent
    --proxy string          Proxy URL (e.g. http://127.0.0.1:8080)
    --insecure              Skip TLS certificate verification
    --depth int             Max recursion depth for JS-to-JS discovery (default 2)
    --probe                 Probe common JS and manifest paths on target origins
    --include-third-party   Include known third-party/vendor JS libraries
    --probe-maps            Probe .map suffix on first-party JS files (default true)
    --maps-dir string       Output directory for recovered source maps (default ./jsmine-out/<host>/sources/)
    --wayback               Query Wayback CDX API for historical JS (explicit web.archive.org opt-in)
    --wayback-limit int     Max historical JS snapshots from Wayback (default 50)
    --osv-online            Query api.osv.dev for fresher dependency advisories (opt-in)
    --rules strings         Additional YAML rules directory or file (repeatable)
    --save-dir string       Save collected JS assets to directory (safe filenames)
    --save                  Save scan snapshot locally for history and diffing
    --store-dir string      Snapshot store directory (default $XDG_DATA_HOME/jsmine)
    --store-secrets         Store plaintext secrets in snapshots (default hashes only)
    --export string         Export testing assets: openapi|postman|burp|ffuf|curl
    --export-file string    Write --export output to file (defaults to stdout)
    --wordlist string       Write frequency-sorted parameter wordlist ('-' for stdout)
-o, --output string         Write results to file instead of stdout
-f, --format string         Output format: text|json|jsonl|md|sarif (default "text")
    --only strings          Filter output to finding types (e.g. endpoints,secrets,sourcemaps)
    --severity strings      Filter output to severities (comma-separated: info,low,medium,high,critical)
    --min-confidence int    Minimum finding confidence 0-100 (default 0)
    --no-redact             Print full secret values instead of redacting
-q, --quiet                 Suppress info and warning logs on stderr
-v, --verbose               Enable debug logging on stderr
    --no-color              Disable ANSI color output
    --tui                   Launch interactive terminal UI (degrades to normal output when not a TTY)
    --fail-on string        Exit 3 when findings >= severity (info|low|medium|high|critical)
```

See [configuration.md](configuration.md) for YAML config files, environment
variables, limits, and scope-file syntax.

## Output Formats & Redaction

- `text`: bare `METHOD URL` lines for endpoints (pipe-friendly with `--only endpoints`); `[SEVERITY] [type] value (source:line:col, conf=N)` for other findings. ANSI color is enabled only when `stdout` is a TTY and neither `--no-color`, `NO_COLOR`, nor `TERM=dumb` is set.
- `json`: pretty-printed JSON array (`[]` when empty), deterministically sorted.
- `jsonl`: one JSON object per line.
- `md`: Markdown report with summary counts table, severity-grouped sections, and per-finding context (escaped pipes/newlines).
- `sarif`: SARIF 2.1.0 JSON suitable for GitHub code scanning and CI pipelines.

`--only`, `--severity`, and `--min-confidence` apply **before** output and
**before** `--fail-on` exit-code evaluation.

Findings with `type: "secret"` are redacted by default (prefix/suffix only),
including matching substrings inside `context`. Pass `--no-redact` to print full
values.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime error |
| `2` | Usage or configuration error |
| `3` | Findings present at or above `--fail-on` severity |
