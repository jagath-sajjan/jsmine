# Frequently Asked Questions

## Does `jsmine` ever execute fetched JavaScript?

No. `jsmine` performs **static analysis only**. It imports `goja/parser` and
`goja/ast` strictly for parsing and AST traversal—never a JS runtime or `eval`.

## Does `jsmine` validate found secrets against live APIs?

No, by design. Secret validation against live provider APIs can trigger
audit alerts, violate program rules, or cause harm. `jsmine` detects, scores,
and redacts candidates statically.

## How do I see full (unredacted) secret values?

Pass `--no-redact`. By default, secrets (and dev usernames in source map paths)
are redacted across `text`, `json`, `jsonl`, `md`, `sarif`, and the TUI.

## Why did `jsmine` print a parse-fallback warning on stderr?

`goja/parser` (v0.0.0-20241024094426-79f3a7efcdbd) rejects a few newer JS
constructs such as `import.meta`, static ES `import`/`export`, and dynamic
`import()` in script mode. When that happens (or on broken syntax), `jsmine`
never abandons the file—it logs a warning on `stderr` and falls back to its
linear-time tokenizer.

## Does `jsmine` contact `web.archive.org` or `api.osv.dev` automatically?

No. Both are **strictly off by default**:
- `--wayback` opts into querying `web.archive.org` using an isolated client
  while still enforcing target scope on original URLs.
- `--osv-online` opts into querying `api.osv.dev` for fresher npm advisories.

There is no telemetry, no phoning home, and no auto-update.

## How do I route traffic through Burp Suite?

```sh
jsmine scan -u https://target.example --proxy http://127.0.0.1:8080 --insecure
```

Only use `--insecure` on trusted local proxy environments.

## Why is stdout empty or only `METHOD URL`?

`stdout` is strictly for results so pipelines stay clean (`jsmine ... | httpx | nuclei`).
Logs, progress, and warnings go to `stderr`. In `-f text` mode, endpoints print
as bare `METHOD URL` lines; use `-f json` or `-f sarif` for full details.

## Are DOM sinks and vulnerable dependencies confirmed vulnerabilities?

No. Many static findings are tagged `certainty: "lead"` because static analysis
cannot prove reachability, sanitization, or server-side enforcement. Always
verify manually against authorized targets.
