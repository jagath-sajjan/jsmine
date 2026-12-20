# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - Unreleased

### Added
- Interactive TUI (`internal/tui`) powered by `bubbletea` + `lipgloss` for `jsmine scan --tui` and `jsmine watch --tui`: dark high-contrast theme respecting `--no-color`, tabs (`Endpoints`, `Secrets`, `Sinks`, `Flags`, `Deps`, `Diff`), severity/confidence/source sorting, live substring filter (`/`), vim/arrow navigation, clipboard copy (`y`), open source location (`o`), redaction toggle (`r`), detail pane, and automatic degrade to normal output on non-TTY pipes.
- Third-party library intelligence (`internal/deps`): embedded signature database (15 popular libs) fingerprinting banners, `version` properties, `node_modules` paths, and `package.json` fragments; offline curated advisory dataset (`data_date: 2026-12-20`) with `scripts/generate_osv_advisories.go`; opt-in `--osv-online` lookup against `api.osv.dev`; and `vulnerable-dependency` findings marked `certainty: lead`.
- Parameter inventory & testing-asset exporters (`internal/params`): per-endpoint `query`/`body`/`path`/`header` classification with type inference, frequency-sorted `--wordlist` output, and `--export openapi|postman|burp|ffuf|curl` (with `--export-file` or stdout piping) plus OpenAPI 3.0.3 structural validation tests and `docs/exports.md`.
- Feature flags & role-gate detector (`internal/flags`, `rules/flags.yaml`): detects client-side role checks, permission calls, LaunchDarkly/Split/Unleash/GrowthBook SDKs, storage-based authz smells, debug toggles/`?debug=`, gated routes/actions, and internal/staging hostnames (tagged `certainty: lead`).
- DOM sink/source analyzer (`internal/sinks`, `rules/sinks.yaml`): detects `innerHTML`/`outerHTML`, `document.write`, `insertAdjacentHTML`, `eval`/`new Function`, `setTimeout(string)`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`, jQuery `.html()`, `location`/`window.open`, `postMessage` listeners missing `.origin` checks, and intra-function source→sink flows labeled `"lead, not proof"`.
- Declarative `ast` matcher schema (`call`, `new`, `assign`, `member`, `property`, `compare`) and `certainty` (`lead` | `confirmed`) field added to `internal/rules`, `internal/output`, and `docs/writing-rules.md`.
- Continuous monitoring command `jsmine watch <target...> --interval 30m` with jitter, exponential error backoff, scope enforcement, graceful shutdown, persisted `<store-dir>/watch_state.json`, `--quiet-first-run`, and `--notify-on` filters.
- Opt-in notification engine (`internal/notify`) supporting Discord, Slack, generic JSON webhook, and Telegram bot with URL/token redaction in logs and errors, rate limiting, batching, and retries.
- Multi-stage non-root distroless `Dockerfile`, `.dockerignore`, and `docs/watch.md` (systemd unit, Docker, and GitHub Actions cron examples).
- XDG-aware local JSON snapshot store (`internal/store`) with atomic writes, symlink rejection, SHA-256-only secret storage by default (`--store-secrets` opt-in), schema versioning (`v2`), automatic `v1 -> v2` migration, corruption warnings, `first_seen`/`last_seen` tracking, and pruning.
- Snapshot diff engine (`internal/diff`) comparing new/removed/changed assets, new/removed endpoints, new params on existing endpoints, new/removed secrets, and severity changes, ranked by interest score with `text`/`json`/`md` formatters and pipe-friendly `--only endpoints`.
- CLI commands: `jsmine scan --save`, `jsmine diff <target>`, `jsmine history <target>`, `jsmine snapshots prune --keep N`, and `docs/diff.md`.

## [0.1.0] - Unreleased

### Added
- Single-pass concurrent scan orchestrator (`internal/cli/pipeline.go`): `collect → sourcemaps → chunks → (wayback) → parse → extractors → rules → merge → output` with bounded worker pool, per-file error/panic isolation, graceful Ctrl-C partial result flushing, and stderr stage counts.
- SARIF 2.1.0 output format (`-f sarif`), upgraded Markdown report (summary table, severity grouping, per-finding context), and `--only` / `--severity` filters applied before `--fail-on`.
- Reused `jsast.ParseResult` and `jsast.Resolver` across `endpoints.ExtractParsed` and `secrets.ScanParsed`, plus batched AST secret scanning and `BenchmarkSinglePassPipelineLargeBundle`.
- Native Go fuzz targets for scope rules (`internal/scope`), source map parsing/sanitization (`internal/sourcemap`), endpoint normalization/resolution (`internal/endpoints`), and AST parsing/walking (`internal/jsast`) with seed corpora in `testdata/fuzz`.
- Security hardening tests (`internal/cli/hardening_test.go`) covering deeply nested JS, pathological RE2 inputs, secret redaction across all 5 formats, per-file fault isolation, partial flush, and source map traversal rejection.
- Threat model documentation (`docs/threat-model.md`).
- YAML community rules engine (`internal/rules`, `rules/embed.go`) with strict unknown-field validation and `file:line` error reporting, embedded defaults plus `~/.config/jsmine/rules/` and `--rules <dir>` loading, and `jsmine rules list|validate|test` subcommands.
- 31 built-in provider-specific and generic secret rules across `rules/{cloud,payments_comms,vcs_saas,generic}.yaml` (AWS, Google, Firebase, Azure, Supabase, Stripe, Twilio, SendGrid, Mailgun, Slack, GitHub, GitLab, Mapbox, Algolia, Sentry, Cloudinary, Okta/Auth0, JWT, private keys, basic auth URLs, generic high-entropy assignments).
- Secret scanner (`internal/secrets`) scanning both raw text and AST-folded concatenations/templates, Shannon entropy gating, confidence scoring model, static JWT header/payload inspection (`alg:none` and expiry, never verified), SHA-256 value deduplication, and default redaction.
- Contributor and scoring guides (`docs/confidence.md`, `docs/writing-rules.md`) and `good first issue` notes in `CONTRIBUTING.md`.
- Safe JavaScript AST wrapper (`internal/jsast`) over `goja/parser` with size/depth/timeout limits, panic recovery, tolerant fallback tokenizer, and single-file constant/object/template resolver.
- AST-based endpoint & parameter extractor (`internal/endpoints`) covering `fetch`, `axios`, XHR (including minified receivers), jQuery, `sendBeacon`, `WebSocket`, `EventSource`, `import()`, `ky`, `superagent`, `got`, GraphQL operations, React/Vue/Angular/Express routes, and plain string heuristics with base URL resolution, noise filtering, and global deduplication.
- Endpoint metadata fields (`method`, `resolved_url`, `params`, `headers`, `extraction`, `locations`) in `internal/output` and `METHOD URL` text pipe format.
- Golden-file endpoint fixtures under `testdata/endpoints/` (including a messy minified bundle) and `docs/endpoints.md`.
- Historical JS discovery (`internal/wayback`) behind opt-in `--wayback` and `--wayback-limit` (default `50`), using an isolated `web.archive.org`-only `fetch.Client` exception while enforcing target scope on original URLs, digest deduplication, and `archived_at` tagging.
- Lazy-loaded chunk discovery (`internal/chunks`) using `goja/parser` AST traversal with RE2 fallback for webpack, Vite/Rollup, Next.js, Parcel, and esbuild runtimes, plus React/Next/Vue/Nuxt/Angular/Svelte framework fingerprinting and synthetic runtime fixtures under `testdata/chunks/`.
- Shared `collect.MergeAssets` SHA-256 deduplication helper and `archived_at` metadata field on `output.Finding`.
- Updated `docs/how-it-works.md`, `docs/usage.md`, and `docs/configuration.md`.
- Source map recovery (`internal/sourcemap`) detecting `SourceMap`/`X-SourceMap` headers, `//# sourceMappingURL=` (including `data:` URIs), and `.map` suffix probing (`--probe-maps`, default on for first-party files). Parses v3 and indexed maps (including XSSI prefixes), reconstructs trees safely under `--maps-dir` (default `./jsmine-out/<host>/sources/`) with traversal/symlink protection and caps, feeds recovered sources back into the pipeline (`from_sourcemap`), and emits `sourcemap-exposed` (medium), `sourcemap-dependency`, `sourcemap-internal-path`, and redacted `sourcemap-dev-username` findings.
- Source map recovery documentation (`docs/sourcemaps.md`).
- Hardened scope-gated HTTP fetcher (`internal/fetch`) with connection pooling, token-bucket rate limiting, retries with jittered backoff and `Retry-After` handling, proxy/header/cookie/UA/TLS options, streaming `gzip`/`br`/`deflate` decompression with ratio and byte caps, and per-hop redirect scope enforcement.
- Recursive JS collector (`internal/collect`) supporting HTML `<script src>`, inline scripts, `preload`/`modulepreload`, `<base href>`, JS `import`/`export`/`import()`/`importScripts`/service worker extraction, opt-in `--probe`, SHA-256 deduplication tracking all URLs, third-party filtering (`--include-third-party`), and safe `--save-dir` disk writes.
- Wired `scan` CLI and config/env flags (`--depth`, `--probe`, `--include-third-party`, `--save-dir`) to the live fetcher/collector with a pluggable `Analyzer` interface.
- Collection architecture documentation (`docs/how-it-works.md`).
- Cobra CLI framework (`internal/cli`) with `scan`, `version`, `rules` (stub), and `completion` commands, authorized-use notice in `--help`, structured stderr logging (`log/slog`), and exit codes `0`/`1`/`2`/`3`.
- Optional YAML configuration loader (`internal/config`) supporting `~/.config/jsmine/config.yaml`, `./jsmine.yaml`, `JSMINE_*` env vars, and CLI flag precedence with strict validation.
- Outbound scope gate (`internal/scope`) supporting exact hosts, `*.example.com` wildcards, `!` negations, path prefixes, IDNA/punycode normalization, and rejection of userinfo, backslashes, percent-encoded hosts, and ambiguous numeric IP forms.
- Central safety limit defaults (`internal/limits`).
- Finding model and deterministic output writers (`internal/output`) for `text`, `json`, `jsonl`, and `md` with default secret redaction and TTY-aware color output.
- Usage and configuration documentation (`docs/usage.md`, `docs/configuration.md`).
- Repository foundation: Go module (`github.com/jagath-sajjan/jsmine`), `cmd/jsmine` entrypoint with `version` and `--help` commands, and package skeleton under `internal/`.
- Static build setup (`Makefile` with `CGO_ENABLED=0` and ldflags version injection) and `.golangci.yml`.
- Community and security documentation: `README.md`, `LICENSE` (MIT), `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`.
- GitHub issue templates, pull request template, CI workflow, and Dependabot configuration.
