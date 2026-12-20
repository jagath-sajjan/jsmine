# jsmine

Static JavaScript attack-surface miner for bug bounty hunters and red/purple teams.

> **Authorized testing only.** Only use `jsmine` against targets you own or have explicit written permission to test. `jsmine` performs static analysis only—it never executes fetched JavaScript and never validates discovered secrets against live APIs.

## Status

`jsmine` is approaching **v0.1.0 (unreleased)**: the full static pipeline (`collect → sourcemaps → chunks → wayback → single-pass AST parse → endpoints & secrets → merge → output`) is wired with `text`, `json`, `jsonl`, `md`, and `sarif` formats, `--only`/`--severity`/`--min-confidence`/`--fail-on` filters, fuzz targets, benchmarks, and a documented [threat model](docs/threat-model.md).

## Features

Implemented:

- Single static binary (`CGO_ENABLED=0`) with build metadata injection (`jsmine version`)
- Cobra CLI (`scan`, `version`, `rules list|validate|test`, `completion`) with authorized-testing notice and strict exit codes (`0`, `1`, `2`, `3`)
- Zero-config YAML configuration (`./jsmine.yaml`, `~/.config/jsmine/config.yaml`) and `JSMINE_*` environment variable precedence
- Scope gate (`internal/scope`) supporting exact hosts, `*.example.com` wildcards, `!` negations, path prefixes, IDNA/punycode normalization, and adversarial host/IP rejection
- Central hostile-content safety limits (`internal/limits`)
- Hardened scope-gated HTTP fetcher (`internal/fetch`) with connection pooling, token-bucket rate limiting, retries (`429`/`Retry-After`), proxy/cookie/header/TLS options, `gzip`/`br`/`deflate` decoding with ratio and byte caps, and redirect scope re-checking
- Recursive JS collector (`internal/collect`) extracting `<script src>`, inline scripts, `preload`/`modulepreload`, `<base href>`, JS imports, `importScripts`, service workers, optional `--probe`, SHA-256 deduplication, third-party filtering, and safe `--save-dir` persistence
- Hidden & historical JS discovery (`internal/chunks`, `internal/wayback`): AST-assisted webpack/Vite/Next/Parcel/esbuild chunk reconstruction with fallback, framework fingerprinting (React/Next/Vue/Nuxt/Angular/Svelte), and opt-in Wayback CDX discovery (`--wayback`, `--wayback-limit`)
- Source map recovery (`internal/sourcemap`) detecting headers, `sourceMappingURL` (including `data:` URIs), and `.map` probes; parsing v3 & indexed maps; path-traversal/symlink-safe tree reconstruction under `--maps-dir`; re-injecting recovered sources (`from_sourcemap`); and emitting exposure + `node_modules`/internal-path/redacted dev-username intel (see [docs/sourcemaps.md](docs/sourcemaps.md))
- AST-based endpoint & parameter extraction (`internal/jsast`, `internal/endpoints`) with constant folding, fallback tokenizer, `fetch`/`axios`/XHR/jQuery/`sendBeacon`/`WebSocket`/`EventSource`/`ky`/`superagent`/`got`/GraphQL/router extractors, base URL resolution, noise filtering, and global deduplication (see [docs/endpoints.md](docs/endpoints.md))
- Secret detection & community YAML rules (`internal/rules`, `internal/secrets`, `rules/`): 31 embedded provider/generic rules, custom rules (`--rules`, `~/.config/jsmine/rules/`), RE2-safe validation with `file:line` errors, Shannon entropy & confidence scoring, static JWT inspection (`alg:none`/expiry), AST-concatenated key scanning, SHA-256 dedupe, and default redaction (see [docs/confidence.md](docs/confidence.md) and [docs/writing-rules.md](docs/writing-rules.md))
- Deterministic output writers (`text` piping `METHOD URL` for endpoints, `json`, `jsonl`, `md`, `sarif`) with default secret redaction and TTY-aware ANSI colors
- Snapshots & diffing (`internal/store`, `internal/diff`): XDG-aware atomic JSON snapshots (`--save`, `history`, `diff`, `snapshots prune`), SHA-256-only secret storage by default, schema migrations, `first_seen`/`last_seen`, interest ranking, and pipe-friendly new-endpoint output (see [docs/diff.md](docs/diff.md))
- Continuous monitoring & alerts (`watch`, `internal/notify`, `Dockerfile`): jittered intervals, error backoff, persisted watch state, `--quiet-first-run`, `--notify-on`, and opt-in Discord/Slack/generic/Telegram notifications with redacted URLs (see [docs/watch.md](docs/watch.md))
- Feature flags & DOM sinks (`internal/flags`, `internal/sinks`, `rules/{flags,sinks}.yaml`): declarative AST matchers + RE2 rules detecting client-side role checks, flag SDKs, storage authz smells, gated routes, internal hosts, DOM XSS sinks, `postMessage` handlers missing `.origin`, and intra-function source→sink leads with `lead`/`confirmed` certainty tags
- Third-party library & advisory intelligence (`internal/deps`): embedded signatures (15 popular libs), curated offline OSV-modeled advisories (`scripts/generate_osv_advisories.go`), and opt-in `--osv-online` lookups flagging `vulnerable-dependency` leads
- Parameter inventory & exporters (`internal/params`): `--wordlist` (frequency-sorted) and `--export openapi|postman|burp|ffuf|curl` for `jsmine → ffuf` / `jsmine → nuclei` pipelines (see [docs/exports.md](docs/exports.md))
- Interactive TUI (`internal/tui`): `scan --tui` / `watch --tui` with `bubbletea` + `lipgloss`, tabs, live filter, sorting, vim/arrow nav, clipboard copy, open location, redaction toggle, `--no-color` support, and automatic non-TTY fallback
- Structured stderr logging (`log/slog`) keeping stdout strictly for results

All planned v0.1–v0.3 core packages are now implemented.

## Installation

Prebuilt binaries and `go install` instructions will be published once the first tagged release is cut.

To build from source during development:

```sh
git clone https://github.com/jagath-sajjan/jsmine.git
cd jsmine
make build
./bin/jsmine version
```

## Usage

```sh
./bin/jsmine --help
./bin/jsmine version
./bin/jsmine scan -u https://example.com -f json
./bin/jsmine completion zsh
```

Note: `scan` currently runs a stub collector that validates target scope and outputs an empty result set (`[]` for `-f json`). See [docs/usage.md](docs/usage.md) and [docs/configuration.md](docs/configuration.md) for full flag, config, and scope-file details.

Planned pipeline usage (once collectors and detectors land):

```sh
jsmine scan -u https://target.example | httpx | nuclei
```

## Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success |
| `1` | Runtime error |
| `2` | Usage or configuration error |
| `3` | Findings present when `--fail-on` is set |

## Limitations

Static JavaScript analysis inherently produces both false positives (for example, test strings, placeholder tokens, or unreachable dead code) and false negatives (for example, heavily obfuscated bundles or dynamically constructed URLs). Concrete accuracy notes and known limitations will be documented as each detector lands.

## Roadmap

- Phase 0: Repository foundation *(current)*
- Upcoming phases: core limits & scope gate, HTTP fetcher & collectors, JS AST parser & fallback tokenizer, endpoints/secrets/sinks/params/flags/deps detectors, source map recovery, YAML rules, snapshot store/diff/watch, output formats, and optional TUI.

## Security & Responsible Use

Please review [SECURITY.md](SECURITY.md) before reporting vulnerabilities. Report suspected security issues privately at:

https://github.com/jagath-sajjan/jsmine/security/advisories/new

No telemetry, no phoning home, and no auto-update.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) — Copyright (c) 2026 jagath-sajjan.
