# jsmine

[![CI](https://github.com/jagath-sajjan/jsmine/actions/workflows/ci.yml/badge.svg)](https://github.com/jagath-sajjan/jsmine/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jagath-sajjan/jsmine?include_prereleases)](https://github.com/jagath-sajjan/jsmine/releases)
[![Go Version](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Single-binary, scope-enforced static JavaScript attack-surface miner for bug bounty hunters and red/purple teams.

> **Authorized testing only.** Only scan targets you own or have explicit written permission to test. `jsmine` performs **static analysis only**—it never executes fetched JavaScript and never validates discovered secrets against live provider APIs.

## Demo

<!-- Record with: vhs demo.tape -->
![jsmine demo placeholder](docs/assets/demo.gif)

*(Placeholder: run [`vhs demo.tape`](demo.tape) against a local test target to generate `docs/assets/demo.gif`.)*

## Install

### `go install`

```sh
go install github.com/jagath-sajjan/jsmine/cmd/jsmine@latest
```

### Homebrew (after tap setup)

```sh
brew install jagath-sajjan/tap/jsmine
```

*(Tap setup instructions are in [docs/maintainers.md](docs/maintainers.md).)*

### Prebuilt Binary

Download archives, `checksums.txt`, Cosign signature/cert, and SPDX SBOMs from the [GitHub Releases](https://github.com/jagath-sajjan/jsmine/releases) page.

### Docker

```sh
docker build -t jsmine:local .
docker run --rm jsmine:local version
```

### From Source

```sh
git clone https://github.com/jagath-sajjan/jsmine.git
cd jsmine
make build
./bin/jsmine version
```

## Quick Usage Examples

```sh
# 1. Pipe-friendly endpoint extraction (bare METHOD URL lines)
jsmine scan -u https://target.example -f text --only endpoints

# 2. Recover exposed source maps and scan original sources with strict scope
jsmine scan -u https://target.example --scope-file scope.txt --maps-dir ./sources -f json -o findings.json

# 3. Export OpenAPI 3.0.3, Postman v2.1, or ffuf-ready URLs + parameter wordlist
jsmine scan -u https://target.example --export openapi --export-file api.json --wordlist params.txt

# 4. Save snapshot & diff newly deployed attack surface (secrets hashed only on disk)
jsmine scan -u https://target.example --save
jsmine diff https://target.example --only endpoints

# 5. Interactive TUI (degrades cleanly when stdout is piped)
jsmine scan -u https://target.example --tui
```

## Features

| Area | Capability |
| --- | --- |
| **Scope & Hardening** | Single outbound scope gate (including redirects), wildcards, `!` negations, path prefixes, IDNA/punycode & IP hardening, `gzip`/`br`/`deflate` ratio caps, body size limits |
| **Asset Discovery** | HTML `<script>`, inline scripts, `preload`/`modulepreload`, `<base href>`, BFS recursion (`--depth`), opt-in `--probe`, SHA-256 dedupe, third-party filter |
| **Source Map Recovery** | Header, `sourceMappingURL` (`data:` URIs included), and `.map` probing (`--probe-maps`); v3 & indexed maps; traversal/symlink-safe tree reconstruction; `node_modules`/internal/dev-path intel |
| **Hidden & Historical JS** | AST-assisted webpack, Vite/Rollup, Next.js, Parcel, esbuild chunk reconstruction; framework fingerprinting; opt-in `--wayback` CDX discovery |
| **Endpoints & Params** | Pure-Go `goja/parser` AST + fallback tokenizer; constant folding; `fetch`, `axios`, XHR, jQuery, `sendBeacon`, `WebSocket`, `EventSource`, `ky`, `superagent`, `got`, GraphQL, routers |
| **Secrets & Rules** | 45 embedded YAML rules (31 secret, 6 flag, 8 sink), `--rules` custom dirs, `rules list\|validate\|test`, RE2-safe patterns, entropy/context/placeholder scoring, static JWT inspection, default redaction |
| **DOM Sinks & Flags** | `innerHTML`, `eval`/`new Function`, `setTimeout(string)`, `dangerouslySetInnerHTML`, `postMessage` missing `.origin`, intra-function source→sink leads, role gates, flag SDKs, storage authz smells |
| **Deps & Advisories** | 15 embedded library signatures, `package.json`/`node_modules` fingerprinting, offline OSV-modeled advisories (`scripts/generate_osv_advisories.go`), opt-in `--osv-online` |
| **Diff & Watch** | Atomic JSON snapshots (`--save`, `history`, `diff`, `snapshots prune`), schema migrations, `watch` with jitter/backoff/state, opt-in Discord/Slack/generic/Telegram alerts |
| **Outputs & TUI** | `text`, `json`, `jsonl`, `md`, `sarif` (2.1.0), `--only`, `--severity`, `--min-confidence`, `--fail-on` exit code `3`, `openapi`/`postman`/`burp`/`ffuf`/`curl` exports, `bubbletea` TUI |

## Pipeline Examples

```sh
# jsmine -> httpx -> nuclei
jsmine scan -u https://target.example --export burp -q | httpx -silent | nuclei -severity medium,high,critical

# jsmine -> ffuf parameter fuzzing
jsmine scan -u https://target.example --wordlist params.txt -f json -o out.json
ffuf -u "https://target.example/api/v1/search?FUZZ=1" -w params.txt -mc 200,400,422

# Delta monitoring -> new endpoints only
jsmine diff https://target.example --only endpoints | awk '{print $2}' | httpx -silent | nuclei
```

## Honest Comparison

| Feature | **jsmine** | LinkFinder | JSluice | SecretFinder |
| --- | --- | --- | --- | --- |
| Primary language / binary | Go static (`CGO_ENABLED=0`) | Python | Go | Python |
| Endpoint extraction | AST (`goja/parser`) + fallback | Regex | Tree-sitter AST | Regex |
| Scope gate (redirects included) | Yes (single gate + IP/IDNA checks) | No | No | No |
| Source map recovery (traversal-safe) | Yes (v3 + indexed + re-inject) | No | No | No |
| Secret detection & redaction | 31 rules + entropy + redaction | No | Partial | Regex |
| Custom YAML rules (`regex` + `ast`) | Yes (`validate` + `test` CLI) | No | No | No |
| Snapshot diffing & watch mode | Yes + opt-in alerts | No | No | No |
| DOM sinks, flags, offline advisories | Yes (`lead` vs `confirmed`) | No | Partial | No |
| OpenAPI / Postman / ffuf / SARIF | Yes | HTML only | JSONL | HTML/text |
| **Key honest gap** | `goja/parser` falls back on `import.meta`/ES modules; no JS execution/headless browser; no live secret verification (by design) | Lighter footprint for quick single-file regex | Tree-sitter handles newer ES syntax natively | Very small single script |

## Documentation

Browse the full documentation index at [docs/README.md](docs/README.md):

- [Usage & Flags](docs/usage.md)
- [Configuration & Scope](docs/configuration.md)
- [Source Map Recovery](docs/sourcemaps.md)
- [Endpoints & AST](docs/endpoints.md)
- [Confidence Model](docs/confidence.md)
- [Writing Rules](docs/writing-rules.md)
- [Diffing & Snapshots](docs/diff.md)
- [Watch Mode & Alerts](docs/watch.md)
- [Exports & Pipelines](docs/exports.md)
- [Threat Model](docs/threat-model.md)
- [FAQ](docs/faq.md)

## Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success |
| `1` | Runtime error |
| `2` | Usage or configuration error |
| `3` | Findings present meeting `--fail-on` threshold (after filters) |

## Contributing & Security

- Contributions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/good-first-issues.md](docs/good-first-issues.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Report security vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/jagath-sajjan/jsmine/security/advisories/new). See [SECURITY.md](SECURITY.md).
- No telemetry, no phoning home, no auto-update.

## License

[MIT](LICENSE) — Copyright (c) 2026 jagath-sajjan.
