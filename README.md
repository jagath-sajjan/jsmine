# jsmine

Static JavaScript attack-surface miner for bug bounty hunters and red/purple teams.

> **Authorized testing only.** Only use `jsmine` against targets you own or have explicit written permission to test. `jsmine` performs static analysis only—it never executes fetched JavaScript and never validates discovered secrets against live APIs.

## Status

`jsmine` is currently in early development (Phase 3: source map recovery). `scan` collects JS assets, detects/parses/recovers v3 source maps safely, and emits `sourcemap-exposed` plus source-path intel findings. AST-based endpoint/secret/sink detectors land in subsequent phases.

## Features

Implemented:

- Single static binary (`CGO_ENABLED=0`) with build metadata injection (`jsmine version`)
- Cobra CLI (`scan`, `version`, `rules` stub, `completion`) with authorized-testing notice and strict exit codes (`0`, `1`, `2`, `3`)
- Zero-config YAML configuration (`./jsmine.yaml`, `~/.config/jsmine/config.yaml`) and `JSMINE_*` environment variable precedence
- Scope gate (`internal/scope`) supporting exact hosts, `*.example.com` wildcards, `!` negations, path prefixes, IDNA/punycode normalization, and adversarial host/IP rejection
- Central hostile-content safety limits (`internal/limits`)
- Hardened scope-gated HTTP fetcher (`internal/fetch`) with connection pooling, token-bucket rate limiting, retries (`429`/`Retry-After`), proxy/cookie/header/TLS options, `gzip`/`br`/`deflate` decoding with ratio and byte caps, and redirect scope re-checking
- Recursive JS collector (`internal/collect`) extracting `<script src>`, inline scripts, `preload`/`modulepreload`, `<base href>`, JS imports, `importScripts`, service workers, optional `--probe`, SHA-256 deduplication, third-party filtering, and safe `--save-dir` persistence
- Source map recovery (`internal/sourcemap`) detecting headers, `sourceMappingURL` (including `data:` URIs), and `.map` probes; parsing v3 & indexed maps; path-traversal/symlink-safe tree reconstruction under `--maps-dir`; re-injecting recovered sources (`from_sourcemap`); and emitting exposure + `node_modules`/internal-path/redacted dev-username intel (see [docs/sourcemaps.md](docs/sourcemaps.md))
- Deterministic output writers (`text`, `json`, `jsonl`, `md`) with default secret redaction and TTY-aware ANSI colors
- Structured stderr logging (`log/slog`) keeping stdout strictly for results

Planned:

- **Historical archive & chunk discovery** — lazy-loaded bundler chunks and optional archive URL discovery
- **AST-based static analysis** — pure-Go JS parsing with depth/time budgets and tolerant fallback extraction
- **Endpoint & parameter extraction** — API paths, URLs, GraphQL operations, WebSockets, and parameter names
- **Secret detection** — RE2-safe patterns, entropy/context scoring, and default redaction (`--no-redact` to disable)
- **DOM sinks, feature flags & dependency fingerprinting** — static identification of risky sinks, hidden flags, and bundled libraries
- **YAML community rules** — extensible, RE2-safe rule engine
- **Snapshot diffing & watch mode** — track attack-surface changes over time with optional opt-in notifications
- **Interactive TUI** — optional terminal viewer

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
