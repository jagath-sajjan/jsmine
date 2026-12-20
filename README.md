# jsmine

Static JavaScript attack-surface miner for bug bounty hunters and red/purple teams.

> **Authorized testing only.** Only use `jsmine` against targets you own or have explicit written permission to test. `jsmine` performs static analysis only—it never executes fetched JavaScript and never validates discovered secrets against live APIs.

## Status

`jsmine` is currently in early development (Phase 0: repository foundation). Only the `version` and `--help` commands are implemented today.

## Features

Implemented:

- Single static binary (`CGO_ENABLED=0`) with build metadata injection (`jsmine version`)
- Repository architecture and strict safety/scope design guidelines

Planned:

- **Scope-gated fetching** — single outbound scope gate (including redirects), rate limiting, concurrency caps, proxy support (`--proxy`), and hostile-response limits
- **Asset & chunk discovery** — HTML script collection, inline scripts, lazy-loaded bundler chunks, and optional historical archive discovery
- **Source map recovery** — path-traversal-safe extraction of original source files
- **AST-based static analysis** — pure-Go JS parsing with depth/time budgets and tolerant fallback extraction
- **Endpoint & parameter extraction** — API paths, URLs, GraphQL operations, WebSockets, and parameter names
- **Secret detection** — RE2-safe patterns, entropy/context scoring, and default redaction (`--no-redact` to disable)
- **DOM sinks, feature flags & dependency fingerprinting** — static identification of risky sinks, hidden flags, and bundled libraries
- **YAML community rules** — extensible, RE2-safe rule engine
- **Snapshot diffing & watch mode** — track attack-surface changes over time with optional opt-in notifications
- **Pipe-friendly outputs & optional TUI** — plain text, JSON, JSONL, SARIF, and an interactive terminal viewer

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
./bin/jsmine version
./bin/jsmine --help
```

Planned pipeline usage (not yet implemented):

```sh
# Placeholder example for future release
jsmine scan -u https://target.example | httpx | nuclei
```

## Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success |
| `1` | Runtime error |
| `2` | Usage error |
| `3` | Findings present when `--fail-on` is set (planned) |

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
