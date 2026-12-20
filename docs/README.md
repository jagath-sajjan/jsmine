# Documentation Index

Welcome to the `jsmine` documentation.

## Getting Started

- [Usage & CLI Flags](usage.md) — commands, flags, exit codes, piping, output formats
- [Configuration & Scope Files](configuration.md) — YAML config, `JSMINE_*` env vars, precedence, scope syntax
- [FAQ](faq.md) — common questions about safety, accuracy, false positives, and integrations

## Core Capabilities

- [How It Works](how-it-works.md) — collection, chunk reconstruction, Wayback opt-in, framework fingerprinting
- [Source Map Recovery](sourcemaps.md) — detection, parsing, path/symlink safety, intel findings
- [Endpoints & AST Extraction](endpoints.md) — `goja/parser` wrapper, fallback tokenizer, extractors, noise control
- [Confidence Scoring Model](confidence.md) — entropy, context, placeholders, origin adjustments
- [Snapshots & Diffing](diff.md) — local store format, secret hashing, migrations, interest ranking
- [Continuous Monitoring (`watch`)](watch.md) — scheduling, notifications, systemd, Docker, GitHub Actions
- [Exports & Pipelines](exports.md) — OpenAPI, Postman, Burp, `ffuf`, `curl`, wordlists

## Community & Security

- [Writing Community Rules](writing-rules.md) — RE2 regex and declarative `ast` matchers in 10 minutes
- [Threat Model](threat-model.md) — what `jsmine` defends against and what it doesn't
- [Benchmarks](benchmarks.md) — reproducible benchmark harness (`scripts/bench.sh`)
- [Maintainers Guide](maintainers.md) — labels, Homebrew tap setup, release checklist
- [Good First Issues](good-first-issues.md) — 8 ready-to-paste starter contributor issues
- [Launch Checklist & Templates](launch.md) — release announcement checklist and templates
