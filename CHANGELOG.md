# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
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
