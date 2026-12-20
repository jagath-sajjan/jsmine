# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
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
