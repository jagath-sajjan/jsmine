# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Repository foundation: Go module (`github.com/jagath-sajjan/jsmine`), `cmd/jsmine` entrypoint with `version` and `--help` commands, and package skeleton under `internal/`.
- Static build setup (`Makefile` with `CGO_ENABLED=0` and ldflags version injection) and `.golangci.yml`.
- Community and security documentation: `README.md`, `LICENSE` (MIT), `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`.
- GitHub issue templates, pull request template, CI workflow, and Dependabot configuration.
