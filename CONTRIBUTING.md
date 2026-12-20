# Contributing to jsmine

Thank you for your interest in contributing to `jsmine`. Please also read our
[Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md).

## Development Setup

Requirements:

- Go 1.22 or newer
- `make` (optional, for convenience targets)
- `golangci-lint` (optional, for local linting)

Clone the repository and verify your environment:

```sh
git clone https://github.com/jagath-sajjan/jsmine.git
cd jsmine
make build
make test
```

## Running Checks

Before opening a pull request, run:

```sh
gofmt -l .
go vet ./...
go test -race ./...
go build ./...
```

Or use the Makefile equivalents:

```sh
make fmt
make vet
make test
make lint
make build
```

## Project Conventions

- Pure Go only (`CGO_ENABLED=0`). Do not introduce cgo dependencies.
- Keep dependencies minimal; prefer the Go standard library. Justify any new dependency in your PR description.
- Pass `context.Context` through network, IO, and parsing paths.
- Wrap errors with `%w`.
- Write `stdout` strictly for tool output/results; send logs, progress, and warnings to `stderr`.
- Never execute, eval, or validate fetched JavaScript or secrets against live APIs.
- All outbound HTTP requests must pass through the single scope gate (`internal/scope`).
- Use RE2-compatible Go regular expressions only (`regexp`).
- Write table-driven tests using synthetic or clearly fake fixtures only (for example, `AKIAIOSFODNN7EXAMPLE`). Never commit real credentials, private code, or real target data.

## Contributing YAML Rules (Stub)

The YAML community rule format will live under `rules/` and be documented in
`docs/rules.md` once the rule engine is implemented.

When that lands, rule submissions will require:

- RE2-safe regular expressions (no backtracking constructs).
- A clear description, severity, and expected false-positive notes.
- Synthetic positive and negative test cases.
- No live validation endpoints.

Until then, feel free to propose rules using the Rule Request issue template.

## Commit Messages

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` new feature or detector
- `fix:` bug fix
- `docs:` documentation only
- `test:` adding or updating tests
- `refactor:` code change that neither fixes a bug nor adds a feature
- `perf:` performance improvement
- `chore:` maintenance, build, CI, or dependency updates
- `security:` security hardening

Example: `feat(scope): enforce host checks on HTTP redirects`

## Pull Request Checklist

- [ ] Change is focused and follows repository conventions.
- [ ] `gofmt -l .` returns no files.
- [ ] `go vet ./...` passes.
- [ ] `go test -race ./...` passes with table-driven tests for new/changed code.
- [ ] No real credentials, target data, binaries, or unrelated files are included.
- [ ] Documentation (`README.md`, `CHANGELOG.md`, `docs/`) is updated if user-facing behavior changed.
- [ ] Security impact considered (scope bypass, path traversal, parser DoS, secret redaction).
