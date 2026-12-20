## Summary

<!-- Describe what this PR changes and why. -->

## Type of change

- [ ] `feat:` new feature or detector
- [ ] `fix:` bug fix
- [ ] `security:` security hardening
- [ ] `docs:` documentation
- [ ] `test:` tests only
- [ ] `refactor:` refactoring
- [ ] `chore:` build, CI, or maintenance

## Checklist

- [ ] `gofmt -l .` produces no output
- [ ] `go vet ./...` passes
- [ ] `go test -race ./...` passes (table-driven tests added/updated where appropriate)
- [ ] `go build ./...` passes with `CGO_ENABLED=0`
- [ ] Pure Go only; any new dependency is justified in the description
- [ ] No real credentials, real target data, or built binaries included
- [ ] `README.md`, `CHANGELOG.md`, or `docs/` updated if behavior changed
- [ ] Security considerations reviewed (scope gate, path traversal, parser limits, default redaction, static-only analysis)
