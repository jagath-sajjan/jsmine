# Maintainers Guide

## Repository Labels

Recommended GitHub labels to create:

| Label | Color | Purpose |
| --- | --- | --- |
| `good first issue` | `#7057ff` | Small, self-contained tasks welcoming new contributors |
| `help wanted` | `#008672` | Approved enhancements needing a contributor |
| `rule-request` | `#d4c5f9` | Proposed or improved YAML detection rules |
| `security` | `#b60205` | Non-embargoed hardening improvements (never public vulns) |
| `bug` | `#d73a4a` | Confirmed reproducible defects |
| `enhancement` | `#a2eeef` | New features or UX improvements |
| `docs` | `#0075ca` | Documentation improvements |

## Homebrew Tap Manual Setup

`.goreleaser.yaml` publishes the Homebrew formula to `jagath-sajjan/homebrew-tap`
under `Formula/jsmine.rb`. Set this up once manually:

1. Create a public GitHub repository named `jagath-sajjan/homebrew-tap` with a
   short README and MIT license.
2. Create a fine-grained GitHub Personal Access Token (or classic PAT) scoped
   **only** to `jagath-sajjan/homebrew-tap` with `Contents: Read and write`.
3. Add it as a repository secret named `HOMEBREW_TAP_GITHUB_TOKEN` in
   `jagath-sajjan/jsmine` → Settings → Secrets and variables → Actions.
4. After the first tagged release runs GoReleaser, verify:

   ```sh
   brew install jagath-sajjan/tap/jsmine
   jsmine version
   ```

## Release Checklist

1. Verify `main` CI is green across Linux, macOS, and Windows.
2. Confirm `CHANGELOG.md` is updated with the target version and date.
3. Run the local audit:

   ```sh
   gofmt -l .
   go vet ./...
   go test -race ./...
   ```

4. Create and push an annotated tag yourself:

   ```sh
   git tag -a v0.x.y -m "Release v0.x.y"
   git push origin v0.x.y
   ```

5. Watch `.github/workflows/release.yml` publish archives, `checksums.txt`,
   Cosign keyless signature/certificate, SPDX SBOMs, provenance attestation, and
   the Homebrew formula update.

## Refreshing Offline Dependency Advisories

Periodically regenerate the curated offline advisory snapshot:

```sh
go run ./scripts/generate_osv_advisories.go -out internal/deps/advisories.yaml
go test -race ./internal/deps
```

## Recording the Demo GIF

Run [`vhs demo.tape`](../demo.tape) against a local authorized demo server so
real targets never appear in the GIF:

```sh
vhs demo.tape
```
