# Good First Issues (Ready to Paste)

Copy any item below into a GitHub issue with the `good first issue` label.

---

### 1. Add YAML secret rules for additional cloud/CI providers
- **Labels:** `good first issue`, `rule-request`
- **Description:** Add RE2-safe YAML rules under `rules/` for one or more providers (for example: DigitalOcean tokens `dop_v1_`, NPM tokens `npm_`, PyPI tokens `pypi-`, Linear API keys `lin_api_`, or Datadog keys). Include synthetic positive and negative fixtures in `internal/secrets/secrets_test.go` (never real credentials) and document low-risk/public tokens if applicable.
- **Done when:** `jsmine rules validate ./rules` and `go test -race ./internal/rules ./internal/secrets` pass.

### 2. Expand `internal/deps/signatures.yaml` with 10 more JS libraries
- **Labels:** `good first issue`, `help wanted`
- **Description:** Add banner and `.version` signatures for widely used client libraries (for example: `d3`, `three`, `leaflet`, `chart.js`, `prismjs`, `highlight.js`, `quill`, `tinymce`, `datatables`, `select2`).
- **Done when:** Synthetic banner tests are added to `internal/deps/deps_test.go` and pass.

### 3. Split query and body parameters in `output.Finding`
- **Labels:** `good first issue`, `enhancement`
- **Description:** Currently `internal/params` infers `query` vs `body` from HTTP method because `output.Finding.Params` merges both lists. Split `query_params` and `body_params` (keeping `params` populated for backward compatibility) so OpenAPI/Postman/ffuf exports place POST query params accurately.
- **Done when:** `internal/endpoints`, `internal/params`, and golden tests pass.

### 4. Add DNS-rebinding / private-IP dialer guard (opt-out flag)
- **Labels:** `good first issue`, `security`, `help wanted`
- **Description:** As documented in `docs/threat-model.md`, `internal/scope` performs lexical checks only. Add an optional TCP `DialContext` guard in `internal/fetch` that rejects resolved loopback/link-local/RFC1918 IPs unless `--allow-private-ips` is set (keeping `httptest` tests working cleanly).
- **Done when:** Table-driven IP guard tests pass without breaking `httptest` suites.

### 5. Map OSV CVSS severity labels in `--osv-online`
- **Labels:** `good first issue`, `enhancement`
- **Description:** In `internal/deps/deps.go`, `queryOSV` currently defaults online advisories to `medium`. Parse `database_specific.severity` or CVSS scores from OSV responses into `low`/`medium`/`high`/`critical`.
- **Done when:** `TestOSVOnlineLookup` asserts mapped severity levels.

### 6. Add concurrent source map fetching in `internal/sourcemap`
- **Labels:** `good first issue`, `enhancement`
- **Description:** `sourcemap.Recover` fetches remote `.map` files sequentially. Add bounded concurrency (reusing `cfg.Concurrency`) while keeping the `diskWriter` synchronized safely under `-race`.
- **Done when:** `go test -race ./internal/sourcemap` passes with no races.

### 7. Add `rules test` support for `flag` and `sink` AST rules
- **Labels:** `good first issue`, `enhancement`
- **Description:** `jsmine rules test <rule> <sample>` currently runs `secrets.ScanSample`. Extend it to dispatch `flag` and `sink` rules through `internal/flags` and `internal/sinks` so contributors can test AST matchers directly from the CLI.
- **Done when:** CLI test verifies `jsmine rules test sink-eval-function 'eval(x)'` reports a match.

### 8. Document real-world `scripts/bench.sh` numbers in `docs/benchmarks.md`
- **Labels:** `good first issue`, `docs`
- **Description:** Run `./scripts/bench.sh` on Linux/macOS/Windows hardware and submit a PR filling in the machine specs and measured benchmark table (no fabricated numbers).
- **Done when:** `docs/benchmarks.md` includes machine details and raw `go test -bench` output.
