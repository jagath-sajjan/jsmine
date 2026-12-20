# Launch Checklist & Announcement Templates

## Pre-Launch Checklist

- [ ] `main` CI green on Linux, macOS, and Windows.
- [ ] `HOMEBREW_TAP_GITHUB_TOKEN` configured and `jagath-sajjan/homebrew-tap` created.
- [ ] GitHub Private Vulnerability Reporting enabled in repo Settings → Code security.
- [ ] Create recommended labels from [maintainers.md](maintainers.md).
- [ ] Seed starter issues from [good-first-issues.md](good-first-issues.md).
- [ ] Record `docs/assets/demo.gif` using `vhs demo.tape` against a local synthetic app.
- [ ] Run `./scripts/bench.sh` and fill in measured results in [benchmarks.md](benchmarks.md).
- [ ] Tag and push `v0.1.0` (verify GoReleaser, Cosign signature, SBOM, and attestation).
- [ ] Test fresh install via `go install github.com/jagath-sajjan/jsmine/cmd/jsmine@latest`.

## Where to Post

- `r/netsec` (strictly technical, focus on AST/security design, honest limitations)
- `r/bugbounty` (focus on pipelines, source maps, diffing, `ffuf`/`nuclei` exports)
- X / Twitter (short thread with the VHS demo GIF)
- Security Discord / Mastodon / Hacker News (Show HN)

---

## Template: `r/netsec`

**Title:** `jsmine – open-source, scope-enforced static JS attack-surface miner (Go, source map recovery, AST + fallback, YAML rules)`

Body:
> I built **jsmine**, a single-binary (`CGO_ENABLED=0`) static JavaScript attack-surface miner in Go focused on authorized security testing, scope safety, and hostile-input hardening.
>
> Key design choices:
> - **Static only:** never executes fetched JS and never validates secrets against live APIs.
> - **Single scope gate:** every outbound request and redirect hop passes through `internal/scope` (IDNA/punycode normalization, userinfo/backslash/percent-encoding rejection, ambiguous decimal/octal/hex IP rejection).
> - **Hardened fetcher:** disables transparent transport compression and enforces raw/decompressed size and ratio caps for `gzip`/`br`/`deflate`.
> - **Source map recovery:** parses v3/indexed maps, strips bundler schemes, rejects traversal/symlinks (`O_NOFOLLOW` on Unix), caps files/bytes, and re-injects recovered sources.
> - **Single-pass analysis:** `goja/parser` AST + tolerant fallback tokenizer (honest note: `goja/parser` falls back on `import.meta`/ES modules), 45 embedded RE2-safe YAML rules (`regex` + `ast` matchers), entropy/context confidence scoring, DOM sinks/role gates (`lead` vs `confirmed`), offline OSV-modeled advisories.
> - **Tooling:** atomic JSON snapshot diffing, opt-in `watch` alerts (redacted webhooks), SARIF 2.1.0, OpenAPI 3.0.3 / Postman / `ffuf` / `curl` exports, and a `bubbletea` TUI.
>
> Threat model, limitations, and fuzz targets are in the repo. Feedback and rule PRs welcome:
> https://github.com/jagath-sajjan/jsmine

---

## Template: `r/bugbounty`

**Title:** `jsmine (MIT, Go): recover source maps, extract JS endpoints/secrets, diff deployments, and pipe straight into httpx/nuclei/ffuf`

Body:
> Built a new CLI called **jsmine** for JS recon on authorized targets.
>
> What I use it for:
> - `jsmine scan -u https://target.example -f text --only endpoints | httpx`
> - Automatic v3/indexed source map recovery (`--probe-maps`) feeding original TS/JS back into extraction
> - `--export ffuf` + `--wordlist params.txt` (frequency-sorted)
> - `--save` + `jsmine diff https://target.example --only endpoints` to spot new `/admin` or `/internal` routes after deploys
> - `--watch` with `--quiet-first-run` and redacted Slack/Discord/Telegram alerts
> - `--tui` for browsing Endpoints / Secrets / Sinks / Flags / Deps / Diff in the terminal
>
> All secrets are redacted by default, scope is enforced on redirects too, and zero live secret validation is done. MIT licensed:
> https://github.com/jagath-sajjan/jsmine

---

## Template: X / Twitter

> Released **jsmine** — a single-binary Go CLI for static JS attack-surface mining (authorized testing only):
>
> - Safe source map recovery (v3 + indexed)
> - AST endpoints, params & DOM sink leads
> - 45 YAML rules (`regex` + `ast`) + secret redaction
> - Snapshot diffing, `watch`, SARIF, OpenAPI/ffuf exports & TUI
> - Strict scope gate & hostile-response hardening
>
> MIT, pure Go, zero telemetry: https://github.com/jagath-sajjan/jsmine
>
> [Attach `docs/assets/demo.gif`]

---

## Blog Post Outline: "How I Found X with jsmine"

1. **Scope & authorization:** Briefly state the authorized program/lab setup (no real leaked data).
2. **Collection & hidden chunks:** How recursive collection / chunk reconstruction / `--probe-maps` surfaced an unlinked bundle or source map.
3. **What the static pass found:** Redacted snippet of the `jsmine` output (`json`/`md`/`tui`) showing the endpoint, secret lead, or gated flag.
4. **Manual verification:** How you validated the finding manually (emphasizing `jsmine` only gives leads and never validates secrets live).
5. **Continuous monitoring:** Setting up `jsmine watch --quiet-first-run` or `jsmine diff --only endpoints` to catch regressions.
6. **Takeaways & limitations:** Honest note on false positives and what required manual review.
