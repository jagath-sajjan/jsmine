# How It Works

This document describes the internal pipeline stages of `jsmine` as they are
implemented.

## 1. Collection (`internal/fetch` + `internal/collect`)

All collection is strictly static and outbound traffic passes through the
single scope gate in `internal/scope`.

### Hardened HTTP Fetching

1. **Scope gate before send:** Every URL is checked via `scope.Gate.Allowed`
   before waiting on the rate limiter or opening a socket. Out-of-scope URLs
   return `*fetch.OutOfScopeError`, are logged at debug (`-v`) level, and are
   never transmitted.
2. **Redirect re-checking:** Every HTTP redirect hop is re-checked against the
   scope gate—both the raw `Location` header (when it contains a scheme, to
   catch userinfo/backslash tricks before normalization) and the resolved
   `req.URL`. Redirects exceeding `limits.max_redirects` (default `5`) stop.
3. **Rate limiting & pooling:** A pooled `http.Transport` handles keep-alive
   connections while a token-bucket rate limiter paces requests to `--rate`
   requests per second (default `10`).
4. **Retries:** Transient transport errors and HTTP `429`, `500`, `502`, `503`,
   `504` responses retry up to `--retries` times with exponential jittered
   backoff. `Retry-After` headers (seconds or HTTP date) are honored and capped
   at `30s`.
5. **Hostile-response limits:** Transparent transport compression is disabled so
   `jsmine` decodes `gzip`, `br`, and `deflate` itself while enforcing:
   - `limits.max_response_bytes` on raw response size (default `10 MiB`),
   - `limits.max_decompressed_bytes` on expanded size (default `50 MiB`),
   - `limits.max_decompressed_ratio` (default `20:1`) checked mid-stream and at
     EOF to abort decompression bombs early.
   - Stacked `Content-Encoding` values (e.g. `gzip, gzip`) are rejected.

### Asset Discovery & Recursion

For each in-scope target URL, `collect.Collector` runs breadth-first waves up
to `--depth` (default `2`):

1. **HTML parsing (`golang.org/x/net/html`):** Honors `<base href>` when
   resolving relative URLs and extracts:
   - `<script src="...">`
   - Inline `<script>` blocks (ignoring non-JS types such as
     `application/json` and `application/ld+json`)
   - `<link rel="modulepreload" href="...">`
   - `<link rel="preload" as="script" href="...">`
2. **Common-path probing (opt-in `--probe`, off by default):** Probes
   `/main.js`, `/app.js`, `/static/js/`, `/assets/`, `/_next/static/`,
   `/manifest.json`, `/asset-manifest.json`, and `/service-worker.js` once per
   origin. JSON manifests are scanned for `.js`/`.mjs`/`.cjs` string values, and
   HTML directory responses are scanned for `.js` links.
3. **JS reference discovery:** Collected JS (including inline scripts) is
   scanned with RE2-safe patterns for:
   - Dynamic `import("...")` (skipping interpolated template literals)
   - Static `import ... from "..."` / `export ... from "..."`
   - `importScripts("...", ...)`
   - `serviceWorker.register("...")`
   Bare package specifiers (like `"react"`) are ignored; relative, absolute,
   protocol-relative, and `.js`/`.mjs`/`.cjs` specifiers are resolved and
   queued for the next wave up to `--depth`.
4. **Target JS URLs:** If a target URL itself serves JavaScript, it is collected
   directly and scanned for further references.

### Deduplication, Classification & Optional Saving

- **Content deduplication:** Assets are keyed by SHA-256 hash of their bytes.
  Duplicate downloads are merged while preserving all URLs where identical
  content was observed (`Asset.URLs`).
- **First-party vs third-party filtering:** Known third-party CDN hosts and
  common vendored libraries (such as jQuery, GTM/GA, Bootstrap, Lodash, Moment,
  React, and Vue bundles) are skipped by default to reduce noise. Pass
  `--include-third-party` to include them.
- **Safe disk saving (`--save-dir`):** Writes assets as
  `<sha256[:16]>_<sanitized-basename>.js` with `0600` permissions, rejecting
  symlinked output directories and ensuring paths cannot escape `--save-dir`.
- **Progress & handoff:** Counts and warnings are logged to `stderr`. The
  resulting `*collect.Result` is passed to the `cli.Analyzer` interface so
  subsequent static-analysis phases plug in cleanly.

## Known Limitations (Phase 2)

- JS reference discovery in Phase 2 uses RE2-safe regex scanning rather than a
  full AST parser; dynamically concatenated paths or obfuscated loaders will be
  missed. AST-based extraction lands in a later phase.
- Probing checks a small fixed list of common paths and only parses simple HTML
  directory listings and JSON string values.
- Third-party classification is heuristic and may misclassify heavily renamed
  vendor bundles or self-hosted analytics wrappers.
