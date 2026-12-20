# Source Map Recovery

Source maps expose the original unminified source code behind production
JavaScript bundles, dramatically improving endpoint, secret, parameter, and
business-logic discovery.

## Detection Methods

`internal/sourcemap` discovers source maps from collected JavaScript assets via:

1. **HTTP response headers:** `SourceMap` and `X-SourceMap`.
2. **Inline directives:** `//# sourceMappingURL=`, legacy `//@ sourceMappingURL=`,
   and block `/*# sourceMappingURL=... */` comments—including inline `data:` URIs
   (base64 and percent-encoded).
3. **Suffix probing (`--probe-maps`, default `true`):** Probes `<asset>.map` for
   first-party external JS files. Inline scripts and third-party libraries are
   not probed. Disable with `--probe-maps=false`.

Every remote `.map` request passes through the `internal/scope` gate and
`internal/fetch` size/decompression limits. HTML fallback pages returned with
`200 OK` by single-page apps are ignored.

## Parsing & Formats

- Parses Source Map v3 JSON, including optional XSSI `)]}'` prefixes.
- Flattens indexed/sectioned maps (`sections[].map`) up to a nesting limit of `8`.
- Resolves `sourceRoot` against relative `sources` entries.
- Gracefully handles missing `sourcesContent` entries: paths are still recorded
  for intel extraction even when original source text is absent.
- Enforces `limits.max_source_map_bytes` and `limits.max_source_map_files`.

## Path-Traversal & Symlink Safety

Source maps are treated as hostile input. Before writing any file under
`--maps-dir` (default `./jsmine-out/<host>/sources/`):

- Null bytes and control characters are rejected.
- Backslashes (`\`) are normalized to `/` before traversal checks.
- Bundler/file URI schemes (`webpack://`, `file://`, `vite://`, `ng://`,
  `turbopack://`, `parcel://`, `source://`, `http(s)://`), Windows drive letters
  (`C:`), and scheme-relative leading slashes are stripped.
- Bare absolute paths (without a bundler/file scheme, e.g. `/etc/passwd`) are
  rejected.
- Cleaned paths that equal `..`, start with `../`, exceed depth `24`, or
  escape `--maps-dir` are rejected.
- Long segment names and long relative paths are deterministically truncated
  with a short SHA-256 suffix.
- Every parent directory is verified with `os.Lstat` (never traversing
  symlinks), and files are opened with `O_NOFOLLOW` on Unix (plus `os.Lstat`
  guard on other platforms).
- Cumulative file and byte limits are enforced; colliding paths with different
  content receive a deterministic hash suffix (`name.<hash8>.ext`).

## Pipeline Re-injection & Findings

Recovered source files with content are written to `--maps-dir` and appended to
`collect.Result.Assets` with `FromSourceMap: true`, so downstream analyzers scan
original TypeScript/JavaScript sources directly.

Findings emitted by source map recovery:

| Rule ID | Type | Severity | Notes |
| --- | --- | --- | --- |
| `sourcemap-exposed` | `sourcemap` | `medium` | Reports map URL, listed source count, and recovered file count. |
| `sourcemap-dependency` | `dep` | `info` | Packages extracted from `node_modules/` paths with versions inferred when present (e.g. `.pnpm/react@18.2.0/...`). |
| `sourcemap-internal-path` | `internal-path` | `low` | Paths containing segments like `src/admin`, `src/internal`, `private`, `staging`, `backoffice`, `debug`, `ops`, or `infra`. |
| `sourcemap-dev-username` | `dev-path` | `info` | Developer usernames leaked in `/Users/<name>`, `/home/<name>`, or `C:\Users\<name>` paths. **Redacted by default** unless `--no-redact` is set. |

## Known Limitations

- Version inference from `node_modules` only succeeds when versions appear in
  path segments (for example pnpm layouts); standard flat `node_modules/<pkg>/`
  paths report package names without versions.
- Developer path heuristics skip common generic names (`runner`, `public`,
  `default`, `shared`) but may still miss or over-report unusual usernames.
- Recovered source files are written to disk by default under
  `./jsmine-out/<host>/sources/`; pass `--maps-dir` to choose another location.
