# Threat Model

`jsmine` is a static JavaScript attack-surface miner that processes **untrusted,
potentially hostile** remote HTTP responses, JavaScript bundles, source maps, and
community YAML rules.

This document states honestly what `jsmine` defends against and what it does
not.

## Assets to Protect

- The operator's host filesystem (preventing arbitrary file writes or symlink
  escapes when recovering source maps or saving JS).
- The operator's network boundary and authorization scope (preventing requests
  to out-of-scope hosts, including via HTTP redirects).
- The operator's terminal/logs/CI artifacts (preventing unintended leakage of
  full secret values by default).
- Process availability (preventing memory exhaustion, decompression bombs,
  catastrophic regex backtracking, and parser panics).

## What `jsmine` Defends Against

| Threat | Mitigation |
| --- | --- |
| **Arbitrary code execution via fetched JS** | Strictly static analysis only. `jsmine` never runs `eval`, a JS VM, or `goja` runtime execution; only `goja/parser` and `goja/ast` are imported. |
| **Scope bypass & SSRF via crafted URLs/redirects** | Single `scope.Gate` checked before every send and on every redirect hop (both raw `Location` and resolved URL). Rejects userinfo (`@`), backslashes in authority, percent-encoded hosts, non-HTTP(S) schemes, consecutive trailing dots, and ambiguous numeric IP literals (decimal, hex, octal, shortened IPv4). Unmaps IPv4-mapped IPv6 and normalizes IDNA/punycode. Wayback (`--wayback`) uses a separate isolated `web.archive.org`-only client. |
| **Path traversal & symlink writes in source maps** | Strips bundler schemes/drive letters, rejects null bytes, control chars, bare absolute paths, `..` escapes, and depth `> 24`, truncates long names, verifies every parent dir via `os.Lstat`, opens files with `O_NOFOLLOW` on Unix, and caps total files and bytes written. |
| **Oversized bodies & decompression bombs** | Transparent transport compression is disabled; streaming decoders for `gzip`, `br`, and `deflate` enforce raw byte caps, decompressed byte caps, and ratio caps (`20:1` default), rejecting stacked encodings. |
| **ReDoS / catastrophic regex backtracking** | All rules and internal regexes use Go's RE2 engine (`regexp`), guaranteeing linear-time matching. Lookarounds and backreferences are rejected during validation. |
| **Parser crashes, hangs, & deep recursion** | `jsast.Parse` runs with size caps, timeout protection, and `recover()`; `jsast.Walk` enforces `max_ast_depth` (`256`). Parse failures fall back to a linear-time tokenizer without aborting the scan. |
| **Accidental secret leakage in default output** | Secrets and dev-username paths are redacted by default across `text`, `json`, `jsonl`, `md`, and `sarif` (including matching substrings in `context`). Full values require `--no-redact`. Secrets are never logged to `stderr`. |
| **Live credential abuse** | `jsmine` never validates discovered secrets against live provider APIs. |
| **Supply-chain / phone-home risk** | Pure Go (`CGO_ENABLED=0`), minimal pinned dependencies, no telemetry, no phoning home, no auto-update. |

## What `jsmine` Does **Not** Defend Against

- **DNS rebinding / private-IP resolution:** `internal/scope` enforces lexical
  and canonical host checks only. If an authorized in-scope domain resolves to
  `127.0.0.1` or cloud metadata (`169.254.169.254`), `jsmine` does not currently
  block that IP at the TCP dialer layer. Run scans from isolated environments if
  testing untrusted DNS.
- **Forcibly killing a stuck Go parser goroutine:** If `goja/parser` stalls
  past `limits.parse_timeout`, `jsast.Parse` returns promptly with fallback
  tokens, but Go cannot preemptively terminate the background parse goroutine.
- **False negatives in obfuscated/runtime-decoded JS:** Heavy packers, eval-based
  decoders, and dynamically encrypted strings will evade static analysis.
- **Malicious local config or custom rules:** If an operator runs with
  untrusted `--proxy`, `--rules`, or `--no-redact`, those explicit choices govern
  behavior. (YAML rules are still RE2-compiled and strictly validated.)
- **Upstream HTTP/TLS vulnerabilities when `--insecure` is set:** `--insecure`
  disables TLS certificate verification for testing proxies like Burp; do not
  use it on untrusted networks.
- **Authorization mistakes:** `jsmine` cannot verify that the operator has
  written permission to test the supplied target hosts.
