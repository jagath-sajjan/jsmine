# Endpoint & Parameter Extraction

`jsmine` uses a pure-Go static parser (`internal/jsast`, wrapping
`github.com/dop251/goja/parser`) to extract API endpoints, dynamic URL
patterns, methods, parameter hints, header names, and GraphQL operations without
ever executing JavaScript.

## Parsing & Safety (`internal/jsast`)

- **Strict limits:** Every file is parsed within `limits.parse_timeout`
  (default `5s`), `limits.max_response_bytes`, and `limits.max_ast_depth`
  (default `256`).
- **Panic recovery:** Both parsing and AST walking wrap `recover()` so hostile
  inputs cannot crash the CLI.
- **Tolerant fallback:** If parsing fails or times out (for example, broken
  syntax or syntax `goja/parser` does not support such as `import.meta` or
  dynamic `import()`), `jsmine` records a warning on `stderr` and falls back to
  a linear-time tokenizer. Files are never abandoned.
- **Constant folding:** Resolves same-file `const`/`var`/`let` string bindings,
  simple object property lookups (`ROUTES.admin.audit`), `+` concatenations,
  and template literals. Unknown dynamic segments are normalized to `{param}`.

## Supported Extractors (`internal/endpoints`)

| Source | Method | Extraction | Typical Confidence |
| --- | --- | --- | ---: |
| `fetch(url, opts)` | from `method` (default `GET`) | `ast` | 84–92 |
| `axios.<method>(url)` / `axios({url, method})` | HTTP verb | `ast` | 82–92 |
| `<xhr>.open(method, url)` (handles minified receivers) | HTTP verb | `ast` | 80–92 |
| `$.ajax` / `$.get` / `$.post` / `jQuery.*` | HTTP verb | `ast` | 80–90 |
| `navigator.sendBeacon(url, data)` | `POST` | `ast` | 84–92 |
| `new WebSocket(url)` | `WS` | `ast` | 84–92 |
| `new EventSource(url)` | `SSE` | `ast` | 82–90 |
| `ky`, `superagent`, `got` | HTTP verb | `ast` | 82–92 |
| `import(url)` | `IMPORT` | `heuristic` (fallback) | 72 |
| GraphQL `query`/`mutation`/`subscription` ops | `GRAPHQL` | `ast` / `heuristic` | 75–88 |
| Express `app.get` / `router.post` | HTTP verb | `ast` | 78–86 |
| React/Vue/Angular route objects (`{path, component\|element\|...}`) | `ROUTE` | `ast` | 66–74 |
| Plain API-like string literals | `ANY` / `WS` | `heuristic` | 42–65 |

### Captured Metadata

- Normalized URL/path (dynamic segments canonicalized to `{param}`)
- `resolved_url` when a relative path is resolved against a detected base URL
  (`axios.create({ baseURL })`, `API_BASE`/`BASE_URL` constants, or a minified
  base URL concatenated inside `fetch`/`axios`/`ky`/`got`)
- Query and body parameter **names** (URL query keys, `params`, `searchParams`,
  `data`, `json`, `body`, `JSON.stringify({...})`)
- Request header **names** (for example `Authorization`, `X-Trace-Id`) — values
  are never included
- Source file, line, column, snippet, confidence (`0–100`), extraction method
  (`ast` or `heuristic`), `from_sourcemap`, and `archived_at`
- Global deduplication by `(method, url)` merging all observed `locations`,
  `params`, and `headers`

## Noise Filtering & Output

- Filters MIME types (`application/json`), XML/SVG namespaces (`w3.org`), date
  formats (`YYYY/MM/DD`), common English slashes (`and/or`), and static asset
  extensions (`.png`, `.css`, `.woff2`, etc.) from non-import extractors.
- **`-f text`** prints one endpoint per line as `METHOD URL` for clean piping.
- **`-f json` / `-f jsonl`** emit full metadata including `resolved_url`,
  `params`, `headers`, `extraction`, and merged `locations`.

## Known Limitations

- `goja/parser` v0.0.0-20241024094426-79f3a7efcdbd rejects `import.meta`,
  static ES `import`/`export`, and dynamic `import()` in script mode; those
  files automatically use the fallback tokenizer with a warning.
- Constant folding is single-file and intentionally lightweight; cross-module
  dataflow, computed keys, and runtime-obfuscated strings are not resolved.
- Plain string heuristics can still produce false positives on custom
  slash-delimited identifiers or internal strings.
