# Exporting Testing Assets

`jsmine` turns discovered endpoints, parameters, and header hints directly into
ready-to-use testing assets for fuzzers, scanners, and proxies.

## Flags

```text
--export string        Export format: openapi | postman | burp | ffuf | curl
--export-file string   Write exported asset to file (defaults to stdout)
--wordlist string      Write frequency-sorted parameter wordlist ('-' for stdout)
```

Header values are **never** exported (headers are emitted as `Name: REDACTED` in
Postman and `curl` outputs). Secrets are excluded from all exporters.

## Export Formats

- **`openapi`**: OpenAPI `3.0.3` JSON with inferred `servers`, HTTP verbs,
  deduplicated path params, query/header params, JSON request bodies, and
  primitive type hints (`string`, `integer`, `boolean`).
- **`postman`**: Postman Collection `v2.1.0` JSON ready to import.
- **`burp`**: Deduplicated, sorted absolute URL list for Burp import/spidering.
- **`ffuf`**: URL list with `FUZZ` placeholders in dynamic path segments and
  discovered query parameters.
- **`curl`**: Shell-quoted `curl` commands for quick manual verification.

## Pipelines

### `jsmine → ffuf` (Parameter & Path Fuzzing)

Generate a frequency-sorted parameter wordlist and `FUZZ`-ready URLs:

```sh
# Build a target-specific parameter wordlist
jsmine scan -u https://target.example --wordlist params.txt -f json -o findings.json

# Fuzz query parameters on a discovered endpoint
ffuf -u "https://target.example/api/v1/search?FUZZ=1" -w params.txt -mc 200,400,422

# Export FUZZ-ready URLs directly to stdout
jsmine scan -u https://target.example --export ffuf -q > fuzz-urls.txt
```

### `jsmine → nuclei` (Targeted Template Scanning)

Pipe discovered absolute URLs (or newly deployed endpoints from `diff`) into
`httpx` and `nuclei`:

```sh
# Full scan -> live probe -> nuclei
jsmine scan -u https://target.example --export burp -q | httpx -silent | nuclei -severity medium,high,critical

# Monitor delta -> only NEW endpoints -> httpx -> nuclei
jsmine diff https://target.example --only endpoints | awk '{print $2}' | httpx -silent | nuclei
```

### OpenAPI & Postman

```sh
jsmine scan -u https://target.example --export openapi --export-file api-openapi.json
jsmine scan -u https://target.example --export postman --export-file collection.json
jsmine scan -u https://target.example --export curl --export-file requests.sh
```
