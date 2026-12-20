# Writing Community Rules

Contributing a new provider rule to `jsmine` takes about 10 minutes. Built-in
rules live in [`rules/`](../rules/) and are embedded into the binary at build
time. You can also load custom rules locally with `--rules <dir>` or by placing
YAML files in `~/.config/jsmine/rules/`.

## Rule Schema

```yaml
rules:
  - id: acme-api-token              # lowercase, digits, '.', '_', '-' (unique)
    name: Acme Corp API Token       # human-readable title
    type: secret                    # secret | endpoint | sink | flag
    severity: high                  # info | low | medium | high | critical
    confidence: 90                  # base confidence 0..100
    description: >
      Matches Acme Corp API tokens (acme_...). Explain impact clearly and note
      if the token is publishable/low-risk by design.
    references:
      - https://docs.acme.example/auth
    patterns:
      - regex: '\b(acme_[A-Za-z0-9]{32})\b'
        group: 1                    # capture group to extract (default 0)
        keywords: [acme_]           # optional case-insensitive prefilter
    entropy: 3.5                    # optional minimum Shannon entropy (0..8)
    allowlist:
      stopwords:                    # optional case-insensitive substrings
        - acme_example
      regexes:                      # optional RE2 regexes against value
        - '^acme_0+$'
      paths:                        # optional RE2 regexes against source URL
        - '/docs/'
    tags: [acme, token]
```

### AST Matchers (`ast:`)

Rules of type `sink`, `flag`, or `endpoint` can define declarative `ast`
matchers instead of (or in addition to) regex `patterns`, plus an optional
`certainty` (`lead` or `confirmed`):

```yaml
rules:
  - id: custom-eval-sink
    name: Custom Eval Wrapper
    type: sink
    severity: medium
    confidence: 68
    certainty: lead
    description: Flags calls to unsafeEval() with a non-function argument.
    ast:
      - kind: call                  # call | new | assign | member | property | compare
        call: unsafeEval            # function or member call name
        member: window.unsafeEval   # optional member chain
        arg_index: 0                # optional argument position (>= 0)
        arg_type: not_function      # optional: string | not_function | any
        value: ""                   # optional literal value match (compare / string arg)
    tags: [custom, xss]
```

Supported `kind` values:

| `kind` | Matches |
| --- | --- |
| `call` | Function or method calls (matching `call` or `member`, optional `arg_index`/`arg_type`/`value`). |
| `new` | Constructor calls such as `new Function(...)`. |
| `assign` | Assignment targets such as `el.innerHTML = ...` or `location.href = ...`. |
| `member` | Member access chains such as `document.cookie`. |
| `property` | Object literal keys such as `dangerouslySetInnerHTML`. |
| `compare` | Equality comparisons (`===`, `==`, `!==`, `!=`) against `value`. |

### Regex Rules (RE2)

`jsmine` uses Go's `regexp` package (RE2), which guarantees linear-time
matching and prevents catastrophic backtracking.

- **Allowed:** non-capturing groups `(?:...)`, inline flags `(?i)`, character
  classes, quantifiers, word boundaries `\b`.
- **Not allowed:** lookahead/lookbehind `(?=...)`/`(?<=...)`, backreferences
  `\1`. Use `group:` to capture only the secret value instead of lookbehind.

## Validate & Test Locally

1. Save your rule in a YAML file (for example `acme.yaml`).
2. Validate syntax, required fields, regexes, and group bounds:

   ```sh
   jsmine rules validate ./acme.yaml
   ```

   Errors include the exact `file:line` location.

3. Test against synthetic **fake** positive and negative samples:

   ```sh
   jsmine rules test ./acme.yaml 'const t = "acme_0123456789abcdef0123456789abcdef";'
   jsmine rules test ./acme.yaml 'const t = "acme_short";'
   ```

   Secret matches are redacted by default. Add `--no-redact` only when
   verifying synthetic test strings locally.

4. Inspect all loaded rules (built-in + custom):

   ```sh
   jsmine rules list --rules ./acme.yaml
   ```

## Submission Checklist

- Never submit real credentials, private code, or real target data. Use
  obviously synthetic/fake values in tests and docs.
- Add at least one positive and one negative test case to
  `internal/secrets/secrets_test.go` (or open a Rule Request issue).
- Give publishable/public identifiers `info` or `low` severity with a note
  explaining why they are low-risk by design.
- Run `go test -race ./internal/rules ./internal/secrets`.
- Never include live validation URLs or API calls.
