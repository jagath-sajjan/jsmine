# Confidence Scoring Model

Every secret finding emitted by `jsmine` carries a confidence score between
`0` and `100`. Use `--min-confidence <N>` to filter noisy low-confidence hits in
automated pipelines.

> **Detection only.** `jsmine` never validates secrets against live provider
> APIs. Confidence is strictly a static heuristic based on pattern specificity,
> entropy, context, and file origin.

## Calculation

Starting from the matched rule's base `confidence` (typically `62–98`):

| Signal | Condition | Adjustment |
| --- | --- | ---: |
| High entropy | Shannon entropy `>= 4.5` bits/byte | `+8` |
| Low entropy | Shannon entropy `< 2.5` bits/byte | `-20` |
| Positive context | Nearby (±80 chars) contains words like `secret`, `apikey`, `token`, `auth`, `password`, `credential`, `bearer`, `live`, `prod` | `+5` (max once) |
| Negative context | Nearby (±80 chars) contains words like `mock`, `fake`, `dummy`, `sample`, `example`, `placeholder`, `fixture`, `todo`, `demo`, `sandbox`, `docs` | `-25` (max once) |
| Placeholder value | Matched value contains strings such as `YOUR_API_KEY`, `CHANGEME`, `REPLACE_ME`, `xxxxxx`, `000000`, `12345678`, `example`, `fake`, `dummy` | `-35` |
| Source map origin | `from_sourcemap == true` (unminified original code) | `+5` |
| Archived JS | `archived_at != ""` (may be rotated/expired) | `-5` |
| Test / mock path | Source URL matches `/test/`, `/tests/`, `/__tests__/`, `/__mocks__/`, `.test.js`, `.spec.js`, `/fixtures/`, `/storybook/` | `-25` |
| Vendor bundle | Source URL contains `node_modules/` | `-15` |

Final scores are clamped to `[0, 100]`.

### Special Adjustments

- **Rule entropy gate:** If a rule specifies `entropy: <min>` and a candidate
  falls below that threshold, the match is discarded before scoring.
- **JWT static inspection:** For `jwt-token` matches, `alg: "none"` elevates
  severity to `high` and floors confidence at `90`. Expired `exp` claims lower
  confidence by `15` (when above `40`).

## Limitations & False Positives

- High-entropy random strings (build hashes, base64 assets, telemetry IDs) can
  still match generic rules.
- Public/publishable keys (for example Stripe `pk_live_`, Mapbox `pk.eyJ`,
  Google OAuth client IDs, Firebase client config, Sentry DSN) are reported
  with `info` or `low` severity so you can triage misconfigurations without
  inflating high-severity counts.
- Placeholders like `AKIAIOSFODNN7EXAMPLE` are penalized (`-35`) rather than
  silently dropped so rule tests remain transparent; pass
  `--min-confidence 60` (or higher) to suppress them during scans.
