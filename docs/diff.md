# Snapshots & Diffing

`jsmine` stores local scan snapshots so you can track attack-surface drift over
time and surface newly deployed endpoints, parameters, secrets, and JS bundles.

## Storage Format & Location (`internal/store`)

Snapshots are stored as atomic, schema-versioned **JSON files** (`0600`
permissions inside `0700` directories) — chosen over SQLite because JSON needs
zero extra dependencies, works identically on Linux/macOS/Windows without file
locking quirks, is human-inspectable, and is trivial to back up or prune.

Default path (XDG-aware):

- `$XDG_DATA_HOME/jsmine/` when `XDG_DATA_HOME` is set
- `~/.local/share/jsmine/` otherwise
- Overridable via `--store-dir`, `JSMINE_STORE_DIR`, or `store_dir` in YAML config

Each target gets a safe directory `<sanitized-host>_<sha256[:12]>/`, and each
snapshot is written atomically via temp file + rename. Symlinks are rejected.

### Secret Storage Safety

By default, snapshots store **SHA-256 value hashes only** (`value_hash`) —
never plaintext secrets. Pass `--store-secrets` only when you explicitly want
plaintext stored on disk.

### Schema Versioning & Migrations

The active schema version is `2`. Legacy schema `0`/`1` snapshots are migrated
automatically on load (mapping `created_at` → `timestamp`, `files` → `assets`,
and `secrets[].hash` → `value_hash`). Future unsupported schema versions and
corrupted files produce clear errors and warnings during listing without
crashing `history` or `diff`.

## Commands

```sh
# Save a snapshot during scan
jsmine scan -u https://target.example --save

# List stored snapshots for a target
jsmine history https://target.example

# Diff the two most recent snapshots (default)
jsmine diff https://target.example

# Diff specific snapshots in Markdown or JSON
jsmine diff https://target.example --from <old-id> --to <new-id> -f md

# Pipe-friendly mode: emit only NEW endpoints (METHOD URL)
jsmine diff https://target.example --only endpoints | httpx

# Keep only the 5 most recent snapshots per target
jsmine snapshots prune --keep 5
```

## Change Categories & Interest Ranking (`internal/diff`)

| Category | Marker | Typical Score | Notes |
| --- | --- | ---: | --- |
| `new_secret` | `[NEW]` | 65–100 | Ranked by severity (`critical` = 100, `high` = 90, `medium` = 80). Identified by `sha256:` prefix only. |
| `new_endpoint` (sensitive) | `[NEW]` | 85 | Paths matching `/admin`, `/internal`, `/private`, `/debug`, `/graphql`, `/oauth`, `/token`, `/billing`, `/ops`, `/infra`. |
| `changed_severity` (increase) | `[CHG]` | 75 | Endpoint or secret severity escalated. |
| `new_params` | `[NEW]` | 45–65 | New parameter names added to an existing endpoint (`65` on sensitive paths). |
| `new_endpoint` (standard) | `[NEW]` | 40 | Newly discovered endpoint path. |
| `changed_asset` | `[CHG]` | 30 | Same JS URL served different SHA-256 content. |
| `changed_severity` (decrease) | `[CHG]` | 25 | Endpoint or secret severity lowered. |
| `new_asset` | `[NEW]` | 20 | Newly observed JS file. |
| `removed_endpoint` / `removed_secret` | `[-]` | 15 | Previously seen item absent from the newer snapshot. |
| `removed_asset` | `[-]` | 10 | Previously seen JS file absent from the newer snapshot. |

## First-Seen / Last-Seen Metadata

When saving a snapshot (or when an existing snapshot store already contains data
for the target), `jsmine` carries forward `first_seen` timestamps from the
previous snapshot and updates `last_seen` on live `output.Finding` records.
