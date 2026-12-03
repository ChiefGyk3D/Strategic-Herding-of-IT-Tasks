# Weekly quota meter

`shit quota` prints a JSON decision from a local file or session-events directory. It never runs a tool or accesses the network. Configure the source in the project `config.toml`:

```toml
[quota]
path = "usage.json"
max_age_seconds = 1800
```

Paths are relative to the repository root and confined beneath it; absolute paths and `..` components are rejected. Omit `path` to disable the reader. The age limit is in seconds and defaults to 1800. The source must not traverse symlinks or hard-linked files.

## Getting the data into the repository

SHIT never reads outside the repository. The team owns the copy step, using a scheduled job or a wrapper script they run outside SHIT; it is not part of the package. For example, from the repository root, copy a snapshot and configure its destination:

```sh
cp /example/usage-snapshot.json .shit/usage.json.tmp && mv .shit/usage.json.tmp .shit/usage.json
```

```toml
[quota]
path = ".shit/usage.json"
```

The copy job should write to a temporary name and rename it so the reader never sees a half-written file. With no copy, the command reports `unknown` with the reason `missing`.

## Source formats

A snapshot JSON file contains a `windows` array and a capture time in Unix seconds, either at the document level or on each row. This example uses invented values:

```json
{"captured_at": 1900000000, "windows": [{"label": "weekly", "used_percent": 25, "resets_at": 1900302400}]}
```

Alternatively, point `path` at a directory of `.jsonl` session events. A weekly event has `timestamp` (Unix seconds or an ISO 8601 timestamp with timezone), `payload.type` equal to `token_count`, and `payload.rate_limits.secondary` containing numeric `used_percent` and `resets_at` (Unix seconds). The newest weekly capture wins. Other event content is ignored and never printed.

The reader limits the combined source to 1 MiB, 100 files, and 10,000 rows or directory entries. Malformed JSON or a malformed weekly row makes the result unknown. The result includes `used_percent`, `elapsed_percent`, `pace` (used divided by elapsed), `mode`, and `reason`. Modes are `normal`, `shift` (pace at least 0.9), `lean` (at least 1), `hard` (at least 1.3 or usage at least 85%), and `lockdown` (usage 100%). During the first 5% of a window, usage below 15% caps the mode at `shift`. This is a stateless reading, not the sister tool's hysteresis policy. A zero elapsed window has unknown pace. Missing, unreadable, oversized, stale, expired, future-dated, malformed, and absent weekly data yield `unknown` with a reason and null numbers. `off` means no source is configured.
