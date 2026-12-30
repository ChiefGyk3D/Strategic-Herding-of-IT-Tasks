# Doctor

```text
shit doctor [--strict-data-class] [--expect-data-class OWNER/REPO=CLASS] [--config FILE]
```

Run `shit doctor` inside a project to check Python 3.11 or newer, the store folder permissions, store presence, schema and readability, the Git branch, configured adapter commands on PATH, and offline `[dlp]` repository `data_class` drift. Provider entries in `config.toml` select the adapters to check. When none are configured, doctor lists the built-in adapters as optional. The prompt adapter needs no command. Missing configured adapters are notes and do not cause failure.

Doctor reads Git metadata without launching a process. A detached HEAD is reported as `detached`; the dirty working-tree state is `not checked (doctor does not launch git)`. File names and paths are not printed. Repository text in output is escaped.

When `config.toml` declares `[dlp]` or `[tracker]` (or when `--config FILE`, `--strict-data-class`, or repeatable `--expect-data-class OWNER/REPO=CLASS` is passed), doctor runs an offline read-only `data_class` drift check (`shit/dlp_policy.py`). It flags repositories in `dlp.tracked_repos` missing explicit entries, repositories omitting an explicit `data_class`, and any mismatch against `--expect-data-class`. Without `--strict-data-class`, drift findings are printed as `WARN: data_class drift: ...` notes; with `--strict-data-class`, any finding or missing/invalid configuration fails closed with exit 8. `--config FILE` accepts either a full `config.toml` or a standalone `.toml`/`.json` DLP policy file (opened once with `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks, hard links, FIFOs, and oversize files).

A project without a store reports `store: not initialized (run shit init)` as a note. The check is read-only and makes no network requests. It opens an existing database in immutable mode and checks WAL and shared-memory sidecar state before and after opening the database, and refuses a non-empty WAL or a changed sidecar state because the snapshot could omit newer changes. It also rechecks that the database parent still matches the validated store directory after opening. Close other store users and retry after the log has been checkpointed.

Exit 8 means Python is below the supported floor, an existing store is unreadable or has an unsupported schema, the store folder has any permission or special mode bits outside owner-only 0700, adapter or `[dlp]` configuration is invalid, `--strict-data-class` detected drift or missing configuration, a non-empty write-ahead log is present, or sidecar state changes during the check. Exit 0 means no failure was found, including when the store or adapters are absent. Exit 2 means invalid arguments (including malformed `--expect-data-class`). See [exit codes](exit-codes.md).
