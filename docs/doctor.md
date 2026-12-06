# Doctor

Run `shit doctor` inside a project to check Python 3.11 or newer, the store folder permissions, store presence, schema and readability, the Git branch, and configured adapter commands on PATH. Provider entries in `config.toml` select the adapters to check. When none are configured, doctor lists the built-in adapters as optional. The prompt adapter needs no command. Missing configured adapters are notes and do not cause failure.

Doctor reads Git metadata without launching a process. A detached HEAD is reported as `detached`; the dirty working-tree state is `not checked (doctor does not launch git)`. File names and paths are not printed. Repository text in output is escaped.

A project without a store reports `store: not initialized (run shit init)` as a note. The check is read-only and makes no network requests. It opens an existing database in immutable mode and checks WAL and shared-memory sidecar state before and after opening the database, and refuses a non-empty WAL or a changed sidecar state because the snapshot could omit newer changes. It also rechecks that the database parent still matches the validated store directory after opening. Close other store users and retry after the log has been checkpointed.

Exit 8 means Python is below the supported floor, an existing store is unreadable or has an unsupported schema, the store folder has any permission or special mode bits outside owner-only 0700, adapter configuration is invalid, a non-empty write-ahead log is present, or sidecar state changes during the check. Exit 0 means no failure was found, including when the store or adapters are absent. Exit 2 means invalid arguments. See [exit codes](exit-codes.md).
