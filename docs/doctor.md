# Doctor

Run `shit doctor` inside a project to check Python 3.11 or newer, the store folder permissions, store presence, schema and readability, the Git branch, and adapter commands on PATH. The prompt adapter needs no command. Missing adapters are notes and do not cause failure.

Doctor reads Git metadata without launching a process. A detached HEAD is reported as `detached`; the dirty working-tree state is `not checked (doctor does not launch git)`. File names and paths are not printed.

A project without a store reports `store: not initialized (run shit init)` as a note. The check is read-only and makes no network requests. It opens an existing database in immutable mode and refuses an active write-ahead log because it could contain newer changes. Close other store users and retry after the log has been checkpointed.

Exit 8 means Python is below the supported floor, an existing store is unreadable or has an unsupported schema, the store folder has group or world read or write permissions, or a write-ahead log is active. Exit 0 means no failure was found, including when the store or adapters are absent. Exit 2 means invalid arguments. See [exit codes](exit-codes.md).
