# Prune inventory

`shit prune` runs a dry run by default and lists the current project's `.shit` store without changing it. Names are JSON-escaped, and the output includes the total number of entries and bytes. At most 1,000 names are printed; the totals cover the full inventory. Symbolic links, special files, hard-linked files, and entries on another filesystem cause a refusal.

Deletion is not available yet. A deletion request requires `--yes-prune`, then the exact `.shit` directory name typed at a terminal. For non-interactive use, provide `--non-interactive --confirm-name .shit`. Open tasks require `--force --force`. A database with a pending journal or WAL is refused. All deletion requests still refuse without changing the store.

Saved SQLite snapshots are limited to 1 GiB: SQLite page count times page size is checked before backup, and the resulting file size is checked afterward. Other saved files have the same per-file limit.
