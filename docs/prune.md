# Prune

`shit prune` previews or removes the current project's `.shit` store. Run the dry run first:

```sh
shit prune
```

The dry run temporarily creates a writer-exclusion marker, but does not change stored data. It lists relative names and sizes with JSON escaping, then prints total entries and bytes. The list is capped at 1,000 entries; totals cover the complete inventory. Symlinks, special files, hard-linked files and entries on another filesystem cause refusal.

To delete, pass `--yes-prune` and type the project directory's base name at the terminal prompt. This is the name of the directory containing `.shit`, not `.shit` itself. With open tasks, pass `--force --force` as well. Without a terminal, explicitly use non-interactive mode and supply the same name:

```sh
cd /path/to/my-project
shit prune --yes-prune --non-interactive --confirm-name my-project
```

Replace `my-project` with the actual base name; `.shit` is always refused. Add `--force --force` if tasks remain open. A database with a pending journal or WAL is refused.

Before deletion, prune creates an owner-only saved copy and verifies its manifest. Verification opens saved files without blocking and refuses non-regular files. Saved files are under `payload/`; `manifest.json` is at the save directory top, and its paths are relative to `payload/`. Copies and the append-only `prune-audit.log` live outside the project in `$XDG_STATE_HOME/shit/prune/`, or `~/.local/state/shit/prune/` when `XDG_STATE_HOME` is unset. Missing state-home components are created owner-only beneath an owner-controlled parent. Prune refuses a state directory that is the project directory, inside it, or an ancestor of it, before creating any overlapping directory. The audit records a saved outcome and an intent outcome before deletion, then a deleted outcome afterward. Each record identifies the saved directory by its raw basename in `save_id`, an escaped `save_display` for display, and its manifest SHA-256. SQLite snapshots use the descriptor-confined store backup helper. An intent without a matching deleted outcome means deletion may be partial; find the saved copy under the prune state directory using the parsed `save_id` as the directory name (not `save_display`) and verify its manifest hash. Prune syncs the state directory after creating the save and manifest and after each audit record; a sync failure before deletion stops removal. If deletion encounters changed or unexpected entries, it stops and reports the saved copy; deletion may be partial. Prune syncs each emptied directory before removing it and syncs the project root after removing the store. A deletion sync failure records `deletion-failed` with reason `sync` with `store_root_removed` and an escaped `failed_directory` relative to the store (or `<project root>`); use those fields to distinguish a partial removal from an unverified final project-root sync. Unexpected entries record `deletion-failed` with reason `incomplete` with `list_size` and escaped `first_unexpected_entry` (or null if none); inspect the remaining store and verified save before recovery. Once deletion and the project-root sync complete, a deadline expiry cannot change the completed outcome. If the final `deleted` audit append fails, prune attempts one `deleted-audit-failed` record with `store_removed` true, reports the completed deletion and saved copy, and exits nonzero. If that attempt also fails, the audit may still end at intent.

Only the inventoried `.shit` store is removed. Project files outside that store, the saved copy and the audit log are not deleted. SQLite snapshots and other saved files are limited to 1 GiB each; SQLite size is checked before and after backup.

Deletion requires `/proc/self/fd` to verify open directory identities and locations before each removal; it stops if a directory moves or descriptor paths are unavailable. A nanosecond window remains between each check and its removal syscall; this residual is accepted because a process able to rename the owner’s directory can already delete its files directly.

Prune retains and hashes the SQLite backup output as the saved database. Under the project lock, its manifest records the source database device, inode, size, SQLite header change counter, user version and source hash. Prune checks the source hash and rechecks that identity immediately before unlinking the database; a changed counter stops deletion. For other files, prune refuses a save if the source changes during copying or differs from the saved copy, and hashes the source again before removal. Changes after the final checks and before removal remain a race.

Inventory refuses more than 200,000 entries, depth greater than 64, or more than 8 GiB of source bytes. Saved file and SQLite snapshot bytes are limited to 8 GiB total. Before saving, prune requires available state-filesystem space for that total plus a 64 MiB margin; concurrent writes can still consume space. Resource exhaustion is reported as a refusal. The space preflight uses the state directory descriptor.

Prune escapes control characters in displayed paths and error messages.

Manifest entries store relative path bytes as `path_hex` and an escaped display string. If a Unicode error interrupts a save, prune removes only its own pinned save entries; if cleanup is unsafe or incomplete, it leaves the remainder and reports its path.

Dry runs and deletion require a readable, valid `/proc/self/mountinfo` within the size limit and refuse mounts at or beneath the store, including same-filesystem bind mounts. Deletion rechecks mount boundaries before and during removal.

Prune holds the project’s exclusive advisory lock for inventory, task evaluation, saving, verification, audit and deletion. Other cooperating writers wait or refuse. The lock acquisition waits up to 5 seconds; the hold deadline defaults to 300 seconds and can be set with `--lock-hold-seconds` (greater than 0, at most 3600). Prune checks the deadline while traversing, copying, hashing and deleting; expiry stops work and reports whether deletion may be partial. Individual system calls can exceed the deadline.

After acquiring the lock, each caller verifies that its pinned store directory is still the `.shit` entry in the pinned project root. A caller waiting while prune removes the store refuses instead of using the detached directory.

Under that lock prune creates and syncs an owner-only `.prune-in-progress` marker, containing the process ID, UTC start time, available boot ID and saved-copy ID once known. Store opens refuse while it exists. The marker is excluded from inventory, saved manifest and data deletion. On refusal it is removed and the store directory synced; on success it is removed and the directory synced after the last data entry and before the store directory is removed. An interrupted process can leave the marker behind and subsequent runs refuse any existing entry at that name, including a symlink, directory or FIFO; prune does not recover it automatically. Stop all writers and confirm that no prune is running, inspect the entry without following links and review the audit and saved copy for an incomplete deletion. Only then should the owner remove the stale entry and retry; investigate an unexpected or hostile entry before removing it. A crash can leave a partial deletion and an intent without a deleted record.

The lock excludes writers that acquire the same project lock. The marker refuses new normal store and migration opens after it is visible, but does not revoke connections opened earlier, close the check-to-open race, or stop direct file writes. Stop existing connections and file writers before pruning. An external program that ignores both mechanisms can change a file after its last verification and before unlink; those bytes can be lost without being saved.

Prune keeps the saved directory open and rechecks the manifest and saved payload hashes immediately before the first removal. A missing or changed saved file stops removal; changes after that check remain a race.

Deletion checks each directory against the saved inventory before processing it and checks again for unexpected leftovers. A prune-wide operation limit and the lock deadline stop deletion if its budget is exhausted; the report warns that deletion may be partial.

A valid marker is active while the store lock is held and stale when it is free. Store opens refuse active, stale, and unknown markers. After inspecting the saved copy and audit, run `shit prune --clear-marker` to print the saved copy path (or `unknown` if no save was recorded). After inspection, run `shit prune --clear-marker --yes-clear` to remove a valid stale marker under the exclusive store lock. If a save ID is recorded, clearing requires the save under the current state home, a manifest matching the hash pinned in the marker, and payload verification. Restore the original state home if it changed. Older markers with a save ID but no pinned hash require manual inspection and removal. The command refuses unknown or hostile entries; inspect and remove those manually. It never removes a marker automatically.

Project mutations and write transactions check the marker before starting. A write transaction checks again immediately before commit and rolls back if it sees the marker. This check alone does not prevent a marker appearing between the check and commit; stop existing connections before pruning.

If deletion starts but does not remove the store, prune retains the marker and reports the saved copy. Inspect the remainder and saved copy before the owner runs `shit prune --clear-marker --yes-clear`. The marker records a partial outcome when it can be synced.

Caught failures after deletion intent are recorded as `deletion-failed` with a bounded `reason`, `may_be_partial`, and `store_present`. If writing that record fails, prune reports the audit failure while retaining the original error. A crash can leave intent as the final record.
