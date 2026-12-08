# SQLite store

**SELF-REVIEW:** This describes the shipped implementation. A human peer review is still required.

SQLite is the only persistence backend. `shit/backend.py` always binds task and record operations to `shit/store_tasks.py` and queue and dependency operations to `shit/store_queue.py`. Configuration accepts only `backend = "sqlite"`; `busy_timeout_ms` is an integer from 0 through 600000 and defaults to 60000.

Verified by `tests.test_cli_tasks.Cli.test_default_init_creates_sqlite_store` and `tests.test_cli_tasks.Cli.test_removed_file_backend_option_is_refused`.

## Files and schema

The database is `.shit/store.sqlite3`. Bodies written by the store adapter remain canonical JSON files at stable paths under `.shit/`: tasks in `tasks/`, reports in `reports/`, evidence metadata in `evidence/`, reviews in `reviews/`, and decisions in `decisions/`. The database schema also reserves record kinds `brief` and `handoff`, but `store_tasks.py` does not publish those kinds. The database `records` row stores each published body's kind, record id, task id, SHA-256 digest, byte size, and creation time. Reads verify the file against that row before parsing it.

Verified by `tests.test_store_tasks.AddRecordTests.test_each_kind_writes_the_index_row_and_its_event_together` and `tests.test_store_check.FailureTests.test_an_altered_indexed_body_is_named_and_the_check_is_read_only`.

Schema version 3 has these base tables:

| Table | Purpose |
|---|---|
| `meta` | Schema fingerprint and store metadata. |
| `tasks` | Current lifecycle state, owner, timestamps, and blocking fields. |
| `task_history` | Ordered lifecycle transitions. |
| `events` | Append-only, hash-chained task and record events. |
| `records` | Body identity by kind and id, with digest and size. |
| `queue_entries` | Append-only, hash-chained queue facts and idempotency keys. |
| `leases` | The current live lease for each claimed task. |
| `edges` | Typed dependency edges. |
| `apply_slots` | Current advisory target reservations. |

The migration from version 2 to version 3 atomically adds these gate tables:

<!-- gate-schema-3 -->
- `gate_challenges`: approval challenge bookkeeping.
- `gate_key_counters`: last recorded counter per key fingerprint.
- `gate_clock`: persisted clock floor, initialized to zero.
<!-- /gate-schema-3 -->

The migration from version 3 to version 4 atomically adds:

<!-- gate-schema-4 -->
- `gate_actions`: execution and reissue records for consumed challenges.
<!-- /gate-schema-4 -->

Each migration checks the existing schema, verifies integrity and retained data, and rolls back on failure.

Foreign keys, checks, triggers, the application id, schema version, and a pinned schema fingerprint guard the shape and internal relationships of the database. Gate checks enforce challenge expiry, digest and nonce formats, consumption state, bounded counters, key fingerprint prefix, and a nonnegative clock floor. The pinned version 3 and 4 fingerprints change with these definitions; databases created with earlier fingerprints require restoration or an appropriate migration before use. `verify(deep=True)` also runs `PRAGMA integrity_check`. These checks detect inconsistency; they do not authenticate a database against a same-user writer.

Verified by `tests.test_store.FingerprintTests.test_untouched_store_verifies_and_fingerprint_is_stable`, `tests.test_store.FingerprintTests.test_altered_table_is_refused`, and `tests.test_store.VerifyTests.test_deep_check_runs_integrity_check`.

## Opening and sidecars

The store requires Python 3.11 or later and SQLite 3.37 or later. The `.shit` directory, database, and any `-wal`, `-shm`, or `-journal` sidecar must be owned by the effective user, must not be a symlink or multiply linked file, and must have only permitted owner bits. Opened file identities are checked against the paths. Sidecar replacement during open is retried once because SQLite can legitimately remove and recreate a sidecar; a second mismatch is exit code 5.

Store and migration opens refuse any `.prune-in-progress` entry in the store directory by default. An internal prune-only bypass is available for controlled use; the prune command uses descriptor-confined store helpers instead. This check does not stop an already-open connection, a concurrent open between the check and marker creation, or direct file writers. Writers taking the project lock are separately excluded. Stop all existing connections and file writers before prune; external programs ignoring the contract can change bytes between the final check and deletion. A crash can leave the marker and a partial deletion; stale and hostile entry handling and recovery are described in [prune.md](prune.md). Verified by `tests.test_prune_delete.PruneDeletionTests.test_store_connect_refuses_prune_marker` and `tests.test_prune_delete.PruneDeletionTests.test_migration_open_refuses_prune_marker_and_internal_bypass`.

After acquiring the project lock, callers refuse a store directory that was removed or replaced while they waited. Verified by `tests.test_prune_delete.PruneDeletionTests.test_waiting_lock_refuses_detached_or_replaced_store`.

Every connection enables foreign keys, WAL mode, full synchronous writes, the configured busy timeout, disabled trusted schema, recursive triggers, and autocommit mode. The defensive database flag is enabled when the Python runtime exposes it.

Verified by `tests.test_store.ConnectSettingsTests.test_settings_read_back`, `tests.test_store.ConnectSettingsTests.test_defensive_flag_is_set_when_available`, `tests.test_store.ConfinementTests.test_sidecars_may_disappear_or_appear_between_lstat_and_open`, and `tests.test_store.ConfinementTests.test_wide_or_hard_linked_sidecar_is_refused`.

Python's SQLite API cannot supply `O_NOFOLLOW` for the database open. A same-user process can race a checked path or replace a sidecar after the post-open check. The identity checks detect tested replacement windows, but they are not a security boundary against that process. Not covered by a test as a complete adversarial guarantee.

## Transactions and errors

All store writes use `write_transaction`, which starts with `BEGIN IMMEDIATE`, commits on success, and rolls back on every exception, including `KeyboardInterrupt`. This takes the writer reservation before reads used to decide a mutation. Task creation, record creation, transitions, closing, enqueue, claim, start, renew, release, submit, fail, hold, hold-task, reopen, retry-task, complete, reclaim, apply start and finish, edge additions and removal, and status and lease maintenance using the real clock read it after acquiring that reservation; explicitly supplied timestamps are unchanged. A joined operation uses the existing transaction, preserving its lock and clock. Queue operations keep their entry, lifecycle event, lease, edge, and slot changes in one such transaction. If a competing writer holds the reservation longer than `busy_timeout_ms`, the operation returns exit code 13. A commit error with an unknowable outcome closes the connection and returns exit code 8; the queue adapter retries up to three times with the same idempotency key and can reconcile by that key.

Independent record writes can have different creation timestamps, even when their other fields match.


Queue adapter clock audit (line numbers refer to `shit/store_queue.py`):

| Function | Line | Previously read before lock | Converted in this change |
| --- | ---: | --- | --- |
| `enqueue` | 114 | No | Already locked |
| `claim` | 137 | No | Already locked |
| `start` | 170 | No | Already locked |
| `renew` | 189 | Yes | Yes |
| `release` | 208 | No | Already locked |
| `submit` | 227 | Yes | Yes |
| `fail` | 246 | No | Already locked |
| `hold` | 265 | No | Already locked |
| `reopen` | 297 | Yes | Yes |
| `complete` | 321 | Yes | Yes |
| `reclaim` | 346 | Yes | Yes |
| `apply_start` | 366 | Yes | Yes |
| `apply_finish` | 389 | Yes | Yes |
| `add_edges` | 408 | Yes | Yes |
| `add_edge` | 430 | Yes | Yes |
| `remove_edge` | 451 | Yes | Yes |
| `status` | 483 | No | Already locked |
| `lease` | 505 | No | Already locked |
| `hold_task` | 566 | Yes | Yes |
| `retry_task` | 585 | Yes | Yes |

| `store_tasks` function | Line | Reads before lock | Status |
| --- | ---: | --- | --- |
| `create_task` | 210 | No | Already locked |
| `new_task` | 258 | No | Already locked |
| `transition` | 288 | No | Already locked |
| `add_evidence` | 443 | No | Already locked |
| `add_report` | 473 | No | Already locked |
| `add_review` | 521 | No | Already locked |
| `add_decision` | 555 | No | Already locked |
| `close_task` | 709 | No | Already locked |

`commands` delegates these writes; `queue_records` and `cli_queue` do not obtain a clock and then write.

Verified by `tests.test_store.TransactionTests.test_begin_immediate_is_used`, `tests.test_store.TransactionTests.test_rollback_on_any_exception`, `tests.test_store.TransactionTests.test_second_writer_blocks_then_gets_the_busy_code`, `tests.test_store_queue_safety.OneTransactionTests.test_every_operation_is_exactly_one_write_transaction`, and `tests.test_store_queue_safety.AmbiguousCommitTests.test_a_commit_that_landed_is_found_by_its_key_and_not_repeated`.

The store-specific exit codes are 3 for rejected stored data, 4 for an illegal lifecycle or queue transition, 5 for confinement, 7 for a size or work bound, 8 for failed-closed verification or an ambiguous commit, 9 for a missing precondition, 10 for missing human approval, 12 for a refused lease, and 13 for a busy store. The complete command contract is in [exit-codes.md](exit-codes.md).

## Body publication

A new body is serialized and published at its final stable path with exclusive creation inside the write transaction, before it is indexed. An interrupted task body may be adopted with its original timestamp when its identity and initial state match the request; other record bodies must match the requested digest and size. After commit the adapter reads the body again and compares its digest and size with the index. Body files are never silently overwritten.

Verified by `tests.test_store_tasks.OneTransactionTests.test_a_fault_at_any_stage_rolls_everything_back` and `tests.test_store_check.FailureTests.test_an_altered_indexed_body_is_named_and_the_check_is_read_only`. Interrupted publication adoption and the post-commit reread are not covered by a specifically named test.

## Queue and apply slots

[queue-spec.md](queue-spec.md) is the behavioral specification. [queue.md](queue.md) maps that behavior to the implementation. Queue state is in database rows. Apply target keys are normalized repository-relative lexical names. Equal keys and ancestor or descendant keys conflict. Slot acquisition validates existing path components without following links, then stores all requested slots in the same transaction.

An apply slot coordinates cooperating callers only. It does not retain a descriptor for the later write and does not stop a process from writing an undeclared target or replacing a checked component after acquisition. This point-in-time limitation is not covered by a test as a complete adversarial guarantee.

Verified by `tests.test_store_queue_adapter.FlowTests.test_apply_targets_refuse_existing_symlinks_and_hard_links`, `tests.test_store_queue_adapter.FlowTests.test_same_physical_target_aliases_cannot_take_two_apply_slots`, and `tests.test_store_queue_safety.WriteOrderTests.test_an_apply_slot_is_taken_after_the_marker_and_released_by_the_finish`.

Prune snapshots use the store backup helper with verified source and destination file descriptors; SQLite errors fail closed.

## Audit, check, backup, and restore

The database is authoritative. After adapter writes, `.shit/audit-export.txt` is refreshed as a deterministic copy of the event and queue chains. Writers first compare a fully verified export with the database. A database older than or divergent from the export is refused with exit code 8. See [audit-export.md](audit-export.md).

`shit check` opens one read snapshot, runs deep database and task invariants, verifies indexed bodies, reports queue and lease counts, and compares and verifies the audit export. It reports but does not repair. Opening SQLite may create normal WAL sidecars.

Verified by `tests.test_store_check.ReportTests.test_a_consistent_store_reports_its_queue_and_its_export`, `tests.test_store_check.FailureTests.test_a_broken_invariant_is_named`, and `tests.test_store_check.FailureTests.test_an_altered_indexed_body_is_named_and_the_check_is_read_only`.

## Migrating an older store

Run the explicit command from the project, with writers stopped and a new destination under a private, user-owned parent directory:

```sh
shit store migrate --backup-dir /path/to/private/backup
```

The command requires a verified schema 1, 2, or 3 database, intact chains and reconciled leases. It refuses an existing destination or an unsafe parent. It creates `store-v1.db`, `audit-export-v1`, and `manifest.json`: the manifest contains file sizes and SHA-256 digests and a digest of the row snapshot. The printed manifest SHA-256 lets you independently check the manifest. SQLite's backup API copies a live WAL database consistently. Stop writers to avoid a migration refusal and coordinate backup of the indexed body files separately.

One verified backup is made before the first migration write. Migration reserves the writer, checks that the current snapshot matches the backup, and applies each schema change in its own transaction, verifying the backup immediately before each commit. The backup snapshot digest applies to the first step; later steps take a fresh transaction snapshot because the schema has changed. A failure after an earlier commit requires restoring the backup before continuing. Database access for the migration and backup is confined to the store module. A changed store is refused with `migration: store changed since backup`; the backup remains available. After commit the command opens the store normally, verifies both chains and lease reconciliation, and compares the exported bytes with the backup. A post-migration failure means the migration has already committed: restore the backup before continuing.

Backup verification accepts schemas 1 through 4 after their pinned schema, chains and reconciliation checks pass. It checks integrity and foreign keys and records per-table row counts and the database schema version in the manifest; verification compares those counts and the version against the copied database.

The success output says the backup was verified after the commit. The backup is not guaranteed to still exist when the line is read: any process running as the same user can remove it at any moment, before or after the command ends. When that matters, keep the backup somewhere that user cannot reach. The manifest digest identifies the verified image.

To roll back, restore **both** the pre-migration database copy and its matching export together, along with any corresponding body files. Restoring only one is detected as older or divergent. There is no safe downgrade preserving provider-bearing history with the previous schema. Coordinated rollback of both database and export is not detected without an external trusted copy; protect and verify backups.

| Exit | Fixed message | Meaning |
|---|---|---|
| 0 | `store migrated to schema 4` and `backup verified after commit, manifest sha256 <hex>` | Migration and post-check succeeded. |
| 2 | `shit: usage error` | Invalid command arguments. |
| 2 | `backup: destination already exists` or `backup: unsafe parent directory` | Choose a new destination under a safe parent. |
| 8 | `store: schema is already current` | No migration was performed. |
| 8 | `migrate: migration failed` | Opening or backup failed; no migration committed. |
| 8 | `migration: store changed since backup` | The snapshot changed; use a fresh backup destination. |
| 8 | `migration: unexpected failure` | An unexpected error caused rollback. |
| 8 | `migration: connection already in a transaction`, `migration: invalid application`, `migration: unsupported version`, `migration: invalid schema`, `migration: invalid chains`, or `migration: invalid reconciliation` | A migration precondition failed. |
| 8 | `migration: foreign key check failed`, `migration: integrity check failed`, `migration: schema check failed`, `migration: row count check failed`, `migration: row digest check failed`, or `migration: provider check failed` | An in-transaction check failed and the migration rolled back. |
| 8 | `migrate: committed, but the backup could not be verified afterwards; copy the store now; restore the verified backup at BACKUPDIR` | Migration committed, but the backup failed its final verification. |
| 8 | `migrate: post-migration verification failed; restore the verified backup at BACKUPDIR` | Migration committed, but cleanup or verification failed, or the command detected a committed schema after an ambiguous failure. |

`shit check` reports `store: schema 1 is older; migration required` for a verified v1 store and `store: schema is newer than supported` for a newer schema; both exit 8. New stores use schema v4. Older schema 2 and 3 stores direct the owner to the migration command. Provider caps are enforced when a validated provider policy is supplied; claims may carry a configured provider identity.

## Prune save support

Prune saves use a 1 GiB per-file limit, including the SQLite snapshot. The save and audit directory must be owner-only. Saves are verified against SHA-256 manifest entries before use. This support does not delete project data.

Save directories, copied files, and manifests are opened relative to verified directory descriptors without following symbolic links. A replaced save directory causes the save to fail.

Prune reads SQLite size, schema version and open-task state through descriptor-confined store helpers; SQLite errors fail closed.

A valid stale prune marker can be cleared with `shit prune --clear-marker` under the store lock. Unknown or hostile markers require manual inspection and removal; store opens refuse all marker states.

Write transactions check the pinned store directory for a prune marker before beginning and before committing. Schema initialization and migration also check before committing; a marker refusal rolls back their transaction. Verified by `tests.test_prune_delete.PruneDeletionTests.test_migration_started_before_marker_rolls_back_at_commit`.

Approval challenge bookkeeping can issue, read and revoke challenges, and prune unconsumed rows whose expiry precedes the retention cutoff. Consumed rows are retained. Schema 4 preserves the version 3 tables; recovery can advance a verified version 3 store to version 4.

Challenge consumption holds one immediate write transaction while checking state, expiry (including the validated 0–120 second skew), and the per-key counter. It records consumption and the counter together; refusals leave both unchanged. A new key accepts counter zero, and subsequent counters must increase.

Concurrent consumers of one nonce are tested with separate connections; only one can consume it. Concurrent counters for one key are accepted only in increasing order. An error while updating the counter rolls back the challenge update.

Approval verification checks the canonical challenge and its expected action and digest, then calls an injected signature verifier with the exact challenge bytes. Only a successful signature permits atomic nonce consumption and counter advancement; the stored action and digest must also match. Without a signature backend approval fails closed.

Approval challenge issuance and consumption persist a shared clock floor in the same transaction as each successful operation. A time more than the allowed skew below that floor is refused as `clock-rollback`; consumption before issuance beyond the skew is refused as `not-yet-valid`. Failed operations do not advance the floor. The floor survives reopening the store.

Gate integrity checks report fixed invariant names for invalid challenge state or digest, actions without consumed challenges, counter regressions, and a clock floor below a consumption time. Consumption records the counter alongside the challenge.

Issued challenges retain the SHA-256 digest of their canonical bytes and the worker, policy and key identifiers parsed from those bytes. Issuance rejects noncanonical input and timestamps beyond the permitted clock skew.

Challenge consumption compares the digest of the presented canonical bytes with the issued digest inside the consumption transaction before changing state, counters, or the clock. A mismatch is refused.
The crash harness tests a deliberately split claim transaction and checks that a worker killed after the lease write leaves a detectable claim without its lease.

Approval challenge counters must be unsigned 32-bit integers; invalid counters are refused as `bad-counter` before a store write. Approval verification rejects invalid input types and empty or oversized byte inputs as `bad-input` before verification or store access. Recording execution advances the persistent clock floor in the same transaction, preventing later issue or consumption at an earlier time.

Gate verification rebuilds each canonical challenge from its stored fields and checks its digest. Each action records exactly one outcome: execution or reissue.
