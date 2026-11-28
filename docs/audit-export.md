# SQLite audit export

The database is authoritative. `.shit/audit-export.txt` is a deterministic ASCII copy of the database's `events` and `queue_entries` hash chains, followed by a footer containing both tips and a SHA-256 digest of the export body. The export supports offline verification and detects a database that is older than or divergent from the retained export.

Verified by `tests.test_audit_export.VerifierTests.test_the_format_is_the_documented_one`, `tests.test_audit_export.VerifierTests.test_every_hash_is_the_chain_hash_of_its_line`, and `tests.test_audit_export.FileTests.test_the_export_is_deterministic`.

## File replacement and confinement

The export is mode 0600 and is replaced atomically through a temporary file, file sync, rename, and directory sync. A named export must be a regular file owned by the effective user with no mode bits outside 0600 and link count 1. A reader that opened the old inode before replacement may observe link count 0 and may finish reading those old complete bytes. Link count 2 or more is refused with exit code 5.

Verified by `tests.test_audit_export.FileTests.test_the_export_is_private_and_whole`, `tests.test_audit_export.FileTests.test_a_reader_accepts_the_unlinked_inode_and_keeps_its_old_bytes_after_replacement`, and `tests.test_audit_export.FileTests.test_a_loose_mode_a_symlink_and_a_hard_link_are_refused`.

## Database comparison

| State | Meaning | Readers | Writers | `shit check` |
|---|---|---|---|---|
| `current` | Tips match. | Proceed. | Proceed. | Pass. |
| `behind` | Database has a verified extension beyond the export. | Proceed. | Repair export before the mutation. | Warning, exit 0 if nothing else fails. |
| `none` | No export and both database chains are empty. | Proceed. | Write the empty export before the mutation. | Informational. |
| `missing` | No export but the database has entries. | Proceed because absence does not prove rollback. | Refuse with exit 8. | Fail with exit 8. |
| `database_older` | Export has a later sequence. | Refuse with exit 8. | Refuse with exit 8. | Fail with exit 8. |
| `diverged` | A shared sequence has another hash. | Refuse with exit 8. | Refuse with exit 8. | Fail with exit 8. |

The operator-only `shit audit export --accept-database` replaces a missing, unreadable, older, or divergent export with one rendered from the selected database. It does not repair the database or keep the old export.

Verified by `tests.test_audit_export.RestoreTests.test_a_restored_older_database_is_refused_by_readers_and_writers`, `tests.test_audit_export.RestoreTests.test_only_the_operator_can_accept_the_database`, and `tests.test_audit_export.CommandTests.test_export_replaces_a_lost_export_only_on_request_and_then_reports_current`.

## Commit and crash behavior

Before an adapter mutation, `sync` verifies the complete export and compares it with one database snapshot. When repair is needed, it holds a SQLite write transaction while replacing the export. After a database commit, `after_commit` makes a best-effort export refresh. Export failure after a successful database commit does not undo or hide that commit; the next writer repairs a `behind` export before writing.

A crash before replacement leaves the old export and possibly a temporary name. A crash after rename leaves the new export. `shit check` never repairs either state.

Verified by `tests.test_audit_export.CrashTests.test_a_kill_between_commit_and_export_is_detected_and_repaired_by_the_next_writer`, `tests.test_audit_export.CrashTests.test_a_kill_inside_the_replacement_keeps_the_old_export_and_leaves_only_a_temporary_name`, and `tests.test_audit_export.CrashTests.test_a_missed_export_is_a_warning_in_check_and_check_never_repairs_it`.

## Offline verifier

`shit audit verify --file PATH` needs no repository or database. It bounds the file at 128 MiB, requires a regular non-symlink file, checks ASCII and the format, verifies the body digest and both hash chains, canonicalizes and validates every event and queue record, replays both state machines, requires task creation before queue use, and reconciles queue-implied lifecycle changes with event order. A verification failure is exit code 8; an oversized export is 7.

Verified by `tests.test_audit_export.OfflineFileTests.test_a_copy_verifies_by_path_with_no_repository`, `tests.test_audit_export.VerifierTests.test_replay_rules_find_what_the_chains_alone_cannot`, and `tests.test_audit_export.VerifierTests.test_queue_lifecycle_effects_must_follow_event_chain_order`.

`shit audit verify --database` also compares the verified export with the database. A database ahead of the export is reported and remains exit 0; an older or divergent database is exit 8. `shit check` additionally runs deep store invariants, verifies body files, reports queue and lease counts, and verifies the complete export from one read snapshot.

Verified by `tests.test_audit_export.OfflineFileTests.test_the_database_option_compares_read_only_and_ahead_is_not_an_error` and `tests.test_store_check.ReportTests.test_a_consistent_store_reports_its_queue_and_its_export`.

## Residual risk

The export is unsigned. A same-user attacker can re-chain it, and a coordinated rollback of both database and export is not detected. An external trusted copy of the export or printed tips is required to detect that case. This residual guarantee is not covered by a test because the design intentionally has no external trust anchor.
