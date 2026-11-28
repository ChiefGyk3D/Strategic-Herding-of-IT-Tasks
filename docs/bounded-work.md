# Bounded work

The SQLite store and queue use the following shipped bounds. A violated input or work-size bound returns exit code 7 unless the table states another code.

| Bound | Value | Enforcement |
|---|---:|---|
| Record body | 65,536 bytes | Checked before parsing and before body publication. |
| JSON nesting | 8 levels | Checked during record parsing. |
| Audit export | 128 MiB | Checked before reading, rendering, or writing. |
| Audit line | record limit plus 128 bytes | Checked during rendering and verification. |
| Dependency tasks | 2,000 | Checked before graph changes. |
| Dependencies per task | 200 | Checked before graph changes. |
| Graph proof shards per queue entry | 32 | Checked by validator and database trigger. |
| Apply targets per operation | 32 | Checked before the transaction. |
| Text fields and apply target text | 500 characters | Checked by validators and schema. |
| Lease TTL | 86,400 seconds | Checked by validator and schema. |
| Lease total lifetime | 604,800 seconds | Checked by validator and schema. |
| Lease renewals | 1,000 | Checked by validator and schema. |
| SQLite busy wait | 0 through 600,000 ms, default 60,000 ms | Exit code 13 when the writer reservation is not obtained in time. |
| Confined directory listing | 10,000 entries | `Project.list_dir` stops at the limit. |
| Confined lock hold | 60 seconds | Later confined project operations under that lock return exit code 7. This lock belongs to other confined-file operations, not SQLite transaction locking. |

Verified by `tests.test_records.Records.test_size_limit_boundary`, `tests.test_records.Records.test_depth_limit`, `tests.test_audit_export.VerifierTests.test_over_the_size_limit_is_exit_7_and_a_long_line_is_refused`, the tests in `tests.test_store_graph.CapTests`, `tests.test_store_queue.ApplyTests.test_apply_targets_refuse_ambiguous_path_syntax`, `tests.test_store.LeaseConsistencyTests.test_total_lifetime_and_renewal_count_are_capped`, and `tests.test_store.TransactionTests.test_second_writer_blocks_then_gets_the_busy_code`.

Privacy scanning has separate bounds: 5,000 names per directory, 256 MiB cumulative file sizes, 120 seconds, 4 MiB per file, 20,000 files, and depth 32. A tripped bound is not reported as a clean scan. Verified by `tests.test_privacy.HostileTrees.test_oversize_file_is_input_limit`, `tests.test_privacy.HostileTrees.test_cumulative_bytes_are_bounded`, and `tests.test_privacy.HostileTrees.test_operation_deadline_is_input_limit`.

These limits bound individual inputs and operations, not total database size, total body count, total disk use, SQLite page count, or the cost of every valid history accumulated over time. Those aggregate resource limits are not covered by a test.
