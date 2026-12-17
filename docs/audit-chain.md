# Local audit chain

Use `shit audit-chain` for events you supply directly. The [store audit export](audit-export.md) covers database history separately. No repository, service, or network connection is required.

Choose an existing private directory on a local filesystem that supports directory locks and directory sync. For example, starting in a trusted working directory with a fresh directory name, run

```sh
mkdir -m 700 audit-data
ledger=audit-data/events.jsonl
shit audit-chain append --ledger "$ledger" --event review --actor worker --detail '{"result":"pass"}'
shit audit-chain verify --ledger "$ledger"
shit audit-chain checkpoint --ledger "$ledger" --json
shit audit-chain export --ledger "$ledger" --after-seq 0
```

All actions exit 0 on success and 2 on invalid input, unsafe storage or integrity failure. Append, verify and checkpoint print the sequence and hash. With `--json`, append prints the full record and verify and checkpoint print a JSON object with `seq` and `entry_hash`.

Export verifies the whole file before printing any records. It prints canonical JSON lines with sequence numbers strictly greater than the nonnegative cursor (default 0). Add `--json` for an array. An external one-way forwarder can save the last sequence after delivery and resume with `--after-seq`. Keep an independent copy of trusted tips or records to detect replacement or rollback of both local files together.

## Format and guarantees

Each line is at most 16 KiB including LF. JSON uses UTF-8, sorted keys, compact separators, unique keys and finite numbers. The first `seq` is 1 and each new record adds 1. The first `prev_hash` is 64 zeros. Later records carry the prior `entry_hash`. The lowercase hexadecimal SHA-256 digest covers the canonical object without `entry_hash` or the trailing LF. Each object also contains integer Unix seconds in `ts`, nonempty `event` and `actor` strings, and a `detail` object that defaults to `{}`.

- **Confidentiality.** Use an owner-only directory (0700). Linux also allows group permissions for a verified user-private group. Both files must be single-link regular files owned by the caller with mode 0600. Symlinks and parent traversal are refused. NULs and nested detail keys containing token, secret, password, privatekey or apikey after case and punctuation normalization are rejected. Values and command arguments can still expose sensitive data. Never submit credentials.
- **Integrity.** Each append syncs the ledger and publishes a synced sibling `<ledger>.checkpoint.json` by atomic name change under the directory lock. The checkpoint command verifies both files before republishing the same tip. The actor is caller supplied. Anyone able to rewrite both files can recompute hashes. If both disappear, append cannot distinguish that from first use.
- **Availability.** Full verification on each operation trades linear read time for detection of earlier edits. Export holds the selected records in memory. Lock contention can cause a retryable failure. A crash between file updates can leave a mismatch. Preserve both files, compare with independently retained evidence and restore a verified pair before resuming. Checkpoint refuses to bless a mismatch.
