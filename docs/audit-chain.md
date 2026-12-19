# Local audit chain

Use `shit audit-chain` for events you supply directly. The [store audit export](audit-export.md) covers database history separately. No repository, service, or network connection is required.

Choose an existing private directory on a local filesystem that supports directory locks and directory sync. For example, starting in a trusted working directory with a fresh directory name, run

```sh
mkdir -m 700 audit-data
ledger=audit-data/events.jsonl
shit audit-chain append --ledger "$ledger" --event review --actor worker --detail '{"result":"pass"}'
shit audit-chain verify --ledger "$ledger"
shit audit-chain checkpoint --ledger "$ledger" --json
shit audit-chain export --ledger "$ledger" --after-seq 0 --limit 100
```

All actions exit 0 on success and 2 on invalid input, unsafe storage or integrity failure. Append, verify and checkpoint print the sequence and hash. With `--json`, append prints the full record and verify and checkpoint print a JSON object with `seq` and `entry_hash`.

Export verifies the entire ledger and checkpoint before printing a page of canonical JSON lines or a JSON array (`--json`). Use `--limit` to request 1 to 10,000 records (default 1,000). Start with `--after-seq 0` (the default), then pass the last delivered sequence as the next cursor. A cursor at the tip returns an empty page. A negative cursor or one beyond the tip fails.

Keep a trusted `seq` and `entry_hash` outside the ledger directory under independent control. Pass both to verify or export with `--anchor-seq N --anchor-hash HEX` (positive sequence and 64 lowercase hexadecimal digits). A missing or changed entry fails verification even if both local files agree. The anchor protects history through that sequence. Refresh it after trusted deliveries to cover later entries.

## Format and guarantees

Each line is at most 16 KiB including LF. JSON uses UTF-8, sorted keys, compact separators, unique keys and finite numbers. The first `seq` is 1 and each new record adds 1. The first `prev_hash` is 64 zeros. Later records carry the prior `entry_hash`. The lowercase hexadecimal SHA-256 digest covers the canonical object without `entry_hash` or the trailing LF. Each object also contains integer Unix seconds in `ts`, nonempty `event` and `actor` strings, and a `detail` object that defaults to `{}`.

- **Confidentiality.** Use an owner-only directory (0700). Linux also allows group permissions for a verified user-private group. Both files must be single-link regular files owned by the caller with mode 0600. Symlinks and parent traversal are refused. NULs and nested detail keys containing token, secret, password, privatekey or apikey after case and punctuation normalization are rejected. Values and command arguments can still expose sensitive data. Never submit credentials.
- **Integrity.** Each append syncs the ledger and publishes a synced sibling `<ledger>.checkpoint.json` by atomic name change under the directory lock. The checkpoint command verifies both files before republishing the same tip. The actor is caller supplied. Anyone able to rewrite both files can recompute hashes. If both disappear, append cannot distinguish that from first use.
- **Availability.** Full verification on each operation trades linear read time for detection of earlier edits. Export retains at most one page of records in memory. Lock contention can cause a retryable failure. A crash between file updates can leave a mismatch. Preserve both files, compare with independently retained evidence and restore a verified pair before resuming. Checkpoint refuses to bless a mismatch.
