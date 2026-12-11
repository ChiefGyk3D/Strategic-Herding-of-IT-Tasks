# Data stored by SHIT

The store is local project state under `.shit/`. Add it to `.gitignore` if it must not enter Git. Free-text fields can be persisted exactly as entered: **do not type secrets into titles, summaries, reasons, descriptions, decisions, or other free-text fields**. Evidence references a project file and records its path, hash and size, not a copy of its contents. Prompts and model replies are not collected as such, but text pasted into a field is stored. Other tools, shell history and evidence files may retain their own data.

## Files

| Path | Contents |
|---|---|
| `store.sqlite3` | Authoritative SQLite database described below. |
| `store.sqlite3-wal`, `store.sqlite3-shm`, `store.sqlite3-journal` | SQLite sidecars when needed. |
| `lock` | Project lock file. |
| `tasks/`, `evidence/`, `reports/`, `reviews/`, `decisions/` | Canonical JSON bodies, named by record ID. |
| `digests/` | Full captured output saved by `shit digest` when it exceeds the threshold, one file per run, mode 0600. See [digest.md](digest.md). |
| `audit-export.txt` | Deterministic export of the database event and queue hash chains. |

Optional user-supplied `config.toml` lives at the project root, outside `.shit/`; `shit init` does not create it. See [config.md](config.md).

The database reserves `brief` and `handoff` record kinds, but the current record adapter does not publish those bodies. Legacy file-protocol state is refused by init; `events.jsonl` and `events.chain` belong to that older protocol, not the current SQLite store. See [store.md](store.md) for backup and integrity limits.

## JSON body fields

| Body | Fields |
|---|---|
| Task | `schema`, `schema_version`, `id`, `title`, `summary`, `state`, `owner`, `created_at`, `updated_at`, `history`; optional `blocked_reason`, `blocking_item`. History entries: `from`, `to`, `actor`, `at`, `reason`. |
| All other bodies | `schema`, `schema_version`, `id`, `task_id`, `created_at`, `actor`, plus the fields below. |
| Evidence | `description`, `path`, `sha256`, `size`. |
| Report | `outcome`, `summary`, `evidence_ids`; optional `log_reference`, `model`, `gated_project`, `gated_reason`, `gated_first_pass_ci_result`, `gated_findings`, `gated_rework_rounds`. |
| Review | `report_id`, `verdict`, `summary`. |
| Decision | `status`, `question`, `choice`, `rationale`; optional `supersedes_id`. |

## Database fields

| Table | Columns |
|---|---|
| `meta` | `key`, `value` |
| `tasks` | `id`, `state`, `owner`, `created_at`, `updated_at`, `blocked_reason`, `blocking_item` |
| `task_history` | `id`, `task_id`, `from_state`, `to_state`, `actor`, `at`, `reason` |
| `events` | `seq`, `id`, `task_id`, `timestamp`, `actor`, `event`, `message`, `record_id`, `from_state`, `to_state`, `exit_code`, `prev_hash`, `hash` |
| `records` | `kind`, `record_id`, `task_id`, `sha256`, `size`, `created_at` |
| `queue_entries` | `seq`, `id`, `task_id`, `timestamp`, `actor`, `kind`, `state_after`, `lease_id`, `generation`, `worker`, `worker_kind`, `step`, `hold_kind`, `not_before`, `attempt`, `expires_at`, `orphan_sha256`, `message`, `shards`, `prev_hash`, `hash` |
| `leases` | `task_id`, `lease_id`, `generation`, `step`, `worker`, `worker_kind`, `claimed_at`, `expires_at`, `renewals` |
| `edges` | `task_id`, `needs_id`, `type` |
| `apply_slots` | `target`, `task_id`, `lease_id`, `generation`, `acquired_at` |

SQLite also maintains internal metadata such as `sqlite_sequence`. The audit export repeats event and queue data and hashes. See [schemas.md](schemas.md) and [queue.md](queue.md) for field meanings.

## Scan before publication

```sh
shit privacy-scan
```

The scan is limited and a clean result is not proof that data is safe to publish. See [privacy-scan.md](privacy-scan.md) for deny lists and limits.
