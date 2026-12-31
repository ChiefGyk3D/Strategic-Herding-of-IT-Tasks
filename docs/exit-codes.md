# Exit Codes

## Stability rules

Exit codes are part of the public command contract. Once assigned, a code must not be reused for another meaning. New meanings receive new numbers.

The model receives only the exit code and the corresponding short fixed message. It never receives raw logs, exception text, matched privacy content, subprocess output, or environment values. Full diagnostic logs remain in the local confined log file.

For privacy scan findings, output contains only the file path and line number. It never contains the matched text.

## Shared exit-code table

| Code | Name | Short fixed message | Meaning |
|---:|---|---|---|
| 0 | ok | `ok` | The command completed successfully. |
| 1 | internal_error | `internal error` | An unexpected internal failure occurred. |
| 2 | usage_error | `usage error` | Arguments, command syntax, or option combinations are invalid. |
| 3 | record_rejected | `record rejected` | A record has an unknown version, missing or unknown field, duplicate key, bad type, invalid value, or malformed JSON. |
| 4 | illegal_transition | `illegal lifecycle transition` | The requested lifecycle transition is not legal. |
| 5 | confinement_violation | `confinement violation` | A path escapes its root or encounters a symlink, hard link, FIFO, socket, or device file. |
| 6 | privacy_hit | `privacy scan hit` | A privacy rule matched; only the file path and line number may be reported. |
| 7 | input_limit | `input exceeds limit` | A record exceeds the byte-size or nesting-depth limit, or a scan, listing or lock hold exceeds its bound ([bounded-work.md](bounded-work.md)). |
| 8 | hook_failed_closed | `hook verification failed` | Verification failed closed. For the SQLite store this includes an unsupported runtime, corrupt or unreadable database, wrong application id or schema version, schema fingerprint mismatch, invariant failure, protected-row trigger, broken chain, or commit whose outcome cannot be known. For the audit export it includes a database older than or divergent from its export, a missing export before a write, or an export that does not verify. |
| 9 | precondition_missing | `precondition missing` | A required record, file, directory, or prior state was not found. |
| 10 | human_approval_required | `human approval required` | The operation requires an explicit human approval that is absent. |
| 11 | tool_unavailable | `subprocess or tool unavailable` | An allowed subprocess or required local tool is unavailable or cannot start. |
| 12 | lease_refused | `lease refused` | A queue operation presented a missing, wrong, stale, expired, inconsistent, or over-renewed lease. An approval lease request was refused or the broker could not be verified. |
| 13 | store_busy | `store busy` | The SQLite store (docs/store.md) could not take its write lock within the configured wait because another process holds it. Nothing was written (a rollback that itself fails is exit code 8 instead and the connection is closed). The operation is safe to retry. |
| 14 | reported_command_failed | `reported command failed` | `shit digest` was told by `--exit-code` that the wrapped command failed (non-zero). The digest was still printed and saved. |


## Per-command exit codes

| Command | Code | Meaning for this command |
|---|---:|---|
| `queue enqueue` | 0 | The task was queued. |
| `queue enqueue` | 3 | The task was already queued or its ID was rejected. |
| `queue enqueue` | 4 | The task is not open. |
| `queue enqueue` | 9 | The task or store was not found. |
| `queue enqueue` | 10 | The actor cannot enqueue tasks. |
| `dispatch` | 0 | The pass completed without failed tasks, or the dry run completed. |
| `dispatch` | 3 | A requested dispatch operation failed for one or more tasks (record rejected). |
| `dispatch` | 2 | Arguments are invalid or outside the dispatch bounds. |
| `dispatch` | 9 | A required project or store is missing, or the exporter is not yet available. |
| `dispatch` | 8 | Store verification failed closed. |
| `dispatch-check` | 0 | The brief, client, model, worker kind, and tracker check passed all configured rules. |
| `dispatch-check` | 2 | Denied, or failed closed on any error or `--help` (so help flags can never bypass a launcher checking exit 0 as allow). |
| `pool-guard` | 0 | Allowed (a warn-mode warning or a missing-data notice may go to standard error), or `--status` printed cleanly. |
| `pool-guard` | 2 | Denied, or failed closed on any error, a corrupt or unsafe policy, or `--help` (so help flags can never bypass a hook or launcher checking exit 0 as allow). |
| `context-rot` | 0 | Advice is optional. Stop mode also returns 0 for most degraded checks and writes a diagnostic to standard error. |
| `context-rot` | 1 | Standard input timed out or exceeded 1 MiB, or `--health` found a degraded check. |
| `doctor` | 0 | No failing check; an uninitialized store and missing adapters are notes. |
| `doctor` | 2 | Arguments are invalid. |
| `doctor` | 8 | Failed hook or Git preflight, unsupported Python, an unreadable or unsupported existing store, overly open store permissions, invalid adapter or `[dlp]` configuration, `--strict-data-class` drift failure, or an active write-ahead log. |
| `task` | 0 | The task record was created or displayed. |
| `task` | 1 | An unexpected internal failure occurred. |
| `task` | 2 | Task arguments are invalid. |
| `task` | 3 | The task record was rejected. |
| `task` | 5 | The task path violated confinement. |
| `task` | 7 | Task input exceeded a size or depth limit. |
| `task` | 9 | A requested task record was not found. |
| `brief` | 0 | The brief record was created or displayed. |
| `brief` | 1 | An unexpected internal failure occurred. |
| `brief` | 2 | Brief arguments are invalid. |
| `brief` | 3 | The brief record was rejected. |
| `brief` | 5 | The brief path violated confinement. |
| `brief` | 7 | Brief input exceeded a size or depth limit. |
| `brief` | 9 | The referenced task or brief was not found. |
| `evidence` | 0 | Evidence metadata was recorded or displayed. |
| `evidence` | 1 | An unexpected internal failure occurred. |
| `evidence` | 2 | Evidence arguments are invalid. |
| `evidence` | 3 | Evidence metadata was rejected. |
| `evidence` | 5 | The evidence path or file type violated confinement. |
| `evidence` | 7 | Evidence metadata exceeded a size or depth limit. |
| `evidence` | 9 | The task, evidence file, or evidence record was not found. |
| `evidence` | 11 | A required allowlisted evidence tool was unavailable. |
| `review` | 0 | The review was recorded or displayed. |
| `review` | 1 | An unexpected internal failure occurred. |
| `review` | 2 | Review arguments are invalid. |
| `review` | 3 | The review record was rejected. |
| `review` | 4 | The requested transition into or out of review was illegal. |
| `review` | 5 | The review path violated confinement. |
| `review` | 7 | Review input exceeded a size or depth limit. |
| `review` | 9 | The task, report, evidence, or review record was not found. |
| `review` | 10 | The requested approval requires a human actor. |
| `decision` | 0 | The decision was recorded or displayed. |
| `decision` | 1 | An unexpected internal failure occurred. |
| `decision` | 2 | Decision arguments are invalid. |
| `decision` | 3 | The decision record was rejected. |
| `decision` | 5 | The decision path violated confinement. |
| `decision` | 7 | Decision input exceeded a size or depth limit. |
| `decision` | 9 | The task or referenced decision was not found. |
| `decision` | 10 | An accepted approval decision requires a human actor. |
| `close` | 0 | The approved task was closed. |
| `close` | 1 | An unexpected internal failure occurred. |
| `close` | 2 | Close arguments are invalid. |
| `close` | 3 | A task, report, review, or decision record was rejected. |
| `close` | 4 | The transition to closed was illegal. |
| `close` | 5 | A required path violated confinement. |
| `close` | 7 | A required record exceeded a size or depth limit. |
| `close` | 9 | A required task, report, evidence, review, or decision was not found. |
| `close` | 10 | Human approval is missing. |
| `check` | 0 | All checked records and confined files passed. |
| `check` | 1 | An unexpected internal failure occurred. |
| `check` | 2 | Check arguments are invalid. |
| `check` | 3 | At least one record was rejected. |
| `check` | 4 | At least one lifecycle history contains an illegal transition. |
| `check` | 5 | At least one path or file type violated confinement. |
| `check` | 7 | At least one record exceeded a size or depth limit, or `on_exceed = "fail"` limits in `config.toml` were exceeded. |
| `check` | 8 | The queue or store invariants do not verify, an indexed body is missing or changed, or the audit export is missing, damaged, older than, or divergent from the database. The command reports and does not repair. |
| `check` | 9 | A requested check target was not found. |
| `check` | 13 | The SQLite store could not be read within its lock wait (only when nothing worse was found). |
| `audit` | 0 | The export was written or was current, or the export verified. |
| `audit` | 2 | Audit arguments are invalid. |
| `audit` | 5 | The export file, or the database, violated confinement. |
| `audit` | 7 | The export is over its size limit. |
| `audit` | 8 | The export does not verify, or the database is older than, different from or has lost its export (replace the export only with `--accept-database`). |
| `audit` | 9 | The store, the repository or the export file was not found. |
| `audit` | 13 | The store was busy. |
| `privacy-scan` | 0 | No privacy rule matched. |
| `privacy-scan` | 1 | An unexpected internal failure occurred. |
| `privacy-scan` | 2 | Privacy-scan arguments are invalid. |
| `privacy-scan` | 5 | A scanned path or file type violated confinement. |
| `privacy-scan` | 6 | A rule matched; report only the file path and line number. |
| `privacy-scan` | 7 | Scan input exceeded an applicable size or depth limit. |
| `privacy-scan` | 9 | A requested scan target was not found. |
| `privacy-scan` | 11 | A required allowlisted scanning tool was unavailable. |
| `threads` | 0 | The plan was printed, or the launcher (`scripts/threads_run.py`) listed the threads or applied the plan. |
| `threads` | 2 | Threads arguments are invalid. |
| `threads` | 3 | The dispositions file, the configuration or a plan was rejected; nothing was written. |
| `threads` | 5 | The dispositions, configuration or plan path violated confinement. |
| `threads` | 7 | The dispositions file or an answer from the GitHub CLI exceeded a size or depth limit. |
| `threads` | 8 | GitHub did not answer as required: a failed read (nothing written) or a failed write (see docs/threads.md). |
| `threads` | 9 | The dispositions file or configuration was not found, or a comment id is not an unresolved thread. |
| `threads` | 11 | The GitHub CLI is missing, cannot start, or timed out. |
| `hooks` | 0 | Hook state was verified or the requested local hook operation succeeded. |
| `hooks` | 1 | An unexpected internal failure occurred. |
| `hooks` | 2 | Hook arguments are invalid. |
| `hooks` | 3 | Hook configuration data was rejected. |
| `hooks` | 5 | A hook path or file type violated confinement. |
| `hooks` | 7 | Hook configuration exceeded a size or depth limit. |
| `hooks` | 8 | Hook state could not be verified, so the hook failed closed. |
| `hooks` | 9 | A required hook file or configuration was not found. |
| `hooks` | 10 | The requested hook operation requires human approval. |
| `hooks` | 11 | A required allowlisted hook subprocess or tool was unavailable. |

The optional launcher uses its own codes: 15 (`plan-not-regular-or-symlink`) includes a symlink in any plan path component; 30 (`interrupted`) includes a signal captured after execution before handler restoration. See [launcher.md](launcher.md).
