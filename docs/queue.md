# Queue implementation


After a claim error, dispatch briefly re-reads an unreadable queue entry before reporting a queue failure.
[queue-spec.md](queue-spec.md) defines queue behavior. This file names the shipped modules and persistence mapping without repeating that specification.

| Module | Responsibility |
|---|---|
| `shit/store.py` | Schema, `BEGIN IMMEDIATE` transactions, graph operations, queue entries, leases, apply slots, replay-backed validation, and invariant checks. |
| `shit/dispatch.py` | Claims ready tasks, records running intent, and exports plans to a caller. |
| `shit/store_queue.py` | Project adapter, record-backed dependency milestones, audit-export guard, and bounded ambiguous-commit retry. |
| `shit/queue.py` | Compatibility imports that expose the database queue adapter. |
| `shit/queue_records.py` | Pure queue-entry and lease validation and replay. |
| `shit/dependencies.py` | Pure dependency validation and canonical graph-change evidence. |

Queue entries are rows in `queue_entries`; live leases are rows in `leases`; dependency edges are rows in `edges`; and apply reservations are rows in `apply_slots`. Each public mutation and its lifecycle effects use one database write transaction. The event and queue hash chains are exported after commit as described in [audit-export.md](audit-export.md).

Verified by `tests.test_store_queue_safety.OneTransactionTests.test_every_operation_is_exactly_one_write_transaction` and `tests.test_store_queue_safety.CrashTests.test_a_kill_at_every_stage_of_every_operation_leaves_nothing_half_written`.

Claims use wrapper-generated 128-bit lease ids and increasing generations. Expiry is lazy at the start of a queue mutation. An expired dispatched claim returns to `ready`; an expired running claim moves to `failed`. Ending a lease removes its apply slots first.

Verified by `tests.test_store_queue.OperationTests.test_a_dispatched_lease_that_expires_returns_to_ready`, `tests.test_store_queue.OperationTests.test_reclaim_is_human_only_and_a_running_lease_ends_failed`, and `tests.test_store_queue_safety.WriteOrderTests.test_the_lease_ends_after_its_slots_and_after_the_entry`.

Apply slots are advisory coordination for cooperating callers. Target validation is point-in-time and does not bind a later filesystem write to the object checked at acquisition. See [store.md](store.md) and [threat-model.md](threat-model.md).

`shit queue status`, `graph`, and `list` inspect the existing store without maintenance. They refuse a missing or busy store. Add `--json` for machine output. Status JSON contains `counts` (every queue state to integer) and `failure_counts` (`total` and `by_task`, counting failed entries, dispatch failures, and running lease expirations). Graph JSON contains `edges`, an array of objects with `task_id`, `needs_id`, and `type`. List JSON contains `tasks`, an array of `task_id` and `state` objects sorted by ID. `--state` filters this list. `--limit` defaults to 100 and accepts 1 through 1000. Filtering is by state and limit only; the store has no task role field.

`shit queue enqueue TASK --actor {human,wrapper,model}` adds an open task to the queue as `ready` when its dependencies are met, or `waiting` otherwise. Enqueue requires a human or wrapper actor; model returns exit 10. The `--actor` value is self-asserted provenance, as for other commands. Output contains only the task ID and the state recorded by the enqueue transaction. An unknown task returns exit 9, a task that is not open returns exit 4, and an already queued task returns exit 3.

`shit queue hold TASK --reason TEXT` places a dispatched, running, or review task on owner hold. The reason is required, limited to 500 UTF-8 bytes, and cannot contain control characters. `shit queue retry TASK` reopens only a failed or held task, subject to the existing dependency and human-decision rules. Mutation output contains the task ID and resulting state.

Provider caps coordinate cooperating callers sharing one store and the same policy; they are not authentication. Claims count live leases inside the write transaction. Expiry is lazy and rolls back when a claim is refused. A backward clock fails closed; a forward-skewed clock can expire work early. Lowering a cap does not revoke or prevent renewal of existing leases.

## Entry points

All three entry points call `run_configured_pass`, the sole caller of `dispatch_pass`. It reads configuration, applies the configured ceilings, and exports plans; its exporter argument is an in-process test seam.

- `shit dispatch` runs a pass on demand and prints a summary followed by one line per visited task. `--dry-run` previews without claiming.
- `shit report add` runs a pass after recording the report when `[dispatch] on_report = true`; `--no-dispatch` skips it. The original report output and exit code remain unchanged; a `dispatch (report):` summary or fixed failure reason follows the report.
- `shit idle check` runs a pass when `[idle] dispatch = true`, ready work exists, and no workers are live. The idle verdict and exit code remain unchanged; a `dispatch (idle):` summary or fixed failure reason follows the verdict.

Each pass defaults to at most 10 items and 5 seconds, configurable by `[dispatch] limit` and `max_seconds`. The time bound is checked between items and does not interrupt an exporter.

## Dispatch pass

When no configuration dictionary is supplied, `dispatch_pass` reads the validated project `config.toml`, including `[routing]` and `[dispatch]`. An unconfigured non-security class degrades to any model; security and web-read restrictions still apply.

`dispatch_pass` visits ready tasks in queue order up to its limit. For each item it claims a lease, checks routing with `dispatch.task_class`, records the running intent with `start`, then calls the exporter with the task ID and lease. The provider policy is derived once from the settings snapshot for the entire pass. If no provider table exists, no provider policy is applied. A readable valid brief supplies its role and, when present, its model to routing. An invalid brief fails the lease before start; a missing or unreadable brief is left to the exporter to handle. Task records have no per-task class; that is future work. A refusal ends the lease on owner hold before start or export. Successful exports remain running. A report can record the result and release dependent work.

A busy or locked claim is retried up to three total attempts, with 20 ms and 40 ms backoffs capped by the remaining pass time. A lease claimed elsewhere is reported as contention; exhausted retries leave a ready task with a queue failure.

A successful claim is serialized by the store and a competing claim cannot claim the same live lease. Recording `running` before export means an interruption leaves the task running until expiry, which moves it to failed rather than automatically launching it again. An operator must explicitly retry failed work; expiry does not stop an already running launcher, so check it before retrying. This at-most-once protection applies to automatic dispatch, not an operator retry while an earlier launcher is still active.

 Its immutable summary contains outcome counts and task ID, outcome, and reason-class entries. An exporter exception ends the lease as failed and records a fixed summary reason: `exporter-error`, `plan-refused` for `PlanRefused`, or `adapter-missing` for `AdapterMissing`. Use `shit queue retry TASK` to make it ready again. If recording failure itself fails, the summary reason is `queue-unconfirmed` and lease expiry provides recovery. An interruption such as `SystemExit` leaves the running lease to expire as failed; it is never automatically retried.

A dispatch pass checks its configured item and elapsed-time bounds before each item. Its summary includes `stopped_early`, `reason` (`item-limit`, `time-limit`, or `capacity`), and `untouched`; remaining ready tasks can be visited by another pass. An optional positive `capacity` argument limits dispatched and running tasks observed at the start plus claims in this pass whose leases have not been confirmed ended. Capacity is a snapshot, not a concurrent reservation. Time limits do not interrupt an exporter.

Set `dispatch.lease_seconds` (default 900, maximum 86400 seconds) longer than the expected launcher run time so the running lease remains valid. If it expires, the next queue mutation fails the running task; an operator can use `shit queue retry TASK` to reopen it. Expiry does not stop a launcher that is still running.

The dispatcher claims the first `draft` step as the `dispatcher` script; apply and review steps are claimed by their own commands. Providers are tried in configured order; when all are at capacity, the refusal leaves the task ready, records `held-for-capacity`, and ends the pass. A start failure after a claim triggers a best-effort release; expiry remains the recovery path if release fails. Per-task failure reasons do not indicate that a pass stopped early.

| Dispatch reason class | Meaning |
|---|---|
| `routing-refused` | Routing rejected the configured task class. |
| `routing-error` | Routing failed unexpectedly; details are not recorded. |
| `queue` | A queue operation failed before a lease was claimed, or a failed start was released. |
| `queue-unconfirmed` | Ending or verifying a claimed lease could not be confirmed; lease expiry is the recovery path. |
| `brief-invalid` | A readable brief failed validation before start. |
| `plan-refused`, `plan-exists`, `adapter-missing`, `exporter-error` | Exporter failure categories. |
| `lease-lost` | The running lease expired or changed during export; the published plan remains for operator review. |
| `capacity` | Provider capacity prevented the claim. |
| `claimed-elsewhere` | Another pass changed the task before this pass claimed it. |

The summary line is `exported=N failed=N held=N held-for-capacity=N contended=N stopped-early=yes|no reason=CLASS untouched=N`. Only failed entries cause exit 3; contention does not. Claim errors are classified using the recorded task state without running clock-dependent maintenance. Dry runs print the same summary line, with `contended=0` because they never claim tasks.

A `shit dispatch --dry-run` previews routing and export outcomes from the current read-only queue snapshot without claiming or maintaining the store. Its results may change before a real pass. The preview does not yet account for configured provider capacity and cannot predict maintenance or export failures. Plan digest pinning is not yet available.


### Plan files

Dispatch writes plans under `.shit/exports` by default, or an explicitly configured single child of `.shit`. The directory must be owned by the user with mode 0700 (owner read, write and search, no group or other access); new directories are created with mode 0700 subject to the umask and refused if their resulting mode is not exactly 0700. Plans are named `TASK.json`, have mode 0600, and are never overwritten. An existing plan for the task blocks export; after checking it was not run, move or archive it outside the export directory before retrying. The exporter writes and syncs an unnamed file where supported, then links that open inode into the directory. If unnamed files are unsupported, it creates a private exclusive named file, checks its identity and link count before linking, and checks the published inode afterwards. The unnamed open or link falls back on EOPNOTSUPP, EINVAL, EISDIR and ENOENT; every other error, including EACCES, EPERM, ENOSPC and EMFILE, fails the export. It reads the published file without following symlinks and checks its digest against the plan bytes before reporting success; the directory is synced as well. The owner-only export directory limits access to processes of the same OS user. A same-user process can edit a published plan afterwards, outside this integrity boundary; the launcher’s `--expect-digest` option protects that later use. Treat plans as sensitive as their briefs.

Temporary files do not block publication. The first generation to publish wins atomically.

For live passes, leave `now` unset so each queue operation reads the real clock under the store write lock. An explicit clock callable is read before each queue operation; a fixed value is for tests only.

Ready tasks are processed by the sequence of their latest ready-making entry, ascending, with task ID as a tie-breaker. Retried and promoted tasks enter at their new sequence.

Dispatch checks export directory capacity before claiming tasks. It refuses read-only filesystems and filesystems with no available blocks. It verifies each exported task’s lease with a single-task read, retrying a failed verification up to three times with fresh timestamps, and removes its own temporary plan after an early export failure.

When `[dispatch] on_report = true`, adding a report runs one pass after the report is recorded. The pass is bounded by `[dispatch] limit` and `max_seconds`, defaulting to 10 items and 5 seconds when unset. Its summary does not change the report result; `--no-dispatch` skips it.

Dispatch defaults are CLI and idle: 100 items and 60 seconds; report: 10 items and 5 seconds. `[dispatch] limit` and `max_seconds` override these defaults for every trigger; the ceilings of 1000 items and 3600 seconds still apply.

Report and idle dispatch failures use fixed reason classes based on where the failure occurred: exporter-unavailable, queue-error, config-invalid, or internal. Exception details are not printed.

A dispatch failure leaves the report result or idle verdict and its exit code unchanged.

Dispatch retries a busy or locked claim at most three times. Before each claim it caps the SQLite busy timeout to the remaining pass budget (at least one millisecond); when the budget is exhausted before a claim, the pass stops with `time-limit` and leaves the task ready.
