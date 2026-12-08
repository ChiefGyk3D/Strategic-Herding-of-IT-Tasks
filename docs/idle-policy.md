# Idle policy

**SELF-REVIEW:** This describes the shipped implementation. A human peer review is still required.

The idle policy reports unstarted independent work while worker capacity is free, so a lead or a person does not end a turn with ready tasks and idle workers. It is optional, event driven and configured by the operator. The implementation is `shit/idle.py`, standard library only, and it reads the SQLite store described in [store.md](store.md) and [queue.md](queue.md).

Nothing polls. There is no timer, thread, sleep, subprocess or network call in the module. `shit idle check` runs once when something calls it.

Verified by `tests.test_idle.EventDrivenGuardTests.test_the_module_is_clean` and `tests.test_idle.EventDrivenGuardTests.test_the_guard_bites`.

## Commands

```
shit ready [--json]
shit idle check [--hook] [--owner-answered]
```

`shit ready` prints the ready task ids, sorted, one per line. With `--json` it prints one object with `ready`, `workers` and `state_hash`. A refusal exits with the stable codes in [exit-codes.md](exit-codes.md) and prints a fixed line.

`shit idle check` applies the idle rule once and prints the verdict and, when enabled, one dispatch line. It exits 0 whatever it finds, so a hook cannot be broken by it; a wrong argument is exit code 2. With `--hook` the line is one JSON object, `{"decision":"block","reason":"..."}` for a block and `{"systemMessage":"..."}` otherwise, which is the shape several tools read from a hook. Without it the line is plain text. When nothing is to be said, nothing is printed. With dispatch enabled, the additional plain-text dispatch line follows even in hook mode.

Verified by `tests.test_idle.CliTests.test_ready_prints_ids_and_json`, `tests.test_idle.CliTests.test_check_in_warn_mode_names_counts_and_exits_zero`, `tests.test_idle.CliTests.test_hook_output_is_one_json_object` and `tests.test_idle.CliTests.test_unknown_argument_is_a_usage_error`.

## Ready work and workers

The source is the `[idle] source` setting.

| Source | Ready | Workers |
|---|---|---|
| `queue` (default) | Queue entries in the effective state `ready`: every dependency milestone is met and no lease is held. Ordered by task id. | Entries holding a dispatched or running lease that has not expired. |
| `file` | The ids in a JSON file under `.shit/`, `{"ready": ["task-1"], "workers": 2}`. Ids are lowercase slugs, at most 1000, no duplicates. Ordered by id. | The `workers` number, 0 to 1000. |

The file source is the adapter for a team whose tracker is somewhere else: a script of yours reads the tracker, a file list or any command, and writes that file. The project refuses the file when it is a symlink, over 64 KiB, has an extra key, or holds anything but the shapes above. There is no command source: the policy never runs a command from configuration.

The queue read is read only. It does not expire leases or promote waiting tasks, so an expired lease is simply not counted as a worker.

Verified by `tests.test_idle.QueueSourceTests.test_ready_tasks_are_listed_in_order_and_a_claim_counts_as_a_worker`, `tests.test_idle.QueueSourceTests.test_a_waiting_task_is_not_ready`, `tests.test_idle.QueueSourceTests.test_an_expired_lease_is_not_a_worker`, `tests.test_idle.FileSourceTests.test_each_bad_shape_is_refused` and `tests.test_idle.FileSourceTests.test_a_symlink_and_a_missing_file_are_refused`.

## The rule

Idle means fewer workers than `capacity` and at least one ready task. The modes are `off`, `warn` and `block`; `warn` is the default.

- `off` does nothing.
- `warn` prints the line.
- `block` asks the calling tool to hold the end of a turn, and only when all of these hold: the caller passed `--owner-answered`, the ready state differs from the state at the preceding block, the previous block is older than `min_gap_seconds`, and fewer than `max_blocks_per_hour` blocks happened in the last hour. A block that any of those suppresses is a warning. The state file is changed only by a block.

With `[idle] dispatch = true`, an idle verdict with no live workers runs one configured dispatch pass, bounded by `[dispatch] limit` and `max_seconds`. The verdict and exit code are decided first; dispatch prints a count line or a fixed reason class when it cannot run. No pass runs when no work is ready or a live lease is in flight. The default is false.

Idle dispatch requires `[idle] source = "queue"`; configuration validation rejects `dispatch = true` with `source = "file"`. If that combination reaches the runtime, no pass runs and it prints `dispatch (idle): not run (reason source-file)`.

`--owner-answered` is the caller's statement that the human's last message has already been answered. Only the calling tool can know that, so this project does not guess it; without the flag a block is never issued.

Verified by `tests.test_idle.PolicyTests.test_idle_truth_table`, `tests.test_idle.PolicyTests.test_off_and_warn_never_block`, `tests.test_idle.PolicyTests.test_a_block_needs_proof_the_owner_message_was_answered`, `tests.test_idle.PolicyTests.test_debounce_same_state_min_gap_and_hourly_cap` and `tests.test_idle.PolicyTests.test_a_suppressed_block_leaves_the_state_alone`.

## Failure and logging

Any failure (a configuration refusal, a source that cannot be read, a damaged state file, a busy lock) allows the stop. The command prints `idle: DEGRADED (the idle rule was not checked)` at most once an hour, remembered in the state file, and exits 0.

The output holds counts and the operator's `message` wording and nothing else: no task id, title or record text, so an untrusted record cannot reach the model that reads the line. The policy state file is `.shit/idle-state.json`, mode 0600, through the project's confined writer; it holds a hash, times and counts, and never an id.

Verified by `tests.test_idle.PolicyTests.test_the_text_holds_counts_and_the_operator_wording_only`, `tests.test_idle.CliTests.test_a_failure_fails_open_and_the_notice_comes_once_an_hour` and `tests.test_idle.CliTests.test_block_mode_blocks_once_then_debounces_and_stores_a_private_state_file`.

## Configuration

An optional `[idle]` table in `config.toml`. Every key is the operator's choice; every key is checked and an unknown key or a bad value is exit code 3.

| Key | Meaning | Default |
|---|---|---|
| `dispatch` | Run one bounded pass when idle and no workers are live | `false` |
| `mode` | `off`, `warn` or `block` | `warn` |
| `capacity` | Idle while fewer workers than this, 1 to 1000 | `6` |
| `min_gap_seconds` | Minimum time between blocks, 0 to 86400 | `300` |
| `max_blocks_per_hour` | Block cap per hour, 0 to 1000 (0 never blocks) | `3` |
| `source` | `queue` or `file` | `queue` |
| `ready_file` | Path under `.shit/`; required when `source` is `file` | none |
| `message` | Wording after the counts, up to 500 characters, no control characters | `dispatch ready work before ending the turn` |

Start in `warn`, review what it reports for a while, then decide whether to set `block`.

Verified by `tests.test_idle.ConfigTests.test_defaults_are_warn_six_and_safe_limits`, `tests.test_idle.ConfigTests.test_each_key_is_accepted`, `tests.test_idle.ConfigTests.test_each_bad_value_is_refused_with_code_3` and `tests.test_idle.ConfigTests.test_file_source_needs_a_ready_file`.

## Wiring a hook (optional example)

A tool that has an end-of-turn or stop hook can call the check. Nothing in this project edits a tool's settings; this is an example for you to adapt, and a hook command in your tool's settings runs with your privileges, so review it first.

```
shit idle check --hook --owner-answered
```

Only pass `--owner-answered` from a wrapper that has checked that the human's last message was answered; a hook that cannot check it should call `shit idle check --hook` and stay in warn behavior. A tool without hooks can run `shit idle check` by hand, or put it at the end of a routine, and `shit ready` lists the work to dispatch.

The idle, report, and CLI entry points share `run_configured_pass`; see [queue entry points](queue.md#entry-points) for their output and bounds.
