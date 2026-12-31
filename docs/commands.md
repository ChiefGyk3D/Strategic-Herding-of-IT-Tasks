# Command reference

`shit --help` prints this list. Every command is routed in `shit/cli.py`; `tests/test_docs.py` fails when a route has no row here. Exit codes are in [exit-codes.md](exit-codes.md). Run `shit COMMAND --help` for the exact arguments of one command, and see the [FAQ](faq.md) for common questions.

| Command | What it does | Page |
|---|---|---|
| `shit run` | export a task plan through an adapter | [run.md](run.md) |
| `shit dispatch` | run one bounded dispatch pass | [Dispatch](#dispatch) |
| `shit dispatch-check` | check a worker brief and client policy before launching a worker | [dispatch-check.md](dispatch-check.md) |
| `shit doctor` | check local project readiness | [doctor.md](doctor.md) |
| `shit system-policy` | check the system directory or resolve a policy file by name | [system-policy.md](system-policy.md) |
| `shit queue` | inspect the queue, hold tasks or retry failed tasks | [queue.md](queue.md) |
| `shit queue enqueue` | add an open task to the queue | [queue.md](queue.md) |
| `shit queue status` | show queue state and failure counts | [queue.md](queue.md) |
| `shit queue graph` | show task dependencies | [queue.md](queue.md) |
| `shit queue list` | list tasks, optionally filtered by state | [queue.md](queue.md) |
| `shit queue hold` | place a task on owner hold | [queue.md](queue.md) |
| `shit queue retry` | retry a failed task | [queue.md](queue.md) |
| `shit approval` | record or inspect the approval tier | [approval.md](approval.md) |
| `shit lease` | grant, list, revoke or use a bounded approval lease | [approval.md](approval.md) |
| `shit overflow` | send one prompt from stdin through the lease broker | [overflow.md](overflow.md) |
| `shit store` | migrate a verified store | [store.md](store.md) |
| `shit mem` | manage local memory by zone | [memory.md](memory.md) |
| `shit init` | create the .shit store or manage the privacy hook | [init.md](init.md) |
| `shit attach` | record a work attachment | [attach.md](attach.md) |
| `shit task` | create, show or move a task | [task.md](task.md) |
| `shit evidence` | add or show an evidence record | [records.md](records.md) |
| `shit report` | add or show a report record | [records.md](records.md) |
| `shit review` | add or show a review record | [records.md](records.md) |
| `shit decision` | add or show a decision record | [records.md](records.md) |
| `shit close` | close an approved task | [close.md](close.md) |
| `shit check` | verify the records in .shit/ are complete and valid | [audit-export.md](audit-export.md) |
| `shit audit` | export and verify the hash-chained audit record | [audit-export.md](audit-export.md) |
| `shit audit-chain` | initialize, append, verify, checkpoint or export a local audit chain | [audit-chain.md](audit-chain.md) |
| `shit ready` | print the ready task ids | [idle-policy.md](idle-policy.md) |
| `shit pace-guard` | advise on dispatch pace | [pace-guard.md](pace-guard.md) |
| `shit router` | recommend a model, admit workers or measure outcomes | [router.md](router.md) |
| `shit pace` | read weekly pace or report router outcomes | [router.md](router.md) |
| `shit pool-guard` | deny work aimed at a quota pool far hotter than the coolest worker pool | [pool-guard.md](pool-guard.md) |
| `shit quota` | read weekly quota pace | [quota.md](quota.md) |
| `shit context-rot` | advise on context pressure and session handoff | [context-rot.md](context-rot.md) |
| `shit text-guard` | require local-model evidence for long issue and pull request text | [text-guard.md](text-guard.md) |
| `shit digest` | save big captured output and print a capped digest | [digest.md](digest.md) |
| `shit trace` | stitch local JSONL ledgers into a deterministic execution tree | [observability.md](observability.md) |
| `shit hooks` | inspect windowed local guard and hook telemetry | [observability.md](observability.md) |
| `shit query` | inspect virtual ledger tables and validate read-only SQL query plans | [observability.md](observability.md) |
| `shit eval` | seal immutable benchmark snapshots and compare experiments side-by-side | [observability.md](observability.md) |
| `shit idle` | the idle policy (idle check) | [idle-policy.md](idle-policy.md) |
| `shit privacy-scan` | scan the working tree for secrets and private terms | [privacy-scan.md](privacy-scan.md) |
| `shit prune` | preview the project store, or save and delete it | [prune.md](prune.md) |
| `shit threads` | print the request plan for pull request review threads | [threads.md](threads.md) |
| `shit tools` | read offline tool advisories, validate check plans, and verify binary pins | [tools-verify.md](tools-verify.md) |
| `shit registry` | verify installed skills, hooks, plugins, MCP definitions, and binaries against SHA-256 pins | [tools-verify.md](tools-verify.md) |
| `shit revert-proof` | print the plan for isolated revert-proof test verification | [revert-proof.md](revert-proof.md) |
| `shit merge-queue` | print the plan for sequential head-pinned pull request merge verification | [merge-queue.md](merge-queue.md) |
| `shit yardstick` | print measured counts and labeled estimates for the project | [yardstick.md](yardstick.md) |
| `shit assets` | list or copy the packaged role, pack, prompt and template files | [assets.md](assets.md) |

Settings for every command live in [config.md](config.md).

## Working with agents

| Task | Where to start |
|---|---|
| Give a worker a separate checkout | [`shit-worktree add AGENT BRANCH`](worktree.md) is a standalone command. It creates a new branch from `HEAD`. |
| Choose a model and check capacity | [`shit router --task-class implementer`](router.md) recommends a model. The host reserves worker capacity separately. [`shit pool-guard`](pool-guard.md) checks weekly pool usage. `shit router --advice` only suggests a lead model. |
| Check evidence for a long issue or PR body | [`shit text-guard`](text-guard.md#what-counts-as-a-turn) checks the current turn. A delegated prompt resets the worker's evidence. |
| Run unattended | [`SHIT_NON_INTERACTIVE=1`](approval.md#unattended-runs-and-prompt-deadlines) makes `shit approval acknowledge-no-key` refuse immediately. A separate [lease](#lease) can authorize specific broker requests. |
| Send a prompt to a configured provider | [`shit overflow`](overflow.md) reads stdin and requires an `api-overflow` lease for the issue. Only approved public or internal data can leave the broker. |
| Check review evidence before opening a PR | The [review gate](review-gate.md) checks Stage 2 framework coverage, including OWASP Agentic for applicable changes. The same guide covers the denial circuit breaker and approval broker. |
| Investigate a regression | Use [`shit eval`](observability.md) for benchmark snapshots and diffs. The [offline evaluation modules](eval-loop.md) cover trajectory scoring, guard replay, D6 tests, diff packing and handoff validation. |

## Typical order

1. `shit init` once per project.
2. `shit task create`, then `shit task move` as work starts.
3. `shit evidence add`, `shit report add`, then `shit task move ... review`.
4. A human runs `shit review add`, then `shit task move ... approved`.
5. `shit close`.
6. `shit privacy-scan` before you publish anything.

`tests/test_docs.py` also checks that no document names a `shit` command that is not routed.

## Lease

See [task-scoped leases](approval.md#task-scoped-leases) for examples and [broker configuration](config.md#lease-broker) for account separation. Use `shit lease list --json` for a JSON array. Each page returns at most 100 rows and fits in one 256 KiB frame. Use `shit lease list --json --offset 0 --limit 5` for a smaller page. Advance the offset by the number of rows returned until you receive an empty array, even if a page is shorter than requested. Each page is a fresh snapshot.

```text
shit lease serve --config /absolute/path/shit.toml
shit lease grant --scope SCOPE --issues OWNER/REPO#N[,OWNER/REPO#N] --ttl DURATION --budget-usd USD --max-calls N [--note TEXT]
shit lease list [--offset N] [--limit N]
shit lease authorize ID --scope SCOPE --issue OWNER/REPO#N --cost-microusd N
shit lease revoke ID
```

Every client command accepts `--config` and `--json`. Durations use whole seconds or the suffix `s`, `m`, `h` or `d`. Budgets accept up to six decimal places. Authorizations take integer millionths of a dollar.

## Doctor

Run `shit doctor` for read-only readiness checks, including Git credential helpers and environment overrides. Repeat `--hook-binary PATH` for each hook executable or select a wrapper policy. Run `shit doctor --hooks-e2e` separately to test the hook protocols with synthetic events. See [hook and Git preflight](doctor.md#hook-and-git-preflight) and [wrapper denial categories](failclosed.md#denial-categories).

## Dispatch

`shit dispatch [--limit N] [--max-seconds S] [--dry-run]` runs one pass. Limits default to the configured `dispatch.limit` and `dispatch.max_seconds`; accepted ranges are 1–1000 and 1–3600 respectively. A dry run reads the current queue without maintenance or claims, reporting predicted routing holds and exports up to the same item and time limits. Predictions are snapshots and may change before a real pass; provider capacity is not yet modeled. The provider policy is read once per pass from its settings snapshot. Routing uses the role and model from a readable valid brief. An invalid brief reports `brief-invalid`; an unconfirmed lease-ending operation reports `queue-unconfirmed`. A normal pass publishes each plan as `TASK.json` in the private export directory. An existing plan blocks publication; verify it was not run and archive it outside the directory before retrying.

The first line is `exported=N failed=N held=N held-for-capacity=N contended=N stopped-early=yes|no reason=CLASS untouched=N`; `none` means no stop reason. Each subsequent line is `TASK_ID OUTCOME REASON`, with `none` for a successful export. Task IDs are ASCII escaped; task titles and exception messages are never printed. A pass exits 3 if any entry failed; contended entries do not cause a nonzero exit. Dry runs print the same summary line, with `contended=0` because they never claim tasks.
For the optional external plan launcher, see [launcher.md](launcher.md). It is not installed with the package.

Ready tasks are processed by the sequence of their latest ready-making entry, ascending, with task ID as a tie-breaker. Retried and promoted tasks enter at their new sequence.

`shit report add` optionally runs a bounded dispatch pass when `[dispatch] on_report` is true. Use `--no-dispatch` to skip it. The report result is unchanged if dispatch fails.

All three entry points share `run_configured_pass`; see [queue entry points](queue.md#entry-points) for bounds and output.

Dispatch defaults are CLI and idle: 100 items and 60 seconds; report: 10 items and 5 seconds. `[dispatch] limit` and `max_seconds` override these defaults for every trigger; the ceilings of 1000 items and 3600 seconds still apply.

## Hardware-key diagnostic: needs the owner's key for the hands-on step

After independent review of the diagnostic interface, run `sh tools/approval-hands-on.sh` from the repository root with a compatible physical key attached. It creates and cleans up throwaway keys and prints a notice and one line of non-secret signature facts. The output is not physical-key evidence unless the key type starts with `sk-`. The script uses fixed system tool paths; automated tests substitute tools only in a temporary copy. This is a diagnostic, not an authorization decision; see the [stage 2 plan](design/hardware-key-gate-stage2-plan.md#needs-the-owners-physical-key).
