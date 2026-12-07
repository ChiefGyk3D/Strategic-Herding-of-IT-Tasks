# Command reference

`shit --help` prints this list. Every command is routed in `shit/cli.py`; `tests/test_docs.py` fails when a route has no row here. Exit codes are in [exit-codes.md](exit-codes.md). Run `shit COMMAND --help` for the exact arguments of one command, and see the [FAQ](faq.md) for common questions.

| Command | What it does | Page |
|---|---|---|
| `shit run` | export a task plan through an adapter | [run.md](run.md) |
| `shit doctor` | check local project readiness | [doctor.md](doctor.md) |
| `shit queue` | inspect the queue, hold tasks or retry failed tasks | [queue.md](queue.md) |
| `shit queue status` | show queue state and failure counts | [queue.md](queue.md) |
| `shit queue graph` | show task dependencies | [queue.md](queue.md) |
| `shit queue list` | list tasks, optionally filtered by state | [queue.md](queue.md) |
| `shit queue hold` | place a task on owner hold | [queue.md](queue.md) |
| `shit queue retry` | retry a failed task | [queue.md](queue.md) |
| `shit approval` | record or inspect the approval tier | [approval.md](approval.md) |
| `shit store` | migrate a verified store | [store.md](store.md) |
| `shit init` | create the .shit store or manage the privacy hook | [init.md](init.md) |
| `shit attach` | record a work attachment | [attach.md](attach.md) |
| `shit init` | create the .shit store | [init.md](init.md) |
| `shit task` | create, show or move a task | [task.md](task.md) |
| `shit evidence` | add or show an evidence record | [records.md](records.md) |
| `shit report` | add or show a report record | [records.md](records.md) |
| `shit review` | add or show a review record | [records.md](records.md) |
| `shit decision` | add or show a decision record | [records.md](records.md) |
| `shit close` | close an approved task | [close.md](close.md) |
| `shit check` | verify the records in .shit/ are complete and valid | [audit-export.md](audit-export.md) |
| `shit audit` | export and verify the hash-chained audit record | [audit-export.md](audit-export.md) |
| `shit ready` | print the ready task ids | [idle-policy.md](idle-policy.md) |
| `shit pace-guard` | advise on dispatch pace | [pace-guard.md](pace-guard.md) |
| `shit quota` | read weekly quota pace | [quota.md](quota.md) |
| `shit idle` | the idle policy (idle check) | [idle-policy.md](idle-policy.md) |
| `shit privacy-scan` | scan the working tree for secrets and private terms | [privacy-scan.md](privacy-scan.md) |
| `shit prune` | preview the project store, or save and delete it | [prune.md](prune.md) |
| `shit threads` | print the request plan for pull request review threads | [threads.md](threads.md) |
| `shit yardstick` | print measured counts and labeled estimates for the project | [yardstick.md](yardstick.md) |
| `shit assets` | list or copy the packaged role, pack, prompt and template files | [assets.md](assets.md) |

Settings for every command live in [config.md](config.md).

## Typical order

1. `shit init` once per project.
2. `shit task create`, then `shit task move` as work starts.
3. `shit evidence add`, `shit report add`, then `shit task move ... review`.
4. A human runs `shit review add`, then `shit task move ... approved`.
5. `shit close`.
6. `shit privacy-scan` before you publish anything.

`tests/test_docs.py` also checks that no document names a `shit` command that is not routed.

## Doctor

Run `shit doctor` for read-only readiness checks; see [doctor](doctor.md).

For the optional external plan launcher, see [launcher.md](launcher.md). It is not installed with the package.
