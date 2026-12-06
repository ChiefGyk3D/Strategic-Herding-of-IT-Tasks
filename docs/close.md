# shit close

```text
shit close TASK --reason REASON --actor {human,wrapper,model}
```

Moves an `approved` task to `closed`, the terminal state. Nothing leaves `closed`, so close only when the work is done. A task that is not yet approved cannot be closed:

```text
$ shit close t-1 --reason done --actor human
shit: illegal lifecycle transition
[exit 4]
```

After a human approves it (`shit task move t-1 approved --reason "review v-1 passed" --actor human`), the close works and the history ends with the closing entry:

```text
$ shit close t-1 --reason "work approved and merged" --actor human
  "state": "closed",
  ...
    {
      "from": "approved",
      "to": "closed",
      "actor": "human",
      "at": "2026-11-30T05:12:43Z",
      "reason": "work approved and merged"
    }
[exit 0]
```

Closing again exits 4.

## What close checks

Besides the `approved` state, `shit close` checks the records of the task:

- at least one report with outcome `success` exists;
- the latest review is a `pass` recorded with `--actor human`, and it reviews a successful report;
- every evidence file named by that report still exists and still has the recorded SHA-256 and size;
- when the task brief assigns a cleanup duty, the task report contains a `# Cleanup` section describing what was cleaned;
- the latest effective [decision](records.md) is `accepted` and was recorded with `--actor human`. A decision is effective when no later decision names it in `--supersedes` and its status is `accepted` or `rejected`; `proposed` decisions are ignored.

Missing records exit 9 (`precondition missing`). Evidence that changed after it was recorded exits 3 (`record rejected`). No effective decision, a latest one that is `rejected`, or one not recorded by a human exits 10 (`human approval required`). The decision is checked last, after the report, review and evidence checks. The full transition table is in [lifecycle.md](lifecycle.md).

A missing or empty cleanup section, or one saying nothing was cleaned, exits 9 with a cleanup message and leaves the task unchanged. A brief may use `cleanup_duty: none` when no cleanup is required; such a task keeps the previous close checks.
