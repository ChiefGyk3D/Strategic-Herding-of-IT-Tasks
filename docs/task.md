# shit task

```text
shit task create ID --title TITLE --summary SUMMARY --owner {human,wrapper,model} --actor {human,wrapper,model}
shit task show ID
shit task move ID STATE --reason REASON --actor ACTOR [--blocked-reason TEXT --blocking-item TEXT]
```

A task is the unit of work. The ID is a lowercase slug such as `t-1`. `--actor` is who is performing the action, `--owner` who owns the task. States and the legal moves between them are in [lifecycle.md](lifecycle.md): `open`, `running`, `review`, `approved`, `closed`, `blocked`, `failed`.

## Create and show

```text
$ shit task create t-1 --title "Add login page" --summary "Build the login form" --owner human --actor human
{
  "schema": "task",
  "schema_version": 1,
  "id": "t-1",
  "title": "Add login page",
  "summary": "Build the login form",
  "state": "open",
  "owner": "human",
  "created_at": "2026-11-30T05:12:37Z",
  "updated_at": "2026-11-30T05:12:37Z",
  "history": []
}
[exit 0]
```

`shit task show t-1` prints the same record. An unknown ID exits 9 (`precondition missing`). Creating an ID that already exists exits 2.

## Move

```text
$ shit task move t-1 running --reason "starting work" --actor wrapper
```

The result is the task with a new `history` entry:

```text
  "state": "running",
  "history": [
    {
      "from": "open",
      "to": "running",
      "actor": "wrapper",
      "at": "2026-11-30T05:12:37Z",
      "reason": "starting work"
    }
  ]
```

The rules are enforced, not advisory. Only `--actor human` may enter `approved`, only `--actor wrapper` enters `running`, and entering `blocked` needs both `--blocked-reason` and `--blocking-item`:

```text
$ shit task move t-1 open --reason x --actor human
shit: illegal lifecycle transition
[exit 4]
```

An illegal move changes nothing. `shit close` is the move from `approved` to `closed`; see [close.md](close.md).
