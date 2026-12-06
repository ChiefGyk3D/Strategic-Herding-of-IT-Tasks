# Records: evidence, report, review, decision

Four record kinds attach to a task. Each command has `add` and `show`:

```text
shit evidence add TASK ID --actor ACTOR --path PATH --description TEXT
shit report   add TASK ID --actor ACTOR --outcome {informational,success,blocked,failed} --summary TEXT [--evidence ID ...]
shit review   add TASK ID --actor ACTOR --report REPORT_ID --verdict {pass,changes,fail} --summary TEXT [--reviewer-tool NAME]
shit decision add TASK ID --actor ACTOR --status {proposed,accepted,rejected,superseded} --question TEXT --choice TEXT --rationale TEXT [--supersedes ID]
shit KIND show ID
```

`TASK` is an existing task and `ID` a new lowercase slug. A record for a task that does not exist exits 9. The field names are in [schemas.md](schemas.md). The examples below continue from the task in [task.md](task.md).

## Evidence

Points at a file inside the project and stores its SHA-256 and size, so a later change to the file is visible.

```text
$ shit evidence add t-1 e-1 --actor wrapper --path evidence.txt --description "test run output"
{
  "schema": "evidence",
  "schema_version": 1,
  "id": "e-1",
  "task_id": "t-1",
  "created_at": "2026-11-30T05:12:42Z",
  "actor": "wrapper",
  "description": "test run output",
  "path": "evidence.txt",
  "sha256": "0e11e3bcd1c0973d3f0f80240d6f56e1a85c4fad7b669f4f7109352e66f9af85",
  "size": 22
}
```

## Report

What was done and how it ended. `--evidence` may repeat. Optional `--model`, `--log-reference` and the `--gated-*` flags are described in [routing.md](routing.md).

```text
$ shit report add t-1 r-1 --actor wrapper --outcome success --summary "Login form built, tests pass" --evidence e-1
{
  "schema": "report",
  "schema_version": 1,
  "id": "r-1",
  "task_id": "t-1",
  "created_at": "2026-11-30T05:12:42Z",
  "actor": "wrapper",
  "outcome": "success",
  "summary": "Login form built, tests pass",
  "evidence_ids": [
    "e-1"
  ]
}
```

## Review

A reviewer's verdict on one report. Optionally supply `--reviewer-tool NAME` (up to 500 characters) and the report author with `--model NAME`. The add and show output derives `SELF-REVIEW` when both names match after trimming and case folding; a missing name yields an `UNKNOWN` note. `shit check` notes each task with a matching review without changing its exit code. The stored review contains the reviewer name, not the derived note; the audit event remains unchanged. `shit close` needs the latest review to be a `pass` recorded by a human on a successful report (see [close.md](close.md)).

```text
$ shit review add t-1 v-1 --actor human --report r-1 --verdict pass --summary "Looks right"
{
  "schema": "review",
  "schema_version": 1,
  "id": "v-1",
  "task_id": "t-1",
  "created_at": "2026-11-30T05:12:42Z",
  "actor": "human",
  "report_id": "r-1",
  "verdict": "pass",
  "summary": "Looks right",
  "review_note": "UNKNOWN: author or reviewer tool is unknown"
}
```

## Decision

A question, the choice made and why. Use `--supersedes` with the ID of an earlier decision to replace it.

```text
$ shit decision add t-1 d-1 --actor human --status accepted --question "Use a session cookie?" --choice "Yes" --rationale "Simplest option that meets the need"
{
  "schema": "decision",
  "schema_version": 1,
  "id": "d-1",
  "task_id": "t-1",
  "created_at": "2026-11-30T05:12:42Z",
  "actor": "human",
  "status": "accepted",
  "question": "Use a session cookie?",
  "choice": "Yes",
  "rationale": "Simplest option that meets the need"
}
```

## Show

`shit report show r-1`, `shit review show v-1`, `shit decision show d-1` and `shit evidence show e-1` print the stored record, exit 0, or exit 9 when the ID is unknown.
