# Run a sample task

This exercise needs Python 3.11 or later, Git, and a SHIT checkout. It runs locally without an AI tool or network. From the checkout root, copy the fixture to a disposable directory and make the package available there:

```sh
export SHIT_CHECKOUT="$PWD"
mkdir -p .sample-work
cp -R examples/sample-task .sample-work/project
cd .sample-work/project
export PYTHONPATH="$SHIT_CHECKOUT"
```

## Human-only path

A person runs every command below, makes the change, inspects both files and the test output, and decides whether to accept it. The CLI requires the `wrapper` actor for the two lifecycle transitions; setting the label does not start a subprocess or verify who ran the command. The Python command makes the same edit a person could make in an editor. Before recording the review, inspect `greeting.py`, `test_greeting.py`, and `test-output.txt` yourself.

This is real output from a local run. Timestamps and the test duration will differ. The sample writes the brief, review header, and cleanup report by hand. The issue is a fictional example, and the hashes in the header are synthetic because this disposable repository has no commits. `check` exits 0. The privacy scan is silent on success.

Because the brief assigns cleanup, close requires a `## Cleanup` section in the report describing the cleanup and retained work.

```text
$ git init -q
[exit 0]

$ python3 -m shit init
{
  "initialized": true
}
[exit 0]

$ python3 -m shit task create rename --title "Rename greeting" --summary "Rename greet in both files" --owner human --actor human
{
  "schema": "task",
  "schema_version": 1,
  "id": "rename",
  "title": "Rename greeting",
  "summary": "Rename greet in both files",
  "state": "open",
  "owner": "human",
  "created_at": "2026-12-02T22:45:34Z",
  "updated_at": "2026-12-02T22:45:34Z",
  "history": []
}
[exit 0]

$ python3 -m shit task move rename running --reason "starting work" --actor wrapper
{
  "schema": "task",
  "schema_version": 1,
  "id": "rename",
  "title": "Rename greeting",
  "summary": "Rename greet in both files",
  "state": "running",
  "owner": "human",
  "created_at": "2026-12-02T22:45:34Z",
  "updated_at": "2026-12-02T22:45:34Z",
  "history": [
    {
      "from": "open",
      "to": "running",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:34Z",
      "reason": "starting work"
    }
  ]
}
[exit 0]

$ mkdir -p .shit/briefs
[exit 0]

$ cat > .shit/briefs/rename.md <<'EOF'
issue: example/sample#1
role: human
packs: none
objective: Rename the greeting function.
scope: Both Python files in the sample.
acceptance: The unit test passes.
data_class: Sample data.
cleanup_duty: Remove temporary work and report retained files.
evidence: Unit test output.
review_destination: Human reviewer.
EOF
[exit 0]

$ python3 -c "from pathlib import Path; [p.write_text(p.read_text().replace('greet(', 'make_greeting(').replace('import greet', 'import make_greeting')) for p in (Path('greeting.py'), Path('test_greeting.py'))]"
[exit 0]

$ python3 -m unittest > test-output.txt 2>&1
[exit 0]

$ cat test-output.txt
.
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
[exit 0]

$ python3 -m shit evidence add rename test-run --path test-output.txt --description "Unit test output" --actor human
{
  "schema": "evidence",
  "schema_version": 1,
  "id": "test-run",
  "task_id": "rename",
  "created_at": "2026-12-02T22:45:35Z",
  "actor": "human",
  "description": "Unit test output",
  "path": "test-output.txt",
  "sha256": "fb184ea57734512b1f088f9181209901b9cd46df3eb7eaa2500ea9e48dde20b5",
  "size": 98
}
[exit 0]

$ python3 -m shit report add rename result --outcome success --summary "Renamed function and test passed" --evidence test-run --actor human
{
  "schema": "report",
  "schema_version": 1,
  "id": "result",
  "task_id": "rename",
  "created_at": "2026-12-02T22:45:35Z",
  "actor": "human",
  "outcome": "success",
  "summary": "Renamed function and test passed",
  "evidence_ids": [
    "test-run"
  ]
}
[exit 0]

$ mkdir -p .shit/cleanup
[exit 0]

$ cat > .shit/reports/rename.md <<'EOF'
ROLE: human  MODEL: n/a - human work
HEAD: 0000000  BASE: 0000000
GATE: python3 -m unittest  exit=0
OTHER GATES: none
PACKS LOADED: none
TREE: n-a - disposable uncommitted sample
NOT VERIFIED: External CI was not run.
LOCAL-LLM: n/a - human work

## Cleanup
Cleaned up the work area: no temporary work files needed removal before review; kept the sample project and test output for review.
EOF
[exit 0]

$ cat > .shit/cleanup/rename.md <<'EOF'
removed: No temporary files removed before review.
kept: Sample project and test output for review.
EOF
[exit 0]

$ python3 -m shit task move rename review --reason "work ready for review" --actor wrapper
{
  "schema": "task",
  "schema_version": 1,
  "id": "rename",
  "title": "Rename greeting",
  "summary": "Rename greet in both files",
  "state": "review",
  "owner": "human",
  "created_at": "2026-12-02T22:45:34Z",
  "updated_at": "2026-12-02T22:45:35Z",
  "history": [
    {
      "from": "open",
      "to": "running",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:34Z",
      "reason": "starting work"
    },
    {
      "from": "running",
      "to": "review",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:35Z",
      "reason": "work ready for review"
    }
  ]
}
[exit 0]

$ python3 -m shit review add rename review-1 --report result --verdict pass --summary "Human inspected both files and test output" --actor human
{
  "schema": "review",
  "schema_version": 1,
  "id": "review-1",
  "task_id": "rename",
  "created_at": "2026-12-02T22:45:35Z",
  "actor": "human",
  "report_id": "result",
  "verdict": "pass",
  "summary": "Human inspected both files and test output",
  "review_note": "UNKNOWN: author or reviewer tool is unknown"
}
[exit 0]

$ python3 -m shit decision add rename decision-1 --status accepted --question "Accept rename?" --choice "Yes" --rationale "Behavior is unchanged" --actor human
{
  "schema": "decision",
  "schema_version": 1,
  "id": "decision-1",
  "task_id": "rename",
  "created_at": "2026-12-02T22:45:35Z",
  "actor": "human",
  "status": "accepted",
  "question": "Accept rename?",
  "choice": "Yes",
  "rationale": "Behavior is unchanged"
}
[exit 0]

$ python3 -m shit task move rename approved --reason "human review passed" --actor human
{
  "schema": "task",
  "schema_version": 1,
  "id": "rename",
  "title": "Rename greeting",
  "summary": "Rename greet in both files",
  "state": "approved",
  "owner": "human",
  "created_at": "2026-12-02T22:45:34Z",
  "updated_at": "2026-12-02T22:45:35Z",
  "history": [
    {
      "from": "open",
      "to": "running",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:34Z",
      "reason": "starting work"
    },
    {
      "from": "running",
      "to": "review",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:35Z",
      "reason": "work ready for review"
    },
    {
      "from": "review",
      "to": "approved",
      "actor": "human",
      "at": "2026-12-02T22:45:35Z",
      "reason": "human review passed"
    }
  ]
}
[exit 0]

$ python3 -m shit close rename --reason "accepted and complete" --actor human
{
  "schema": "task",
  "schema_version": 1,
  "id": "rename",
  "title": "Rename greeting",
  "summary": "Rename greet in both files",
  "state": "closed",
  "owner": "human",
  "created_at": "2026-12-02T22:45:34Z",
  "updated_at": "2026-12-02T22:45:35Z",
  "history": [
    {
      "from": "open",
      "to": "running",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:34Z",
      "reason": "starting work"
    },
    {
      "from": "running",
      "to": "review",
      "actor": "wrapper",
      "at": "2026-12-02T22:45:35Z",
      "reason": "work ready for review"
    },
    {
      "from": "review",
      "to": "approved",
      "actor": "human",
      "at": "2026-12-02T22:45:35Z",
      "reason": "human review passed"
    },
    {
      "from": "approved",
      "to": "closed",
      "actor": "human",
      "at": "2026-12-02T22:45:35Z",
      "reason": "accepted and complete"
    }
  ]
}
[exit 0]

$ python3 -m shit check
store: queue 0 tasks
store: pending 0, leases 0 live, 0 past expiry
store: snapshot events 9, queue 0
store: audit export verified (events 9, queue 0)
approval-tier: unset
check: ok (1 task)
[exit 0]

$ python3 -m shit privacy-scan
[exit 0]
```

## AI-assisted variant

Use a separate fresh copy and the same lifecycle commands. After moving to `running`, give an assistant the fixture README and ask it to rename the function in both files and run the test. Inspect its changes and run the test yourself, then record evidence, report, human review, decision, approval and close as above. Do not paste secrets into the assistant or record fields.

Providing the author tool with `--model` on the report and the reviewer tool with `--reviewer-tool` on the review replaces `UNKNOWN` with no note when they differ or **SELF-REVIEW** when they match. With only one AI tool, ask for a fresh-session review; it does not replace the human review required by `close`.

## Cleanup

From the sample project, return to the checkout and remove only the disposable copy:

```sh
cd "$SHIT_CHECKOUT"
rm -rf .sample-work
```

This deletes the sample store and evidence. Keep them elsewhere first if you need the exercise records.
