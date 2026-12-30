# Revert proof

`shit revert-proof` and `scripts/revert_proof_run.py` automate behavioral revert-proof verification (issue #433): they prove that targeted tests fail when production code changes are reverted while the test changes stay intact, catching tautological tests before review.

## Two parts, and why

1. **`shit revert-proof` (inside the package) is a pure plan builder.** It validates every git ref, target path, test target, glob, runner, and timeout, and prints one strict JSON plan (`revert-proof-plan`). It never starts a process, opens a socket, or reads the environment (`docs/hostile-fixtures.md`, H-29d).
2. **`scripts/revert_proof_run.py` (outside the package) is the isolated runner.** It accepts either `--plan PLAN.json` or direct CLI flags, executes hardened `git` and bounded test subprocesses inside a detached throwaway worktree, and emits a structured `--json` receipt (`revert-proof-receipt`) or human-readable summary.

## Usage

Plan and run:

```text
shit revert-proof --base origin/main --head HEAD --test tests/test_feature.py --runner unittest > plan.json
python3 scripts/revert_proof_run.py --plan plan.json --repo . --worktree-root /path/to/private-dir --json
```

Or invoke the runner directly:

```text
python3 scripts/revert_proof_run.py [--repo DIR] [--base REF] [--head REF] [--commit SHA]
    [--target PATH ...] --test TARGET [--test TARGET ...]
    [--runner pytest|unittest] [--skip-baseline] [--timeout SECONDS]
    [--test-glob GLOB ...] [--worktree-root DIR] [--git PATH] [--python PATH] [--json]
```

`--pytest` is accepted as an alias for `--test`.

## How it works

1. Verifies the `git` executable (root ownership, non-group/world-writable permissions, safe ancestors) and pins Python execution via `/proc/self/fd/<fd>` (by default pinning the already-running `/proc/self/exe` inode after regular-executable checks; with an explicit `--python PATH` enforcing ownership, non-group/world-writable permissions, and safe ancestors), audits repo-local git config fail-closed against execution hooks/filters/includes (`filter.*`, `diff.*.textconv`, `include.*`, `core.hooksPath`, etc.), and resolves `--head` (default `HEAD`) and either the merge-base with `--base` (default `origin/main`) or the parent of `--commit` with untrusted repository hooks, filters, attributes, external diffs, and monitors disabled.
2. Classifies changed files in the selected diff range:
   - With `--target PATH` (repeatable): verifies each target changed in range and is not a test path, then reverts only those files.
   - Without `--target`: automatically selects all changed non-test files while keeping test files (`tests/`, `test/`, `__tests__/`, `conftest.py`, `test_*`, `test-*`, `*_test.py`, `*.test.*`, `*.spec.*`, `*_test.go`, `*_test.sh`, `*.bats`, plus any `--test-glob` patterns) intact. Refuses if zero production files changed.
3. Creates a detached throwaway git worktree and private mode-`0700` synthetic `HOME` and XDG directories under `--worktree-root` (default `~/.local/share/shit-dev/revert-proof`), strictly outside the target repository and verified component-by-component without following symlinks. The caller's checkout is never mutated.
4. Runs a **baseline** test pass at `--head` (unless `--skip-baseline` is set) with an allowlisted child environment (zero ambient tokens or credentials) and `PYTHONPATH` pinned to the throwaway worktree so editable installs cannot shadow reverted source files. If the baseline fails, execution stops with exit `11` (`baseline-failed`).
5. Reverts only the selected production files inside the throwaway worktree and confirms `git diff --quiet <head_sha>` reports a non-empty difference.
6. Runs the exact same test command without the production fix:
   - Exit `0`: tests still passed without the fix -> `failed` (`still-passed`, exit `1`).
   - Exit `1`: valid test failure -> `verified` (exit `0`).
   - Pytest exit `2` (collection/import error): accepted only when the baseline passed green and output shows a real collection/import failure without `KeyboardInterrupt`.
   - Pytest exits `3`, `4`, `5` (internal error, usage error, no tests collected) and timeouts never count as a valid proof.
7. Unconditionally removes and prunes the throwaway worktree and synthetic `HOME` in a `finally` block. If cleanup fails, the runner exits `14` (`cleanup-failed`) so leaks are never silent.

## Exit codes

| Exit | Result / reason | Meaning |
|---:|---|---|
| 0 | `verified` | Baseline passed (or skipped), reverted run failed validly, and throwaway worktree cleaned up |
| 1 | `still-passed` | Tests still passed after reverting production code (tautological test caught) |
| 2 | usage / config / git | Invalid flags, bad ref or path, unsafe worktree root, or no production files changed |
| 3 | rejected | Tampered or invalid plan file |
| 5 | confinement | Plan file violated path confinement |
| 7 | input limit | Plan file exceeded size or nesting limit |
| 9 | precondition | Plan file was not found |
| 11 | `baseline-failed` | Baseline tests failed even with the fix intact |
| 12 | `timeout` | Baseline or reverted test run exceeded `--timeout` |
| 13 | `revert-error` | Revert failed, produced an empty diff, or reverted run ended with an invalid exit code (for example pytest 3, 4, or 5) |
| 14 | `cleanup-failed` | Throwaway worktree or synthetic home could not be removed cleanly |

## CIA triad summary

- **Confidentiality:** Runs tests with a minimal allowlisted environment (zero ambient tokens) and a private mode-`0700` synthetic `HOME`/XDG tree inside a verified mode-`0700` worktree root.
- **Integrity:** Mechanically proves tests fail without the production fix, pins `PYTHONPATH` to the throwaway worktree, rejects vacuous exit codes (`3`, `4`, `5`), and runs all git commands with hooks and filters disabled.
- **Availability:** Never mutates the caller's checkout, enforces `--timeout` with process-group cleanup (`scripts/_process_group.py`), and removes throwaway worktrees on every exit path.
