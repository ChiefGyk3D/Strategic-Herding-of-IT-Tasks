# Merge queue

`shit merge-queue` and `scripts/merge_queue_run.py` provide a sequential, approval-preserving multi-PR rebase and verification queue (issue #433). Every repository policy, required check, code host, and review-gate setting is configurable.

## Two parts, and why

1. **`shit merge-queue` (inside the package) is a pure plan builder.** It validates repository slugs, PR numbers, configuration, and the non-auto-merge guard, and prints one strict JSON plan (`merge-queue-plan`). It never starts a process, opens a socket, or reads the environment (`docs/hostile-fixtures.md`, H-29d).
2. **`scripts/merge_queue_run.py` (outside the package) is the isolated runner.** It executes the sequential five-gate verification against GitHub via `gh` with isolated mode-`0700` runtime directories, host-scoped tokens, proxy/CA refusal unless opted in, and process-group timeouts.

## Usage

Plan and run:

```text
shit merge-queue --repo OWNER/NAME 101 102 --update-behind --wait 300 > mq-plan.json
python3 scripts/merge_queue_run.py --plan mq-plan.json --json
```

Or invoke the runner directly:

```text
python3 scripts/merge_queue_run.py --repo OWNER/NAME [PR [PR ...]] [--discover] [--limit N]
    [--update-behind] [--wait SECONDS] [--gate NAME ...] [--gate-app-id ID]
    [--method squash|merge|rebase] [--stage production|development]
    [--data-class public|internal|private|sensitive] [--merge-dev] [--delete-branch]
    [--require-review-gate] [--receipts-dir DIR] [--ledger FILE] [--config PATH]
    [--dry-run] [--gh PATH] [--gh-config-dir PATH] [--allow-env NAME ...] [--json]
```

Optional TOML configuration (`--config PATH` below cwd) supports `[tracker]` (`host`, `repository`) and `[merge_queue]` (`repo`, `host`, `stage`, `data_class`, `gate` or `required_checks`, `gate_app_id`, `merge_method`, `docs_globs`, `review_class`, `required_review_classes`, `review_max_age_s`, `require_review_gate`).

## Never auto-merges public or production repositories

By default (and always with `--dry-run`), `scripts/merge_queue_run.py` never merges any pull request. Once all configured gates pass on the active head PR (skipping earlier PRs in the queue that are already merged), it stops and outputs the exact head-pinned human merge command:

```text
gh pr merge <PR> -R <OWNER/NAME> --squash --match-head-commit <40-char-sha>
```

Neither `shit merge-queue` nor `scripts/merge_queue_run.py` ever accepts or passes `--admin` or `--auto`.

The `--merge-dev` flag is opt-in and merges sequentially **only** when every condition holds:

1. `--dry-run` is not set.
2. Configured `stage` is `development` (default is `production`, which refuses with exit `10`).
3. Configured `data_class` is not `public` (default is `public`, which refuses with exit `32`).
4. GitHub's live pull request API reports `base.repo.private == true`.
5. A fresh pre-merge GitHub API re-read immediately before `gh pr merge` re-verifies repository privacy, PR state (`open`, non-draft, same-repo head, non-conflicting, exact pinned 40-char head SHA, unchanged base branch and base SHA), required CI checks, `clean` mergeability, and `0` unresolved review threads.
6. When review-gate verification is enabled (`--require-review-gate` or `--receipts-dir` + `--ledger`), a verified `shit.review_gate` receipt bound to `(commit_sha, tree_sha, base_ref, base_sha)` is required. Docs-only clearance is disabled for `--merge-dev`.
7. After a single head-pinned `gh pr merge --match-head-commit <40-char-sha>` call (never retried on ambiguous outcome), post-merge read-back confirms `merged == true` at the exact pinned head before advancing to the next PR.

## The five gates on each head PR

1. **Pull request state:** open, targets the repository's default branch, same-repo head (non-fork), non-draft, and non-conflicting (`mergeable` not `false`, `mergeable_state != "dirty"`).
2. **Branch freshness:** if `mergeable_state == "behind"`, refuses with exit `18` unless `--update-behind` is set (and `--dry-run` is not set). With `--update-behind`, runs non-force `gh pr update-branch` at most once per PR and polls boundedly for the new 40-char head SHA.
3. **Required CI checks and mergeability:** waits boundedly (`--wait`, 0 to 3600 seconds, hard deadline `--wait + 60s`, 15-second interval) until every configured check in `--gate` / `--required-check` (default `CI green`, app-pinned when `--gate-app-id` is set) concludes `success` on the exact 40-char head SHA and GitHub reports `mergeable == true` and `mergeable_state == "clean"`.
4. **Unresolved review threads:** paginated GraphQL check (up to 20 pages of 50 threads; fails closed on pagination overflow or duplicate thread IDs). Counts all unresolved threads including outdated ones; any unresolved thread refuses with exit `17`.
5. **Review gate (optional/configurable):** when `--receipts-dir` and `--ledger` are provided (or `--require-review-gate` is set), verifies a `shit.review_gate` receipt bound to `(head_sha, tree_sha, base_ref, base_sha)` against the JSONL ledger. In read-only human handoff mode (never `--merge-dev`), strictly verified `100644` documentation-only diffs clear without a receipt.

## Exit codes

| Exit | Reason | Meaning |
|---:|---|---|
| 0 | `ready` / `completed` | Head PR passed all gates (handoff printed) or `--merge-dev` queue completed |
| 2 | `usage` | Invalid flags, bad `--repo`, missing PR list / `--discover`, or `--admin`/`--auto` |
| 3 | `rejected` | Tampered plan, invalid TOML config, or risky proxy/CA env var without `--allow-env` |
| 5 | `confinement` | Plan, config, `--gh`, or `--gh-config-dir` path violated confinement |
| 10 | `production` | `--merge-dev` refused because repository stage is `production` |
| 11 | `pr-closed` | Pull request is closed without merge |
| 12 | `fork-head` | Pull request head is in a fork or deleted repository |
| 13 | `draft` | Pull request is a draft |
| 14 | `base-branch` | Pull request base branch is not the default branch (or changed before merge) |
| 15 | `conflicting` | Pull request has merge conflicts (`dirty`) |
| 16 | `head-moved` | Head SHA moved during evaluation or before merge |
| 17 | `threads` | One or more unresolved review threads remain |
| 18 | `behind` | Branch is behind its base branch |
| 19 | `gate-failed` | A required CI check concluded unsuccessfully |
| 20 | `gate-missing` | A required CI check was not reported for the pinned head SHA |
| 21 | `pending` | Checks, mergeability, or branch update remained pending past `--wait` |
| 22 | `blocked` / `unstable` / `merge-state` | GitHub mergeability state is not `clean` |
| 23 | `deadline` | Wall-clock evaluation deadline expired |
| 24 | `policy-override` | Prohibited option combination (such as `--merge-dev` with `--dry-run`) |
| 25 | `cannot-tell` | Malformed, truncated, or unreadable forge response |
| 31 | `review-gate` | Missing, mismatched, or invalid review-gate receipt |
| 32 | `public-repo` | `--merge-dev` refused because repository is public (`data_class=public` or GitHub `private=false`) |
| 33 | `update-failed` | `gh pr update-branch` exited non-zero |
| 34 | `empty-queue` | `--discover` found zero open non-draft PRs targeting the default branch |
| 35 | `merge-unverified` | `gh pr merge` failed or post-merge read-back did not confirm merge at pinned head |

## CIA triad summary

- **Confidentiality:** Isolates `gh` in a private mode-`0700` runtime directory, scopes tokens strictly to the trusted host, refuses proxy/CA variables unless opted in with `--allow-env`, and never prints tokens or raw `gh` error output.
- **Integrity:** Pins every check and merge command to an exact 40-char head SHA, re-reads live PR state before `--merge-dev`, verifies `100644` blob modes for docs-only handoff clearance, refuses `--admin`/`--auto`, and never auto-merges public or production repositories.
- **Availability:** Automates sequential behind-branch updates and bounded polling across multi-PR queues with process-group cleanup (`scripts/_process_group.py`).
