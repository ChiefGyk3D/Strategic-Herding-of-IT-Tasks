# Pre-PR review gate

Run the gate from the repository whose current branch will become the PR. Use a trusted installation outside the checkout under review. This optional local check needs Python 3.13 or later and a trusted system Git at `/usr/bin/git`. It never starts a review or contacts a remote.

## Single-user quickstart

Run the launcher, recorder and verifier as the same user. Leave `SHIT_REVIEW_GATE_BROKER` unset, omit `--broker` and generate the hook with `broker=False`. This setup trusts the local user to maintain the evidence.

Configure the review launcher to append a UTF-8 JSON object per line to a protected ledger. Each run needs one unique `finished` row. The following example shows the field types. Replace the sample values with the actual review results. The timestamp is Unix time in seconds at completion.

```json
{
  "event": "finished",
  "exit": 0,
  "run_id": "review-42",
  "commit_sha": "cccccccccccccccccccccccccccccccccccccccc",
  "tree_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "base_ref": "main",
  "base_sha": "dddddddddddddddddddddddddddddddddddddddd",
  "review_class": "security",
  "stop_rule": "S1",
  "open_critical": 0,
  "open_high": 0,
  "covered_classes": ["security"],
  "artifact_path": "/absolute/path/to/review-output",
  "artifact_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "timestamp": 1800000000
}
```

Record the reviewed commit ID and its tree ID, the literal base branch and its resolved commit ID. Use 40 or 64 lowercase hex digits for each Git object ID. Compute the SHA-256 of the exact output bytes. The launcher must report S1 or S2, zero open Critical and High findings and all required coverage. Keep the ledger and output outside the checkout in trusted directories. Files must be regular, singly linked, owned by the effective user or root and never group or world writable. Use mode 0600. Rotate the ledger before 4 MiB and retain active runs. Each output is limited to 4 MiB.

Set `GATE` to the absolute path of `scripts/review_gate_run.py` and `STATE` to a private directory. After review, run the following in Bash.

```bash
policy=(--base main --ledger "$STATE/runs.jsonl" --receipts-dir "$STATE/receipts")
"$GATE" --record --run-id review-42 "${policy[@]}"
"$GATE" --verify "${policy[@]}"
```

Recording checks the run against HEAD, validates Stage 2 multi-framework coverage (including `OWASP_AGENTIC` `ASI01`-`ASI10` for agent, hook, MCP, and orchestration diffs), then atomically writes a mode 0600 receipt named by commit, tree, resolved base commit and the SHA-256 of the base name. The receipt binds `"required_frameworks"` whenever diff-based or explicit framework enforcement is active, plus `"schema": 1`. Its limit is 256 KiB. Re-recording preserves the original review time. Verification returns 0 on success and 2 on failure. If it fails, check the local base ref, file permissions, coverage, `FRAMEWORKS_COVERED:` evidence, and run ID. Review the new tree again after changes.

Use `--prompt` to compute the required frameworks and review prompt block for the current diff as JSON:

```bash
"$GATE" --prompt --base main
```

Use the same options for all modes. Set `--review-class` to change the default security class. Repeat `--require CLASS` to replace the default coverage requirement (the review class). Set `--max-age SECONDS` to change the 86400 second lifetime. The allowed future skew is 60 seconds. Use `--enable-framework`, `--extra-framework-rule`, `--require-framework`, and `--approve-waiver` to customize multi-framework policy (see [multi-framework-review.md](multi-framework-review.md)).

Only regular 100644 Markdown under `docs/` and top-level README.md or CHANGELOG.md qualify for the exemption. Repeat `--docs GLOB` to narrow that set. Both sides of changes count, including deletions and mode changes. Empty diffs require evidence. The comparison uses the merge base of the local base and HEAD. Keep local refs current.

## Broker deployment

`render_hook_config(..., broker=True)` is the default. It adds `--broker` for read-only verification. Setting `SHIT_REVIEW_GATE_BROKER=1` also enforces broker mode, even with `broker=False`. Both reject `--record`.

A dedicated broker user, distinct from the agent UID, must own the ledger and receipts directory and write the receipts. The current verifier requires that broker to be root (UID 0). The ledger, review output, receipts and every ancestor directory must be root-owned and protected from group and other writes. Have the broker publish evidence from a trusted review process and give the verifier only the read and directory traversal access it needs. A non-root verifier cannot read root-owned mode 0600 receipts without a separate access grant. Keep the agent unprivileged.

## Base policy

The hook rejects explicit PR or MR targets that differ from `--base` (default `main` when `refs/remotes/origin/HEAD` points to `main` or no `origin` remote exists; otherwise `--base` must be set explicitly) before checking evidence or documentation exemptions whenever broker mode, `--base-sha` or `--strict-base` is active. Broker mode requires a trusted `--base-sha` for the documentation exemption. An unpinned local hook without `--strict-base` checks the explicitly requested branch when present.

## Hook integration

Generate a snippet with `shit.review_gate.render_hook_config`. Use absolute paths and merge the result with existing chains. The [fail-closed wrapper](failclosed.md) has built-in Antigravity and Codex profiles. For Claude, supply a protected wrapper config such as this TOML file.

```toml
schema_version = 1
[clients.claude]
deny_exit = 0
deny_format = "claude_json"
allow_format = "passthrough"
timeout_ceiling = 60
```

```python
from pathlib import Path
from shit.review_gate import render_hook_config

state = Path("/absolute/path/to/state")
snippet = render_hook_config(
    "claude",
    scripts_dir=Path("/absolute/path/to/scripts"),
    ledger=state / "runs.jsonl",
    receipts_dir=state / "receipts",
    wrapper_config=state / "wrapper.toml",
    base="main",
    broker=False,
    extra_args=["--strict-base", "--require", "security"],
)
```

For `antigravity` or `codex`, omit `wrapper_config`. Optional `session_start` and `stop` arguments take sequences of guard argument lists. Empty chains install no guards. Each command runs through the wrapper. PreToolUse matches `Bash` for Claude and Codex and `run_command` for Antigravity. The runner returns JSON with exit 0. For Codex the wrapper passes through an allow and blocks a denial with exit 2 and a diagnostic on stderr. The wrapper handles startup and protocol failures.

The detector recognizes literal PR and MR creation inside common wrappers. Add repeated `--pattern 'literal command'` for other commands. Use one creation per invocation with a literal `--base` or `-B`. For `gh pr create`, literal `--head`/`-H` and `--repo`/`-R` are accepted only when both the checked-out branch (never detached `HEAD`) and the single verified `origin` remote URL (standard HTTPS/SSH ports only) are valid and match the flags. Mentions inside opaque commands may trigger extra checks. Dynamically assembled commands, direct API calls, other checkouts, alternate heads, and commands that change HEAD after the hook runs are outside this local check. Use independent server enforcement where required.

## Denial circuit breaker (`shit.denialbreaker`)

Wire the configurable denial circuit breaker into `PreToolUse` hooks to stop repeated reworded retry loops after guard denials (`--denial-breaker-dir PATH`, `--denial-breaker-mode report|enforce`, or `SHIT_DENIAL_BREAKER=report|enforce` with optional `SHIT_DENIAL_BREAKER_STREAK`, `SHIT_DENIAL_BREAKER_WINDOW`, and `SHIT_DENIAL_BREAKER_WINDOW_DENIALS`).

- **Report mode (`report`, default)**: soak mode logs bounded enum-only `would-trip` and `state-corrupt` observations to `soak.jsonl` without blocking normal developer flow.
- **Enforce mode (`enforce`)**: after N consecutive denials (default 3) or M denials in W outcomes (default 10 of 50), refuses further tool calls in that session until a human runs `--breaker-reset --session SESSION_ID` from an interactive TTY. Missing session IDs, untrusted directories, corrupt state, or persistence failures fail closed and latch an atomic 0-byte `<hash>.trip` marker.
- **Trust boundary**: because denial-breaker state lives under the user's state directory (`$SHIT_STATE_DIR/denial-breaker`, `$XDG_STATE_HOME/shit/denial-breaker`, or `~/.local/state/shit/denial-breaker`), it is a same-user behavioral brake (with shell self-reset detection via `refuse_breaker_reset`), not a root privilege boundary.

## Approval broker integration (`shit.approvalbroker` and `scripts/approval_broker_run.py`)

For hard privilege separation, wire a separate-UID Unix-domain approval broker into `scripts/review_gate_run.py` (`--approval-broker-socket` or `--approval-broker-policy` / `--approval-broker-user-policy`) or run `scripts/approval_broker_run.py` directly (`--check-socket`, `--request`, or `--hook --client ... --policy ...`).

- `shit/approvalbroker.py` implements pure RFC 8785 JCS integer-profile canonical JSON, bounded length-prefixed framing, policy validation (including anti-downgrade floor checks where `broker > key > none`, enforced at load time via `min_floor` and `--min-floor`, defaulting to `broker`), and fail-closed reply parsing without importing `socket` or `subprocess` (preserving H-29d and H-29f).
- `scripts/approval_broker_run.py` handles `AF_UNIX` connections, verifies socket path ownership and permissions (`expected_uid`, default root `0`), and verifies `SO_PEERCRED` peer UID independently (`expected_peer_user`, default `shit-approval-broker`, or explicit `expected_peer_uid`) so root-owned systemd socket units served by an unprivileged daemon validate cleanly.
- Pass `denial_breaker_dir`, `denial_breaker_mode`, `approval_broker_socket`, or `approval_broker_policy` to `render_hook_config` to emit PreToolUse hook chains with these controls wired.

## Design limits

- Confidentiality. The gate emits generic diagnostics and keeps review output out of hook responses.
- Integrity. The launcher and ledger are trust anchors. Anyone able to replace both ledger and evidence can forge a result. Protect them independently. Receipts bind the base name and the resolved commit ID.
- Availability. The gate denies on unreadable evidence, malformed input or Git errors. Hook input has a two-second deadline and a 256 KiB limit. Each Git call has ten seconds and 1 MiB of output. Strict bounds can require manual review of large changes.
