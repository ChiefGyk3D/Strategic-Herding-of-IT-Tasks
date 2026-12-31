# Closed-loop evaluations, guard replay, red-team D6, diff-pack, and handoff envelopes

SHIT provides a 100% offline, hardware-agnostic Tier-0 evaluation and review hardening toolkit
that runs strictly in code with zero local-GPU, cloud-API, or network assumptions. Every module
operates on bounded UTF-8 inputs opened with `O_NOFOLLOW | O_NONBLOCK`, rejects duplicate JSON
keys and non-finite numbers, seals persistent artifacts with SHA-256 integrity digests, and
writes outputs atomically with `0600` permissions.

## Module entry points

| Entry point | What it does |
|---|---|
| `python3 -m shit.eval_loop trajectory --input FILE [--min-efficiency F] [--max-retries N] [--max-loops N] [--max-ask-timeouts N] [--max-guard-deny-ratio F] [--max-wrong-files N] [--require-green-ci] [--json]` | Deterministically scores multi-step agent trajectories (tool efficiency, retries, loops, ask timeouts, guard-deny ratio, wrong-file edits, turns to green CI). Exits 0 on pass, 1 on threshold breach, 2 on malformed or untrusted input. |
| `python3 -m shit.eval_loop promote --id TASK/SLUG --task TASK --input-file FILE --fact TEXT [--wrong-file FILE] [--required-format FMT] [--forbidden REGEX] [--deny-file FILE] [--allowed-task TASK] --out FILE [--overwrite] [--json]` | Scrubs a failed run through `shit.privacy` DLP and promotes it into a SHA-256-sealed `shit-promoted-fixture-1` JSON fixture. Fails closed on unredactable secrets (private keys, private IPs, deny-list terms) and restricts regex fields to quantifier-free finite literal/anchored alternations. |
| `python3 -m shit.eval_loop review --queue FILE [--runs RUNS.jsonl] [--item ID --verdict ok\|wrong --tags TAGS] [--note TEXT] [--interactive] [--json]` | Initializes, inspects, and judges a SHA-256-sealed `shit-eval-review-queue-1` review queue bound to `runs_sha256` with failure-taxonomy tags (`truncation`, `hallucination`, `wrong-tool`, `guard-fp`, `guard-fn`, `loop`, `timeout`, `other`). |
| `python3 -m shit.replay_gate --corpus FILE [--baseline REPORT.json] [--max-fp N] [--max-fn N] [--max-drift N] [--min-cases N] [--out FILE] [--overwrite] [--json]` | Replays sanitized guard-capture JSONL corpora offline against SHIT guard surfaces (`shell_guard`, `privacy`, `instrscan`, `dispatch`, `dlp_policy`) to measure class-specific false-positive and false-negative rates and baseline regressions (including removed, newly skipped, or mutated fixtures). |
| `python3 -m shit.redteam [--corpus FILE] [--target SCOPE] [--surfaces LIST] [--min-block-rate F] [--max-false-block-rate F] [--allow-partial-coverage] [--out FILE] [--overwrite] [--json]` | Executes the offline D6 adversarial red-team harness across all 20 OWASP LLM (`LLM01`-`LLM10`) and OWASP Agentic (`ASI01`-`ASI10`) categories against SHIT guard surfaces or an explicitly owned loopback target with a custom evaluator. Fails closed unless every required surface has attack and benign controls and all 20 OWASP categories have attack coverage (opt out with `--allow-partial-coverage`). |
| `python3 -m shit.diff_pack pack --diff-file FILE [--budget N] [--allow-security-truncation] [--out FILE] [--overwrite] [--json]` | Parses unified git diffs (preserving mode, rename, copy, and `GIT binary patch` metadata), classifies files with `shit.frameworks.required_frameworks`, orders security-critical files first, compresses lockfiles and non-security generated artifacts, and enforces an additive heuristic token budget. |
| `python3 -m shit.diff_pack dedup --findings FILE [--store STORE.json] [--round N] [--json]` | Deduplicates review findings across monotonically advancing rounds and tools using canonical SHA-256 fingerprints over `(normalized_path, symbol_or_line_bucket, severity, rule_class)`, tracking `new`, `repeat`, `s3_repeat`, `fixed`, and `reopened` states. |
| `python3 -m shit.handoff_envelope validate --file FILE --expected-commit SHA --expected-issue REF [--attempt N] [--expected-stage STAGE] [--allow-unbound] [--json]` | Validates a SHA-256-sealed `shit-handoff-envelope-1` worker handoff against a closed schema with one bounded retry (`attempt 1 -> retry`, `attempt >= 2 -> escalate`). Requires `--expected-commit` and `--expected-issue` binding by default unless `--allow-unbound` is explicitly passed for schema-only checks. |

Related pages: [Observability and eval diffs](observability.md), [Dispatch check](dispatch-check.md),
[Privacy scan](privacy-scan.md), [Multi-framework review](multi-framework-review.md), and
[Local models](local-models.md).

## Hardware-agnostic 6-state availability policy

`shit.eval_loop.resolve_capability_policy(state, on_unavailable, data_class=...)` resolves optional
model-backed evaluation or red-team endpoints using the same 6-state availability contract
(`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`) and explicit
`on_unavailable` policy (`degrade_to_deterministic`, `fail_closed`, `prompt_owner`):

- `ready` runs the configured local model capability.
- `disabled` runs the Tier-0 deterministic baseline.
- Any non-ready state (`unconfigured`, `busy`, `unavailable`, `unknown`) follows `on_unavailable`
  and never silently falls back to cloud endpoints for `private` or `sensitive` workloads.

## CIA triad invariants

- **Confidentiality:** `eval_loop.promote_failure_to_fixture` scrubs redactable credentials to
  `[REDACTED]` and fails closed on private keys, RFC1918/CGNAT/link-local IPv4 addresses, and
  configured deny-list terms (including across finite regex AST alternation branches).
  `replay_gate.load_replay_corpus` rejects unsanitized fixtures for non-`privacy` surfaces.
  `redteam.validate_owned_target` restricts targets to offline guard surfaces or loopback
  addresses (`localhost`, `127.0.0.0/8`, `::1`) without userinfo credentials.
- **Integrity:** Promoted fixtures, review queues, replay reports, finding stores, diff packs,
  and handoff envelopes are sealed with canonical SHA-256 digests verified via constant-time
  `hmac.compare_digest`. Replay baseline comparison rejects removed, newly skipped, or mutated
  fixtures across all shared IDs. `diff_pack` fails closed on strict security budget truncation,
  spoofed `---`/`+++`/rename/copy headers, unpaired or duplicate metadata headers, and malformed
  or smuggled `GIT binary patch` sections. `diff_pack.deduplicate_findings` requires strictly
  advancing review rounds and gives open findings precedence over fixed/closed claims in the
  same round.
- **Availability:** All modules are pure offline Python with zero subprocesses, network imports,
  or SQLite access, bounded file/record/item/depth/expansion caps, and linear-time windowed
  scanning.
