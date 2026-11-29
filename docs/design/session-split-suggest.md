# Design: session compaction and split suggestions

Issue: ChiefGyk3D/Strategic-Herding-of-IT-Tasks#112
Status: design only. Nothing in this document is implemented. SELF-REVIEW: a human peer review is required before implementation.

## 1. Purpose

Long worker sessions lose useful context to accumulated conversation, while one session that starts serving two distinct workstreams makes both harder to resume and review. A worker using any AI tool should receive one short, plain, advisory line when it is time to compact the current session or move a distinct workstream into a new session with a handoff.

The operator chooses which signals exist, their thresholds, the debounce policy, whether to warn first, and the exact safe wording. The feature never blocks work, ends a session, compacts content, or starts another session on its own.

This design builds on the authoritative SQLite store described in [store.md](../store.md), the queue and lease semantics in [queue.md](../queue.md), and the existing handoff field set in [`templates/handoff.md`](../../templates/handoff.md). No idle-policy design was present when this note was written, so this design creates no compatibility claim for one.

Parity: the sister project SAFO has a design for the same feature. Port decision: this design ports its three review outcomes (captured declaration, would-have logging, per-session serialization) as configurable behavior. The SAFO-specific operator setup is not ported; here every source, threshold, and wording stays operator-configured. Any later change to either design states its port decision for the other.

## 2. Goals, non-goals, and constraints

Goals:

- Emit `COMPACT` when configured evidence says the current workstream should continue with less conversation history.
- Emit `SPLIT` when configured issue and path sets show a distinct workstream that deserves a new session and a generated handoff.
- Support tools that expose a hook or context-size estimate and tools that expose neither.
- Derive a handoff skeleton from verified store state: open tasks, current claims, and queue entries.
- Measure suggestions and operator outcomes without retaining conversation text, raw paths, issue titles, prompts, outputs, or other private data.
- Fail quietly when an optional signal is absent and visibly but safely when a configured source becomes unreadable.

Non-goals:

- Estimating a model's true recall, changing a tool's context window, or promising that compaction preserves every fact.
- Semantic classification of conversation text. Topic and repository drift use explicit issue and normalized repository-path sets, not prompt inspection.
- Enforcing a session boundary, killing a worker, blocking a command, automatically compacting, or automatically opening a session.
- Replacing task, queue, lease, lifecycle, or human approval rules.
- Publishing a generated handoff without operator review.

Constraints:

- Evaluation and output are local and deterministic. No model call is needed to decide or render a suggestion.
- Every check is read-only except its own bounded suggestion state and measurement log.
- A failure in this feature cannot change the worker command's exit code. An integration invokes it as advisory work and isolates its errors.
- Configuration has no vendor, model, host, account, or personal identifier as a default.

## 3. Approaches considered

### A. One implementation per AI tool

Each tool could own its thresholds, wording, and handoff behavior. This gives the tightest access to tool-specific context counters, but duplicates policy and produces incomparable measurements. Tools without hooks would remain uncovered. Rejected.

### B. Prompt-only self-assessment

A periodic prompt could ask the worker whether it should compact or split. This is easy to wire but consumes context, varies by tool, can be influenced by hostile conversation text, and cannot reliably inspect authoritative claims or queue state. It remains a transport fallback, not the decision engine. Rejected as the core.

### C. Shared evaluator with thin integrations

A deterministic evaluator accepts normalized observations, applies operator configuration, writes one safe line, and optionally generates a store-backed handoff skeleton. Tool hooks and size estimates are adapters. A manual `check` command and an operator-wired periodic prompt call the same evaluator when hooks are unavailable. Chosen because it keeps policy portable, testable, and measurable while allowing better signals where a tool exposes them.

## 4. User-visible contract

There are exactly two suggestion kinds:

```text
SUGGEST COMPACT — Context is getting long; compact now and continue this workstream.
SUGGEST SPLIT — A distinct workstream has emerged; start a new session with a reviewed handoff.
```

These are illustrative configured strings, not hard-coded defaults. Each emission is exactly one line. The renderer permits fixed text plus the enum placeholders `{kind}` and `{action}` only. It does not interpolate issue ids, task titles, branches, repository names, paths, worker labels, source errors, counts, prompts, or outputs. Control characters, line breaks, terminal escapes, and workflow-command prefixes are rejected when configuration is loaded.

When `warn_first` is enabled, the first sustained crossing uses the configured warning wording for that kind; only a later qualifying evaluation uses the configured suggestion wording. For example:

```text
SESSION WARNING — Context is nearing the compact threshold.
```

An unreadable configured size source produces at most one visible line per degraded episode:

```text
SESSION CHECK DEGRADED — Context size is unavailable; other configured signals remain active.
```

That line is fixed safe text or separately validated operator wording. It never contains an exception, source name, path, URL, command, or value. A missing signal that was never configured is normal and emits nothing.

Suggestions are advisory: the worker command continues with its original output and exit status even when evaluation, rendering, state persistence, measurement, or handoff generation fails.

## 5. Inputs and configuration

The operator enables any subset of these normalized signals:

| Signal | Observation | Typical threshold semantics |
|---|---|---|
| Context size | Used units and capacity, or a tool-provided ratio/estimate | Warn and suggest at configured ratios or absolute values. |
| Turn count | Count of completed user/worker turns in this session | Warn and suggest at configured counts. |
| Issue drift | Current issue-id set compared with the session's declared issue set | Split when configured new/disjoint-set rules persist. |
| Path drift | Normalized repository-relative path set compared with configured workstream path sets | Split when configured disjoint roots or cluster rules persist. |
| Idle gap | Monotonic elapsed time since the last completed turn or check | Re-evaluate after a configured gap; it is evidence only when the operator assigns it to a rule. |

Path observations are repository-relative lexical paths. Adapters reject absolute paths, parent traversal, control characters, and unbounded sets before evaluation. Issue observations are opaque validated identifiers; the evaluator compares them but never renders them. Observations have configured maximum counts and ages so hostile or stale adapters cannot force unbounded work.

Configuration contains:

- enabled signals and their source adapters;
- per-signal warning and suggestion thresholds;
- rules combining signals as `any`, `all`, or an operator-supplied weighted score;
- which rules produce `COMPACT` and which produce `SPLIT`;
- warning and suggestion wording for each kind;
- `warn_first`, consecutive-hit count, cooldown, and reset threshold;
- bounds for observation sets, handoff rows, state, and the measurement log;
- the session's declared issue set, workstream path sets, and declared task identifiers, supplied explicitly by the wrapper or operator.

The declared sets are captured once per session, at session start, from trusted state (the operator's configuration or the wrapper's own record). The start event supplies only its source, the session identifier, and the working directory; it carries no conversation text, and later checks read the captured sets and never re-derive them from anything the session says or touches. A check for a session with no captured declaration treats drift signals as unknown.

There is no universal numeric threshold: a tool that reports exact capacity and a tool that estimates size do not have equivalent evidence. A shipped example profile may illustrate values, but installation requires the operator to choose or explicitly accept them. Unknown keys, invalid ranges, unsafe wording, duplicate sources, and rules that reference disabled signals are configuration errors. They disable this feature for that check and produce only a bounded safe degraded line; they never block the worker.

## 6. Evaluation and debounce

Each check follows this order:

1. Parse and bound configuration before reading observations.
2. Collect each enabled observation through a read-only adapter with a deadline and byte limit.
3. Mark unavailable or stale observations `unknown`; never turn `unknown` into zero or a threshold crossing.
4. Evaluate `SPLIT` rules, then `COMPACT` rules. If both qualify, emit only `SPLIT`, because moving the workstream with a handoff also relieves the current context.
5. Advance the per-session state machine and, if permitted, render one line.
6. Append a content-free measurement event. Failure to write state or measurement changes no worker result.

State is per random session identifier and suggestion kind:

```text
ARMED -> CANDIDATE -> WARNED -> SUGGESTED -> COOLDOWN -> ARMED
```

- `CANDIDATE` requires the configured number of consecutive qualifying checks. A non-qualifying check resets it.
- `WARNED` is skipped when `warn_first` is false. Otherwise it records the warning and requires another configured number of qualifying checks before `SUGGESTED`.
- `COOLDOWN` suppresses duplicate lines until both the configured time/turn debounce has passed and the signal drops below its reset threshold. Hysteresis prevents oscillation at one boundary.
- A change from a compact candidate to a split candidate may emit the higher-priority split warning or suggestion once; it does not inherit a compact hit count.
- Restarted or missing state may cause one extra advisory line, never a blocked command. Corrupt, symlinked, oversized, multiply linked, or broadly writable state is ignored and reported through the safe degraded line.

Checks are serialized per session. Each check takes an exclusive, non-blocking advisory lock on a private lock file next to the session state, then reads state, decides, writes state by atomic replacement, and releases the lock, all within one bounded critical section; the measurement append happens inside it so a duplicate decision cannot be logged. A check that cannot take the lock immediately does not wait and does not emit: it records nothing and returns quietly, because the holder is already deciding for that session. The lock is a kernel advisory lock on an open file descriptor, so a crash or kill releases it with the process and there is no stale-lock cleanup to get wrong; the lock file is never deleted by a check and is only ever the same private regular single-link file as the state. Each state record carries a monotonically increasing revision, and a write verifies the revision it read, so a check that somehow overlaps (a platform without advisory locks) loses the write instead of overwriting a counter, and at worst one extra advisory line appears, as with restart. A lock file that is missing, symlinked, multiply linked, or broadly writable is treated like corrupt state: ignored with the safe degraded line.

Hooks run after a completed turn or at another tool-defined safe point. They must not run inside a store write transaction. Manual and periodic integrations call the same evaluator:

```text
session-suggest check --session <opaque-session-id> --observations <bounded-input>
```

The name and arguments are a design target, not a shipped command. A periodic prompt instructs the worker or wrapper to invoke `check`; the prompt does not ask the model to make the decision. Integrations without a size source can still use turns, drift, and idle gap. A size-only rule remains unknown and quiet.

## 7. Handoff skeleton generator

`SPLIT` offers a generator that reads one consistent, verified store snapshot. It does not mutate the queue or create a claim.

Selection is by explicit input, never inference. The only matching input is the set of task identifiers the wrapper or operator declares for the workstream being moved (the same declaration that names the session's issue set). The store records lifecycle metadata and record indexes, not an issue or path association, so the generator does not match on task titles, summaries, brief text, issue numbers, or paths. Within configured bounds, for exactly those declared identifiers, it reads:

- each declared task and its lifecycle state;
- live leases on those tasks as the current claims, including task, step, state, and expiry status but excluding credentials;
- queue entries for those tasks, and entries they depend on or that depend on them (one hop), showing ready, waiting, dispatched, running, review, held, failed, and dependency state.

A declared identifier the store does not know is counted, never echoed, and produces the degraded generator line. With no declared identifiers there is no store-backed selection: the generator emits only the placeholder skeleton and says so. Two adapters given the same declaration and the same snapshot produce the same selection. Path and issue drift decide only whether `SPLIT` is suggested, never which tasks are exported.

The output is a draft, not a valid handoff. The existing handoff reader accepts only its fixed field set, rejects unknown keys, and rejects unfilled placeholders. The generated facts therefore go in three clearly headed fenced blocks (`open_tasks`, `current_claims`, `queue`), which the reader ignores, with no new keys and no change to the reader or the template. At most one bounded line of counts may be offered for the operator to paste into the open items field. Every field the store cannot supply stays a placeholder, so the draft fails the reader until a human fills it. That failure is the intended review gate: it becomes parser-valid only after the operator fills each field, reviews the blocks, and runs the reader. A test pins this: the untouched draft is rejected, and the same draft with every field filled by the test is accepted with the three blocks present. It includes provenance (`store snapshot time` and a content digest) in a block so the next session can tell when it is stale. It does not guess intent, approval, next owner, test status, or completed work.

Store verification, snapshot acquisition, or body verification failure produces no partial handoff. The suggestion still appears, followed only when requested by a separate safe degraded line for the generator. Output goes to standard output or an explicitly selected new file; an existing file is never overwritten. Before use, the operator reviews and sanitizes it under the existing handoff/export rules.

The current command-line interface has no queue command group, as documented in [queue.md](../queue.md). Implementation therefore starts with a bounded read-only store API; any later CLI is a separate compatibility surface and must not be described as shipped until tested.

## 8. Measurement and outcome attribution

The append-only bounded log records one row per warning, suggestion, would-have, degradation, and outcome:

- schema version, random event id, and random session id;
- UTC timestamp;
- event kind (`warning`, `suggestion`, `would_have`, `degraded`, or `outcome`);
- suggestion kind (`COMPACT` or `SPLIT`) when applicable;
- triggered signal names and threshold-version identifiers, but no observed values;
- integration class (`hook`, `estimate`, `manual`, or `periodic`);
- debounce state and configuration digest;
- outcome (`compacted`, `split`, `dismissed`, `expired`, or `unknown`) linked by event id;
- in observe-only mode (rules evaluated, nothing rendered), a `would_have` event naming the kind and stage that would have been shown, so the measurement period can compare what operators would have seen against what they later choose.

The log never contains prompt/output text, configured wording, raw errors, issue ids or titles, task bodies, worker labels, repository names, paths, branches, handoff contents, tool names, or machine data. A manual acknowledgement records `compacted`, `split`, or `dismissed`; an integration may record action only when it directly observes a successful compact or a new session created from that suggestion's handoff. Otherwise the event expires to `unknown`. Mere silence is not counted as dismissal.

Primary measures are suggestion count by kind, acted-on rate by kind, time/turns from suggestion to action, repeat rate during cooldown, degraded-check rate, and unknown-outcome rate. These measure behavior, not improved model quality. A later study may compare task rework or review findings, but this feature must not claim quality improvement from suggestion counts alone.

## 9. Privacy, security, and hostile cases

- Conversation content is never an evaluator input. Topic drift is represented only by bounded issue and repository-relative path sets supplied by a trusted wrapper or the operator.
- Suggestion and degraded lines are selected from validated configuration and enum values. Hostile store text, filenames, issue titles, adapter errors, terminal escapes, and injected line breaks cannot reach them.
- An unreadable, changing, malformed, oversized, slow, symlinked, or non-regular size source becomes `unknown`, triggers one sanitized degraded line per episode, and leaves other rules active. It never becomes an urgent compact signal.
- A forged huge context value can at most cause advisory output. Source trust is configured, observations are bounded, and the worker still proceeds.
- A path-set flood, deep path, Unicode ambiguity, parent traversal, or absolute path is refused before comparison. No refused value is echoed.
- A corrupt store, broken chain, busy snapshot, or excessive result set produces no handoff and no raw database error in worker-visible output.
- Measurement, debounce, and lock files use private, bounded, regular single-link files; atomic replacement protects each single update and the per-session lock in section 6 serializes concurrent checks. Same-user hostile processes remain outside this feature's security boundary.
- Clock rollback cannot shorten cooldown or fabricate an idle gap. Durations use a monotonic clock within a process; persisted wall-clock anomalies degrade the affected time rule to unknown.
- The manual check treats observation files as untrusted input and uses no shell evaluation. A periodic prompt is instruction only and grants no permissions.

## 10. Test plan

Write tests before implementation and include revert proofs for each behavior claim.

Unit tests:

- each signal below, equal to, and above its configured warning, suggestion, and reset thresholds;
- `any`, `all`, and weighted rules; unknown signals; split priority over compact;
- consecutive-hit debounce, warn-first on/off, cooldown, hysteresis, reset, restart, and compact-to-split escalation;
- wording validation and exact one-line rendering for both kinds and degraded output;
- no identifiers, source values, private terms, control bytes, or hostile content in rendered lines or measurement rows;
- outcome attribution, expiry, log bounds, rotation, and failure-to-log behavior.

Adapter and integration tests:

- exact size hook, estimated size hook, no size source, manual check, and periodic invocation all feed the same evaluator result;
- unreadable, missing-after-open, changing, slow, malformed, oversized, symlinked, hard-linked, FIFO, socket, and permission-denied size sources fail quiet except for one sanitized degraded line;
- worker exit code and normal output are unchanged for every evaluator, state, renderer, log, and handoff failure;
- repeated hooks and concurrent checks emit at most the configured warning/suggestion sequence, including two simultaneous checks racing one state, a lock holder killed mid-check, and a hostile lock file;
- observe-only mode renders nothing and logs would-have events; declared sets are captured once and a later check cannot change them;
- hostile observation sets are bounded before expensive normalization or comparison.

Store and handoff tests:

- one snapshot accurately represents open tasks, current live claims, queue states, and dependencies;
- expired or inconsistent leases are not presented as current claims;
- credentials, task bodies, titles, private paths, and unrelated workstreams never enter the skeleton;
- a verification failure, concurrent mutation, or bound exceedance yields no partial handoff and writes nothing;
- the untouched draft is rejected by the existing handoff reader, the filled draft is accepted, selection depends only on declared task identifiers, and an existing destination is never overwritten.

Acceptance tests:

- every integration emits the configured `COMPACT` and `SPLIT` lines for the same normalized fixtures;
- a tool with no hook and no size estimate still works through manual and periodic checks using its available signals;
- privacy and doc-claim tests prove that documentation distinguishes design targets from shipped commands;
- the whole test directory passes apart from independently reproduced sandbox-baseline failures.

## 11. Staged implementation tasks

Each stage is a separate issue and board card under the appropriate epic, with design review complete before code starts.

1. Define the versioned configuration, normalized observation schema, safe line renderer, and pure evaluator; add unit and hostile-input fixtures.
2. Add bounded private debounce state and content-free measurement/outcome logging; document retention and operator acknowledgement.
3. Add the verified, bounded, read-only store snapshot and handoff skeleton generator; test it against queue, lease, and store invariants.
4. Add the manual `check` surface and periodic-prompt contract, keeping the evaluator independent of any AI tool.
5. Add one hook/size adapter and one no-size adapter as conformance examples; publish an adapter contract for other tools.
6. Run a staged measurement period with suggestions visible but no automation, inspect degraded and repeat rates, and adjust example profiles from evidence.
7. After privacy, hostile-input, full-suite, and human review gates pass, document opt-in rollout and how to disable or remove the feature without affecting worker commands.

No stage adds blocking enforcement. Any future automatic compaction or session creation requires a new design and explicit authority.
