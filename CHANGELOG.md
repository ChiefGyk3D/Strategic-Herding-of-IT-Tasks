# Changelog

- Routing: add the configurable `live-host` task class for network, live-host and install work. `[routing] no_network_models` marks workers without network and `live_host_roles` names the allowed roles; the class never routes to a no-network worker in any pace mode, and a route naming one, or no route, is refused with a clear error.

- Approval gate stage 3: each gated action class is enforced at the execution boundary (`Gate.run`) with its configured tier; adapters receive only a frozen, strictly parsed operation; guard paths are matched by filesystem identity and pinned through execution; the decision record is a verified hash chain with rotation and crash recovery.

- Approval keys: owner-only roster of enrolled security keys with list, add, revoke, remove, lockout guard, backup, read-back and rollback, a read-only doctor, and an OpenSSH askpass prompt helper that fails closed (tools/approval_keys.py, tools/approval_askpass.py, shit/key_roster.py); the package still launches no process.

- Record each validated launcher result only once per store, regardless of JSON formatting, reserve run evidence IDs, and consume matching exports atomically when recording results.

- Give each export evidence record a nonce so identical plans can be exported repeatedly; each recorded result consumes exactly one matching export.

- Bind recorded launcher results to the exported adapter and ignore root run evidence files.

- Bind launcher results to a recorded task export, reject duplicate results, and harden evidence durability and numeric validation.

- Record per-run adapter overrides and validated standalone launcher results as evidence; `shit run` remains export-only.

- Print the exact argument array in text plan exports, including brief arguments.

- Refuse and strip the invisible braille blank and combining marks without a base or beyond three consecutive marks.

- Allow only visible Unicode categories for digest passthrough, excluding default-ignorable characters; apply the same policy to sanitized output.

- Keep digest result text as text while preserving exact passthrough bytes; digest and sanitize additional invisible and separator Unicode characters.

- Reject Unicode format characters from digest passthrough and whitespace-only highlight terms; clarify input memory use.

- Pass safe small digest inputs through unchanged within the output cap; reject thresholds above the cap; configure bounded literal highlight terms for larger inputs.

- Add the optional local model tier: a bounded, fail-closed standard-library client for an Ollama-compatible endpoint (`[local_model]`, off by default), used by `shit digest` mode `local`; any refusal or failure gives the deterministic digest with `requested=local fallback=REASON` in the header.
- Local model tier: the settings that grant trust now come only from the user's environment, not from a repository's `config.toml`: `SHIT_LOCAL_MODEL_ENABLED=1`, `SHIT_LOCAL_MODEL_ENDPOINT`, `SHIT_LOCAL_MODEL_HOSTS` (exact `host:port` entries, loopback no longer trusted by default) and `SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT=1`. A repository that sets `enabled`, `endpoint` or `allow_cleartext` is ignored with a note on standard error and `fallback=repo-settings-ignored`; its model name and limits still apply.
- Stop transient confinement refusals when two connections open the store at once (a sidecar unlinked mid-stat, a reused descriptor number).
- Add the optional text guard hook: long issue and pull request text needs a local-model run earlier in the turn or an allowed opt-out line, with the limit, command names and allowlist as settings.
- Add `shit digest`: reads captured output on standard input, saves the full text privately and prints a capped, framed deterministic digest (digest_mode local falls back until the local client exists).

- Require complete MVP issue exports and reject symlinks in any input path component.
- Count line-start epic references with trailing text and reject unsafe MVP percent JSON inputs.

- Include Stage 3 and the pre-clone check in the MVP roadmap and add a local issue-count script.

- Add a fail-closed pre-prompt helper for the future signing approval flow.

- Clarify the gate recommendation, test sequence and Stage 3 reporting in the roadmap.

- Document the MVP roadmap and measured stage targets.

- Read all queue mutation clocks after acquiring the write lock.

- Preserve locked timestamps and joined approval transactions together.

- Make report dispatch comparisons robust across a clock second boundary.

- Verify successive dispatch passes read the queue clock under the write lock.

- Read record creation timestamps under the store write lock.


- Read task lifecycle timestamps under the store write lock.
- Read the real clock for enqueue and queue maintenance after acquiring the write lock.

- Read the real clock for worker holds after acquiring the write lock.

- Read the real clock for queue failures after acquiring the write lock.
- Read the real clock for queue claims after acquiring the write lock.
- Read the real clock for queue starts after acquiring the write lock.
- Read the real clock for queue releases after acquiring the write lock.


- Retry unreadable queue state briefly after a dispatch claim error.
- Check dispatch and queue test modules independently and bootstrap the claim recorder.

- Bound inspection helper input reads and reject blocking or non-regular files.
- Verify canonical gate challenge digests and require exactly one action outcome.

- Validate approval inputs and security-key counters before verification or writes; advance the persistent clock floor when execution is recorded.

- Retry export lease verification with fresh timestamps and report unconfirmed reads accurately.

- Classify stale dispatch claims using the recorded queue state.

- Restore the crash harness mutation that detects a claim committed without its lease.

- Retry mapped and raw busy or locked dispatch claims up to three attempts, capping each claim timeout to the remaining pass budget.
- Reject invalid text hidden by string subclass overrides.

- Correct store documentation for interrupted task adoption and provider capacity.

- Make shared test helpers importable from a clean tests directory and check modules independently.
- Refuse unpaired surrogates in bounded model-output text.
- Complete the hardware-key review inventory with verified test references.

- Assert structural signature mutation outcomes and record the review inventory.

- Refuse and detect execution timestamps earlier than challenge consumption.

- Remove environment-controlled tool overrides from the hands-on diagnostic.

- Bind approval signature verification to sealed Linux descriptors, including capability probes.

- Fix the approval verifier seam to return a boolean while retaining detailed executable identity separately.
- Clarify recovery after migration failures and report ambiguous commits.


- Migrate older stores through the current schema with one verified backup and a pre-commit backup check at each step.
- Verify backups for schemas 1 through 4 and record per-table row counts.

- Require user verification by default for approval signatures, with an explicit opt-out.

- Bind approval verification to the expected worker, policy and presented key fingerprint.

- Bind challenge consumption to the digest of the presented challenge bytes.
- Verify version 2 store backups against their pinned schema and recorded version.
- Bind issued gate challenges to canonical bytes and their worker, policy and key identifiers.

- Keep gate integrity queries within the store's literal, read-only SQL guard.
- Reconcile gate challenge state, digest, action, counter and clock integrity during store checks.

- Enforce gate bookkeeping constraints for challenge state, identifiers, counters and clock floor.

- Record verifier executable identity with each verification result.
- Harden the hands-on diagnostic against poisoned paths and environment variables.

- Harden the experimental SSH signature verifier with trusted ownership checks and descriptor execution.

- Pass the ASCII namespace and complete armored signature to the approval verification backend.
- Add a physical security-key diagnostic script and limited signature inspection.

- Exercise both SSH signature capability probes before checking an approval signature.

- Bind approval challenge consumption to a verified security-key signature.

- Add durable challenge execution and crash-reissue bookkeeping.
- Preserve challenge identity and request digest when rebuilding a crash reissue, and return its canonical bytes.

- Exercise concurrent challenge consumption and rollback after a counter update failure.

- Atomically consume approval challenges and enforce increasing key counters.


- Add persistent challenge issue, revocation and expiry pruning.
- Add schema v3 approval challenge and key counter tables.

- Verify ordinary SSHSIG signatures after a positive and negative capability self-test.

- Add an experimental SSHSIG capability check; it does not authorize actions.

- Add preliminary canonical challenge encoding; it does not authorize actions.

- Parse bounded security-key SSH signatures and refuse missing user presence; this does not verify signatures.

- Plan the independent hardware-key verifier and challenge flow.

- Verify report and idle dispatch failure reasons against their real handlers.

- Classify report and idle dispatch failures by their origin.

- Reject idle dispatch with a file source and prevent dispatch if that combination reaches runtime.

- Verify all dispatch entry points share one pass and document report-triggered fan-out.

- Optionally run one bounded dispatch pass after an idle verdict with ready work and no live workers.

- Optionally dispatch ready work after adding a report, with bounded execution and an independent summary.

- Route CLI dispatch through one configured, bounded pass.

- Dispatch uses one provider policy snapshot and routes using valid brief roles and models.
- Count claimed leases until their release, hold or failure is confirmed.

- Check export filesystem capacity before claiming, verify leases per task, and clean up temporary plans after early failures.

- Dispatch uses stable exit code 3 for failed tasks, preserves configuration error codes, and processes ready tasks in queue sequence.

- Refuse newly created dispatch export directories when the umask prevents mode 0700.

- Keep dispatch export access anchored to the validated state directory and preserve queued replay state.

- Make dispatch exports match the JSON plan printed by run.

- Dry runs include the contention count in the dispatch summary.

- Dispatch reports tasks claimed elsewhere as contended without failing the pass.
- Dispatch requires owner read, write and search access to the export directory before claiming tasks.

- Preserve substituted objects during plan cleanup.
- Keep verified plan exports successful when closing the written descriptor fails.
- Fall back to named plan files when unnamed opens or links are unavailable.

- Refuse substituted or corrupted dispatch plans on the portable publication path.


- Verify the published plan inode and bytes before reporting an export.
- Publish one dispatch plan per task using an atomic task-named file.
- Refresh queue operation timestamps and report leases lost during export.
- Publish dispatch plans atomically and refuse unsafe task IDs.
- Bound export directory scans and preserve existing plans across retries.

- Dispatch uses one routing snapshot, respects provider order, preserves published plans and reports failed tasks.
- Queue enqueue reports the state recorded by its transaction.

- Dispatch exports private, exclusive plan files using the configured run adapter.


- Add a queue enqueue command for open tasks, with dependency-aware readiness.

- Preview bounded dispatch routing and export outcomes without mutating the queue.

- Load project routing settings for dispatch when no configuration dictionary is supplied.
- Check configured task-class routing after a dispatch claim and hold refused tasks before launch.


- Correct dispatch stop reporting, provider capacity handling, lease release, and script worker attribution.
- Document dispatch ordering, recovery, bounds, and report-import handoff.

- Configure the lease duration requested for each dispatch claim.

- Bound dispatch passes by configurable item and elapsed-time limits, reporting untouched work and stop reasons.


- End failed exporter leases with fixed, content-free reason classes; retry remains an explicit operator action.
- Export queued tasks after recording running intent, leaving successful leases for later reporting.
- Add an optional external launcher (tools/shit-launch.py) that runs an exported plan with bounded output and process cleanup.
- Add --expect-digest to bind a launcher plan to its SHA-256 digest.
- Include adapter and text input details in versioned JSON plan exports.

- Refuse overlapping prune state paths before creating directories in the project.

- Refuse FIFO entries in prune saves without blocking verification.

- Create missing owner-only state-home components for prune saves under an owner-controlled parent.

- Verify the saved manifest and payload before clearing a stale prune marker with a recorded save.
- Refuse a project lock if the pinned store was removed or replaced while the caller waited.
- Clarify that prune uses descriptor-confined store helpers rather than the internal marker bypass.
- Consolidate the README install command list and include every route.
- Refuse and roll back migration and schema initialization commits when a prune marker appears during the transaction.
- Recognize retained partial prune markers and require explicit confirmation after showing the saved copy path before clearing them.
- Refuse and roll back store transactions that see a prune marker immediately before commit.
- Preserve completed prune deletion when the lock deadline expires after the final sync.
- Attempt a fallback audit record and report completed deletion when the final prune audit append fails.
- Record caught post-intent deletion failures with a bounded reason and removal state.
- Retain the prune marker after partial deletion and give recovery guidance.

- Classify prune markers and provide locked recovery for valid stale markers.

- Exercise the prune marker across process boundaries and document its writer limitations and recovery.

- Record phase-specific prune deletion failures and recovery details.

- Keep prune database reads in the store and fail closed on SQLite errors.

- Refuse store and migration opens while the prune marker exists.

- List prune in the README and align its command reference with CLI help.

- Keep prune filesystem operations within the reviewed OS surface.

- Sync removed directories before recording prune completion and report sync failures.

- Record a durable deletion intent identifying the verified save and manifest before prune removes anything.
- Create and sync a pinned writer-exclusion marker throughout prune, removing it only after data deletion or refusal.
- Keep descriptor-confined prune SQLite backups in the store module.
- Record the raw saved directory basename in prune audit `save_id` for recovery.
- Bound deletion operations and check each directory twice instead of repeatedly inventorying the whole tree.
- Refuse prune state directories that overlap the project directory.
- Preserve SQLite backup snapshots and recheck source database identity before prune deletion.

- Pin and recheck the saved manifest and payload immediately before prune starts removing entries.
- Hold the project lock throughout prune and stop on a configurable deadline.


- Refuse prune dry runs and deletion when mount information is unavailable or the project store contains a mount.
- Escape control characters in prune paths and error messages.

- Store prune payloads under `payload/` so project entries named `manifest.json` do not collide with the save manifest.

- Refuse prune saves when source files change during copying, and stop deletion when source bytes differ from the saved manifest.


- Add `shit attach` for explicit work attachment choices (#236).
- Add an export-only adapter plan command with a recommended timeout.
- Require cleanup evidence in task reports before closing tasks with a cleanup duty.


- Add local no-key approval acknowledgement commands, configuration, and check reporting.
- Define store schema v2 provider guards and version diagnostics.

- Report ambiguous merge outcomes separately and print allowances only after success.

## Unreleased

- Document the CIA design principles and add an optional CIA note to task briefs.
- Refuse approval challenge clock rollback and persist the accepted clock floor transactionally.

- Save prune manifest paths as filesystem-byte hex with escaped display names; clean up safely after Unicode errors or report the remaining partial save.

- Bound prune inventory and snapshot totals, use iterative traversal, and check state filesystem free space.

- Require the project directory name for prune confirmation and refuse `.shit`.

- Sync the prune state directory after saving and each audit record, before deletion proceeds.

- Document prune deletion, confirmations, saved copies and audit records.
- Delete confirmed stores only after a verified snapshot and saved audit, stopping on changed entries or moved directories; deletion requires `/proc/self/fd`.
- Add prune confirmation gates while deletion remains unavailable.
- Label the registered prune command's inventory as a dry run and document it in the command reference.
- Check SQLite snapshot size before and after prune backup.
- Add verified, owner-only prune snapshots and append-only audit support.
- Confine prune snapshot creation to verified directory descriptors.
- Add a read-only prune inventory command; deletion is not yet available.
- Report preserved hook paths relative to the pinned repository root (#236).
- Add an optional repository-local privacy pre-commit hook with owner-only permissions (#230).
- Restore the original idempotent, scriptable init behavior (#236).
- Document the queue command and its actions in the command reference and README (#232).
- Add queue inspection, owner hold, and retry commands (#232).
- Add read-only local readiness diagnostics with `shit doctor` (#229).
- Derive self-review notes from the report model and optional reviewer tool (#227).
- Enforce configured per-provider claim caps atomically (#184).
- Design an optional hardware-key approval gate and explicit weaker no-key acknowledgement (#214).
- Record the optional TUI framework decision and CLI parity requirement (#139).

- Add explicit backed-up transactional v1-to-v2 store migration with post-migration verification and a committed-state failure message; keep database access in the store module.

- Harden queue provider validation against hostile Python subclasses and clarify that cap enforcement is reserved for a later stage (#181).
- Validate queue provider instances and caps and expose an immutable fingerprinted policy (#181).

- Distinguish failed merge adapter starts from uncertain outcomes and write success output together.

- Complete stages 1 to 5 of the gate-workflow grammar, including fixed output and end-to-end checks.

- Restrict setup attestations to modeled package managers and preserve grammar refusal precedence.

- Count setup attestations per occurrence and refuse package action modifiers.

- Add exact-head, exact-line setup attestations to the gate workflow grammar.

- Reject gate grammar flags and interpreter commands that can prevent protected scripts from running (#190).

- Require explicit directory protection for gate scripts to prevent sibling-file shadowing (#190).

- Verify gate workflow scripts are regular files at the pinned head before merging.

- Enforce the configured gate workflow grammar before merge, with content-free refusals (#190).

- Add a pinned GitHub CLI adapter for the merge watcher (#195).

- Read and validate each pinned gate workflow file response before merging; workflow parsing is not yet implemented (#189).

- Validate opt-in gate workflow grammar configuration (#188).

- Add an opt-in `web-read` routing class restricted to configured roles (#170).
- Add a coworker testing guide and structured feedback and bug forms (#146).
- Read advisory pace from a bounded, user-owned JSON file maintained by external tooling; SHIT does not run pace commands (#155).

- Add an OWASP Threat Dragon model with five readable diagrams (each with its own components and attached risks), a guide to reading it, and a layout test that fails on crowded, overlapping or duplicated diagrams (#152).
- Add a coworker guide to the task lifecycle, queue, review, recovery, and model routing.

- Add a runnable human-first sample task and a persisted-data reference (#149).
- Add a managed-computer installation and removal guide, and remove exit codes for the nonexistent doctor command.

- CLI polish (#131): `shit task --help` names the program `shit`, not `shit-tasks`; `shit assets --help` prints the usage and exits 0 (bad arguments still exit 2); `shit privacy-scan --repo .` works inside a linked git worktree, whose `.git` file points at a worktree directory with a `commondir` naming a real repository. An invalid or unsafe `.git` marker still exits 5, and a path with no repository marker exits 9. The scan opens the repository root once without following a link and refuses a root that changed after discovery (exit 5); the worktree `commondir` is read once from one descriptor with a size cap.
- Document every command from real output: new pages for `init`, `task`, the records (`evidence`, `report`, `review`, `decision`), `close`, `privacy-scan` and `assets`, a command reference that lists every route, a configuration page covering every setting the code reads (default, range and effect), an FAQ and a wiki home page. `tests/test_docs.py` fails when a route lacks a README or reference entry, when a document names a command that does not exist, when a config key is undocumented or when a docs link is broken. Docs that still named `shit-tasks` now say `shit`.
- Generate the GitHub wiki from `docs/` with `scripts/gen_wiki.py` (stdlib only, repository URL and docs, sidebar and home names all configurable). `docs/_sidebar.md` is the sidebar source and must list every page once; links are rewritten to wiki links; the output directory is refused unless it is new, empty or exactly what a previous run wrote. A `Wiki` workflow calls the shared publish workflow pinned by commit: pushes to `main` publish the generated pages to the wiki, and pull requests only generate and upload the tree.
- Ship the role, pack, prompt and template files inside the wheel (`shit/_data`, copied by `setup.py` at build time) and add `shit assets list` and `shit assets export GROUP DESTINATION`, which read them through package resources and never overwrite. Before this, an installed copy had no role or pack files and the install docs pointed at a checkout. Tests build the wheel, check its contents, and run the entry point from a clean virtual environment.
- Add the unified `shit` command (`shit/cli.py`, `python3 -m shit`) that dispatches to the existing command modules and passes their exit codes through unchanged, and a `pyproject.toml` (version 0.1.0, Python 3.11 or later, no dependencies, console script `shit`) so it installs with `pipx install` or `pip install`. The getting-started install section now has real steps.
- Security classes never fall back: they need a configured cyber model, every security row must be exactly that id, and the resolver refuses instead of returning a degraded result. Adapters route through the resolver at launch (`prepare(settings=, task_class=)`) and refuse a model it did not choose. See `docs/routing.md`.
- Port exact-match and effective-model checks for the cyber-tier model: the allow check is an exact, case-sensitive comparison with the configured id (folding is deny-side only, now covering punctuation and Unicode compatibility forms); every list of a security row is validated at load and filtered at resolve, so the model returned is the effective one. A security route with a configured cyber model must list that exact id only.
- Restrict the operator-named cyber-tier model to security work and its reports. One set, `SECURITY_CLASSES`, lists the allowed classes (security review, adversarial review, findings report, security handoff, remediation advice, the last three new). Config validation refuses the model elsewhere in any case or padding, and the resolver never returns it for another class, including degraded and pace paths, which report it as excluded. See `docs/routing.md`.
- Add a configurable shared validator for untrusted model output, with closed schemas and content-free rejection counters.
- Reject overflowing JSON numbers such as `1e1000000` in the model-output validator, so no non-finite float passes.
- Harden the model-output validator: bound nesting before parsing, refuse a top-level `Schema.any()`, require boolean `allow_links` and `allow_markup`, derive the rejection exit code from the reason, and reject unpaired surrogates instead of raising.
- Add configurable task-class model routing with per-row pace choices, operator-gated ask-first suggestions,
  security pinning, evidence notes, explicit degraded modes, and optional model outcome metadata on reports.
- Add the configurable idle policy: `shit ready` lists ready work from the queue or a JSON file, and `shit idle check` warns (default) or blocks while worker capacity is free, with an `[idle]` configuration table, debounce, a per-hour block cap, owner-message protection, fail-open degraded notices, and an optional hook example. See `docs/idle-policy.md`.
- Design configurable, tool-agnostic session suggestions for compaction and workstream splits, with safe handoff skeletons and content-free outcome measurement.
- Rewrite the SQLite store, queue, audit export, bounded-work, lifecycle, exit-code, and threat-model documentation to match the shipped database backend.
- Add a code-built registry and AST guard for paths that send untrusted text to a model.
- Add a practical local-model guide for Ollama and LM Studio, including measured hardware limits and the current integration status.
- Design provider-neutral reviewer assignments, two-provider adversarial quorum, optional cyber-program tier detection, and explicit degraded-mode reporting.
- Make SQLite the only store backend and the default.
- Refuse the removed `files` configuration and projects with leftover file-protocol state.
- Remove the file queue and multi-file commit implementation. Record bodies remain files by design.

- Add an optional advisory dispatch pace guard.


- Add a chained library for recording no-key approval acknowledgements.

- Refuse project mutations and store write transactions while a prune marker exists.

- Check package modules can be imported in separate interpreters.
