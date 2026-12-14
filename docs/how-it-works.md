# How SHIT takes work from a task to a change

SHIT gives people a way to record a task, its evidence, review, and decision. A person can do the whole job without an AI tool or network. An assistant can help, but its output is still work to inspect. The commands below follow the real [sample task](sample-task.md), which includes complete recorded output and a disposable exercise. Run them from an initialized project; `python3 -m shit` is an alternative to `shit` from a checkout.

SHIT records and checks a lifecycle. It does not establish the identity of the person using an actor label, inspect whether a review was thorough, run a repository's CI, create a pull request, or merge it. Your team must do those things using its own process. The sample closes a task without a merge, so a merged change is not verified by that exercise.

## 1. Create and start

```sh
shit init
shit task create rename --title "Rename greeting" --summary "Rename greet in both files" --owner human --actor human
shit task move rename running --reason "starting work" --actor wrapper
```

`init` creates the SQLite store. Creation validates the task and starts it in `open`; the ID must be a lowercase slug and unique. A duplicate ID exits 2, and a missing project or store exits 9. The move checks the transition and records its reason. Only the `wrapper` label can enter `running`; an illegal move returns `shit: illegal lifecycle transition` and exit 4 without changing the task. The label is a declaration, not authentication or proof that a process started. In the human-only sample a person supplies it.

Why: an explicit state and history make it possible to tell work that has started from work awaiting review. They do not replace a shared issue or board if your team uses one. See [task](task.md) and [lifecycle](lifecycle.md).

## 2. Do the work and preserve evidence

Make the change and run the relevant tests. In the sample, the human edits two files and runs `python3 -m unittest > test-output.txt 2>&1`. The recorded output includes:

```text
Ran 1 test in 0.000s

OK
```

The duration varies. Inspect the change and test output, then record them:

```sh
shit evidence add rename test-run --path test-output.txt --description "Unit test output" --actor human
shit report add rename result --outcome success --summary "Renamed function and test passed" --evidence test-run --actor human
shit task move rename review --reason "work ready for review" --actor wrapper
```

Evidence records a project-relative file's SHA-256 and size. The report references evidence and records an outcome. The review transition is reserved for `wrapper` from `running`. A missing task or file exits 9; unsafe paths exit 5, rejected records exit 3, and illegal moves exit 4. These checks make later changes to the evidence detectable; a hash does not prove the test was appropriate or that the report is true. See [records](records.md) and [exit codes](exit-codes.md).

If an assistant does the edit, give it a bounded task and inspect both the diff and tests yourself. The optional [adapters](adapters.md) prepare a plan or paste-in prompt; they do not launch a process or call a model. Their vendor command flags have not been run in this repository. Record the work tool with the report model field and the reviewer with the optional reviewer tool flag. SHIT derives `SELF-REVIEW` when both names match, ignoring case and surrounding whitespace; missing names produce an `UNKNOWN` note. These operator-supplied names do not establish identity.

## 3. Review, decide, and close

Before these commands, write the brief and the report with its `## Cleanup` section as shown in the [sample task](sample-task.md); the section must describe the cleanup performed and retained work.

```sh
shit review add rename review-1 --report result --verdict pass --summary "Human inspected both files and test output" --actor human
shit decision add rename decision-1 --status accepted --question "Accept rename?" --choice "Yes" --rationale "Behavior is unchanged" --actor human
shit task move rename approved --reason "human review passed" --actor human
shit close rename --reason "accepted and complete" --actor human
```

The review names a report; the decision records the choice and rationale. Only `human` may move to `approved`. Close requires an approved task, a successful report, the latest review to be a human pass on a successful report, unchanged referenced evidence, a report cleanup section when the brief assigns cleanup, and an effective accepted human decision. The cleanup section must describe what was cleaned; a brief with `cleanup_duty: none` does not require it. Missing records exit 9, changed evidence exits 3, and missing human approval exits 10. Closing too early produces `shit: illegal lifecycle transition` and exit 4. A closed task is terminal.

Why: a successful worker report alone is not acceptance. These checks preserve an explicit human decision and bind review to evidence, but actor labels and written summaries are not identity verification. If review requests changes, a human can move `review` back to `open` and repeat the work. Failed work also requires a human to reopen it. See [close](close.md).

When a team uses pull requests, its people or existing tooling must review the actual diff, meet its CI and branch rules, merge, and verify the result. SHIT does not enforce that external merge or its timing. Record closure only when the team's definition of complete is met.

## 4. Check the records

```sh
shit check
shit privacy-scan
```

`check` examines project records, store and queue invariants, and the audit export; it reports rather than repairs. The sample writes a brief, review header, and cleanup report as part of the lifecycle, so `check` exits 0 after close. `privacy-scan` is silent on success; a match exits 6 and reports a path and line number, not matching content. Neither check proves the change is correct or that a privacy scan found every sensitive value. See [privacy scan](privacy-scan.md) and [audit export](audit-export.md).

## Queue, leases, and apply coordination

The queue is an API, not a CLI command group. A wrapper using [the queue API](queue.md) can enqueue work after defining dependencies. `draft`, `review`, `decision`, and `apply` dependencies wait for their respective recorded milestones. The graph refuses missing tasks, self edges, duplicates, cycles, and population limits. This keeps dependent work from becoming ready before its prerequisite is recorded.

A claim supplies task ID, step, worker label, and worker kind. The store generates a lease ID and increasing generation in one transaction, so concurrent claimers cannot both win. Start, renew, submit, and other lease operations require the current ID and generation. A missing, expired, stale, or inconsistent lease is refused with exit 12 (`lease refused`). This prevents an old worker from submitting under a newer claim. Expiry is checked on the next queue mutation, not by a background timer: an unstarted claim becomes ready again, while expired running work becomes `failed`. A human must reopen failed work; at the attempt limit an accepted human decision after the failure is also required.

For an `apply` claim, the API can reserve one to 32 repository-relative targets. Unsafe paths are refused and overlapping reservations return exit 4. Reservations are all-or-none and are removed when the lease ends. They help cooperating callers avoid concurrent edits to the same paths. They are advisory: direct writes bypass them, and a path check does not bind a later filesystem write to the checked object. They do not merge a change or verify its base revision. API calls and failure contracts are documented in [queue specification](queue-spec.md); there is no equivalent queue command to run here.

## Recovery and integrity

Queue mutations use a single database transaction, including lifecycle effects. A refused mutation rolls back, and the adapter retries an ambiguous commit at most three times with the same idempotency key. A busy store returns exit 13 and can be retried; an unverifiable store or ambiguous outcome that cannot be resolved fails closed with exit 8. Inspect `shit check` and [store recovery](store.md) before acting on a failure.

`shit audit verify --database` verifies the retained export and compares it with the database. A damaged, older, or divergent export causes a refusal rather than silent repair. Recovery using `shit audit export --accept-database` explicitly accepts the database as the source of truth; inspect the evidence first. A coordinated rollback of both database and export is not detectable without an external trusted copy or signature. See [audit export](audit-export.md) for exact recovery conditions and commands.

## Security work and optional local models

Routing is optional configuration, not a model call. For the five security classes (`security-review`, `adversarial-security-review`, `security-findings-report`, `security-handoff`, and `security-remediation-advice`), the resolver requires the exact configured cyber model and refuses a missing or mismatched route instead of falling back. Other classes exclude that model. Gated choices require approval outside the resolver. This protects the operator's routing policy, but does not establish a model's qualification or perform a security review. See [routing](routing.md) and the [reviewer tier policy](reviewer-tiers.md) (partly implemented; its quorum, probes and report table are design only).

A local model is optional for suitable text work. Configure model names and routing for your environment, or use no model at all. No adapter in this edition calls a model. The one model client is the optional local tier ([design](design/local-model-tier.md)): off by default, used only by commands that say so (today `shit digest` in mode `local`), and every failure falls back to the plain result. Treat any response as untrusted and verify it against sources. The shared [model-output validator](model-output-validation.md) rejects malformed, oversized, or unsafe output and is the boundary for that client. It cannot make a model's claims true or replace human review. See [local models](local-models.md) for setup guidance and explicitly unverified vendor behavior.
