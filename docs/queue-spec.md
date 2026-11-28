# Queue behavior specification

This is the normative behavior of the shipped queue API. [queue.md](queue.md) describes the module mapping, and [store.md](store.md) describes persistence and transactions.

## State and graph

A task is enqueued once as `ready` when its dependencies are met or `waiting` when they are not. A mutation promotes waiting tasks whose milestones have become true. Dependency types are `draft`, `review`, `decision`, and `apply`. Graph changes require actor `human` or `wrapper`, reject missing tasks, self edges, cycles, duplicate edges, and population limits, and append one `graph_changed` queue entry in the same transaction as the edge rows.

Verified by `tests.test_store_queue.OperationTests.test_enqueue_is_waiting_while_an_edge_is_unmet_and_ready_otherwise`, `tests.test_store_graph.AddEdgeTests.test_error_codes_and_that_a_refusal_changes_nothing`, `tests.test_store_graph.AddEdgeTests.test_a_batch_that_closes_a_cycle_among_its_own_edges`, and `tests.test_store_queue_safety.WriteOrderTests.test_a_graph_change_writes_its_edges_and_its_entry_together`.

The project adapter evaluates milestones from verified record bodies. `draft` needs a successful report; `review` needs the latest review to pass with actor `human`; `decision` needs an effective accepted human decision; `apply` needs the prerequisite's `apply_finished` queue fact.

Verified by `tests.test_store_queue_adapter.RecordRulesTests.test_a_draft_edge_waits_for_a_success_report_and_promotion_follows` and `tests.test_store_queue.ApplyTests.test_an_apply_claim_waits_for_its_apply_prerequisite`.

## Claims and leases

A claim request supplies exactly task id, step, worker label, and worker kind. The wrapper creates a 128-bit lease id, increments the task's generation, changes `ready` to `dispatched`, appends `claimed`, and inserts the lease row in one `BEGIN IMMEDIATE` transaction. Two simultaneous claimers cannot both win.

Verified by `tests.test_store_queue.OperationTests.test_claim_needs_a_ready_task_and_exact_fields`, `tests.test_store_queue_safety.RaceTests.test_two_processes_claiming_one_task_have_exactly_one_winner`, and `tests.test_store_queue_safety.WriteOrderTests.test_a_claim_writes_the_entry_before_the_lease_row`.

`start`, `renew`, `release`, `submit`, `fail`, `hold`, `apply_start`, and `apply_finish` require the current lease id and generation. Lease mismatches, stale generations, expired leases, renewal-limit violations, and inconsistent lease rows return exit code 12. Starting changes queue state to `running` and lifecycle state from `open` to `running`. Submitting changes both to review and ends the lease. Release is allowed only before start and returns to `ready`. Fail and hold end the lease and any slots.

Verified by `tests.test_store_queue.OperationTests.test_presented_lease_must_match`, `tests.test_store_queue.OperationTests.test_a_stale_generation_is_refused_after_a_second_claim`, and `tests.test_store_queue_safety.WriteOrderTests.test_the_task_row_changes_with_the_queue_entry`.

Expiry is lazy and happens at the start of the next queue mutation. A dispatched task returns to `ready`; a running task becomes `failed` with lifecycle reason `lease expired`. A backward clock relative to either chain tip fails closed with exit code 8. There is no background expiry process.

Verified by `tests.test_store_queue.OperationTests.test_expiry_is_applied_inside_the_next_operation`, `tests.test_store_queue.OperationTests.test_a_dispatched_lease_that_expires_returns_to_ready`, and `tests.test_store_queue.OperationTests.test_a_clock_earlier_than_the_log_fails_closed`.

## Apply coordination

Only a running task claimed for step `apply` may start apply. The request contains one through 32 repository-relative targets. Targets reject absolute paths, empty, dot or parent components, `.shit`, backslashes, drive prefixes, control or format characters, and unsafe existing components. Unicode NFC normalization and case folding define the slot key. Equal keys and ancestor or descendant keys overlap.

All requested `apply_slots` rows are inserted in the operation's transaction or none are. A conflicting slot returns exit code 4. `apply_finish`, release, expiry, fail, and hold remove the task's slots. Slots carry the lease id and generation and cannot be edited into another lease.

Verified by `tests.test_store_queue.ApplyTests.test_all_or_none_and_overlap_is_refused`, `tests.test_store_queue.ApplyTests.test_canonical_and_ancestor_targets_share_one_slot_identity`, `tests.test_store_queue.ApplyTests.test_every_way_a_lease_ends_drops_the_slots_first`, and `tests.test_store.LeaseSlotTests.test_apply_slots_need_an_apply_step_lease_and_cannot_be_edited`.

Apply slots are advisory. They coordinate callers that declare targets and use this API. They do not calculate a base digest, order contenders by task age or priority, retain a descriptor for the later write, or prevent direct filesystem writes. The point-in-time race after validation is not covered by a test as a complete adversarial guarantee.

## Retry, reopen, and completion

The queue does not automatically retry failed work. A human reopens review, blocked, or failed work. Reopening lands in `waiting` when a dependency is unmet and `ready` otherwise. At or beyond `max_attempts`, reopening a failed task requires an effective accepted human decision recorded after the last failure. Completion requires the normal close evidence and approval checks inside the queue transaction.

Verified by `tests.test_store_queue.OperationTests.test_attempt_limit_needs_a_decision_to_reopen`, `tests.test_store_queue_adapter.RecordRulesTests.test_the_attempt_limit_needs_a_decision_after_the_failure`, and `tests.test_store_queue_adapter.RecordRulesTests.test_complete_proves_the_close_rules_inside_its_transaction`.

The schema accepts `dispatch_failed` and `not_before`, but the public queue adapter has no dispatch-failure operation and does not calculate backoff or consecutive-failure holds. Capability tags, resource capacity, apply priority, base digests, and parallelism metrics are not implemented. Verified by inspection of the public functions in `shit/store_queue.py`; not covered by a test that asserts these absences.

## Crash and ambiguous-commit behavior

Each mutation uses one write transaction. A refused operation rolls back its own work and any lazy maintenance done at its start. A process killed between database statements leaves no partial committed operation. If commit outcome is ambiguous, the adapter retries at most three times with the same idempotency key; a committed first attempt is returned without another write, and an uncommitted first attempt is written once.

Verified by `tests.test_store_queue_safety.OneTransactionTests.test_a_refused_operation_rolls_everything_back_including_maintenance`, `tests.test_store_queue_safety.CrashTests.test_a_kill_at_every_stage_of_every_operation_leaves_nothing_half_written`, and `tests.test_store_queue_adapter.AmbiguousCommitTests.test_a_repeat_after_an_ambiguous_commit_returns_the_first_answer_and_writes_nothing_more`.

Store verification detects broken chains and mismatches among queue state, lifecycle state, leases, and slots. It reports and refuses; it does not reconstruct history. The separate audit export can detect a database older than or divergent from its retained export. A coordinated rollback of both remains undetectable without an external trusted copy or signature.

Verified by `tests.test_store.VerifyTests.test_chain_and_sequence_breaks_are_found_when_the_guards_are_gone` and `tests.test_audit_export.RestoreTests.test_a_restored_older_database_is_refused_by_readers_and_writers`.

## Stored queue facts

The accepted queue kinds are `enqueued`, `ready`, `claimed`, `started`, `renewed`, `released`, `expired`, `dispatch_failed`, `apply_started`, `apply_finished`, `submitted`, `held`, `failed`, `reopened`, `done`, `orphan_removed`, and `graph_changed`. Each kind has a fixed actor, state, required-column, and forbidden-column contract shared by the pure validator and database schema.

Verified by `tests.test_store.SemanticHoleTests.test_each_kind_requires_and_forbids_its_own_columns` and `tests.test_store.SemanticHoleTests.test_every_kind_column_rule_comes_from_the_validator`.
