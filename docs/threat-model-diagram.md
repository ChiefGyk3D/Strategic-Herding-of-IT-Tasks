# SHIT threat model diagrams

This is a code-aligned model, not an independent audit. The [source threat model](threat-model.md) is authoritative. The Threat Dragon v2 file is `docs/threat-model/shit.threat-dragon.json`.

## How to read this

Each diagram follows data from an actor through a process to a store. Boxes identify trust regions, and arrows name data crossing them. Select a process to see its threats. Severity follows the source register; Mitigated means controls are present, not that residual risk is eliminated.

The diagrams show caller-controlled input, package operations, and project data as conceptual regions. Queue leases and apply slots reside in SQLite. Apply operations reserve targets; they do not perform external work. Backup orchestration is outside scope. The package does not launch subprocesses; adapters construct command plans for an external caller.

## Why the model is shaped this way

Separate concern diagrams preserve space and make the trust crossings legible. They are conceptual views, not separate security sandboxes. Repository text, model output, paths, configuration and record bodies are untrusted. The local store is not a security boundary against a process running as the same operating-system user. The source model lists the full scope and exclusions.

## Untrusted input and authority

### TM-01: Untrusted text or hostile characters are treated as authority or unsafe terminal text.

**Abuse case:** Untrusted text or hostile characters are treated as authority or unsafe terminal text. Impact: Forged authority or misleading output.

**Prerequisites:** An attacker controls task, issue, evidence, or model text.

**Mitigation:** Text is data, approval requires actor `human`, hostile identifiers and control characters are rejected, and CLI output is ASCII-escaped.

**Verification:** `tests.test_hostile.Hostile.test_injected_text_is_data`; `tests.test_hostile.Hostile.test_hostile_characters_refused_on_create` Files: `tests/test_hostile.py`.

**Residual risk:** A human can still accept misleading content.

**Tracking:** Source register TM-01; diagram work tracked in #152.

### TM-02: A JSON object repeats a key so parsing and validation could use different values.

**Abuse case:** A JSON object repeats a key so parsing and validation could use different values. Impact: State, actor, or identifier confusion.

**Prerequisites:** An attacker supplies JSON input.

**Mitigation:** Strict JSON loading rejects duplicate keys before the value reaches the store.

**Verification:** `tests.test_hostile.Hostile.test_duplicate_keys` Files: `tests/test_hostile.py`.

**Residual risk:** A defect shared by parser and test could remain.

**Tracking:** Source register TM-02; diagram work tracked in #152.

### TM-03: A boolean, float, or unsupported schema version is accepted as the supported integer version.

**Abuse case:** A boolean, float, or unsupported schema version is accepted as the supported integer version. Impact: Semantic confusion and unsafe acceptance.

**Prerequisites:** An attacker supplies versioned JSON input.

**Mitigation:** Version validation requires the exact supported integer value.

**Verification:** `tests.test_hostile.Hostile.test_version_confusion` Files: `tests/test_hostile.py`.

**Residual risk:** A new version requires an explicit migration.

**Tracking:** Source register TM-03; diagram work tracked in #152.

### TM-04: A crafted or replaced path escapes the project or addresses store internals.

**Abuse case:** A crafted or replaced path escapes the project or addresses store internals. Impact: Unauthorized read or write.

**Prerequisites:** An attacker controls a path or can replace a path component.

**Mitigation:** Component-aware containment and descriptor checks refuse traversal, absolute paths, internal paths, and changed filesystem objects at documented check points.

**Verification:** `tests.test_hostile.Hostile.test_path_escape_in_evidence_path`; `tests.test_store.ConfinementTests.test_swapped_inode_between_check_and_open_is_refused` Files: `tests/test_hostile.py`, `tests/test_store.py`.

**Residual risk:** A same-user process can replace objects outside guarded check points.

**Tracking:** Source register TM-04; diagram work tracked in #152.

## Filesystem and execution

### TM-05: A symlink, hard link, FIFO, socket, directory, or device is accepted where a regular confined file is required.

**Abuse case:** A symlink, hard link, FIFO, socket, directory, or device is accepted where a regular confined file is required. Impact: Disclosure, overwrite, blocking, or device access.

**Prerequisites:** An attacker can create filesystem entries in a checked location.

**Mitigation:** Type, ownership, mode, link-count, device, and inode checks refuse prohibited objects.

**Verification:** `tests.test_hostile.Hostile.test_symlinks`; `tests.test_hostile.Hostile.test_hard_links`; `tests.test_hostile.Hostile.test_fifos`; `tests.test_hostile.Hostile.test_sockets_and_directories_and_devices` Files: `tests/test_hostile.py`.

**Residual risk:** Filesystem metadata can change after a documented check point.

**Tracking:** Source register TM-05; diagram work tracked in #152.

### TM-06: Shell syntax in task text is interpreted as a process-launch request.

**Abuse case:** Shell syntax in task text is interpreted as a process-launch request. Impact: Arbitrary command execution.

**Prerequisites:** An attacker controls stored text.

**Mitigation:** The package stores the syntax as data, prints it ASCII-escaped, and contains no process-launch path.

**Verification:** `tests.test_hostile.Hostile.test_cli_whole_flow_with_hostile_text_stays_ascii`; `tests.test_hostile.NetworkDenial.test_nothing_under_the_package_can_launch_a_process` Files: `tests/test_hostile.py`.

**Residual risk:** A future adapter that launches processes needs a separate reviewed boundary.

**Tracking:** Source register TM-06; diagram work tracked in #152.

### TM-07: Package code passes data, arguments, or environment values to a child process.

**Abuse case:** Package code passes data, arguments, or environment values to a child process. Impact: Secret disclosure or command execution.

**Prerequisites:** Package code has a process-launch path.

**Mitigation:** The shipped package contains no process-launch path and statically rejects process-launch imports and call spellings.

**Verification:** `tests.test_hostile.NetworkDenial.test_no_module_imports_network_or_process_code`; `tests.test_hostile.NetworkDenial.test_nothing_under_the_package_can_launch_a_process` Files: `tests/test_hostile.py`.

**Residual risk:** Controls for a future external adapter are outside the shipped package.

**Tracking:** Source register TM-07; diagram work tracked in #152.

### TM-08: Failure output, privacy matches, SQL, paths, or record content reaches model-visible output.

**Abuse case:** Failure output, privacy matches, SQL, paths, or record content reaches model-visible output. Impact: Disclosure of local data.

**Prerequisites:** A command fails or a privacy rule matches.

**Mitigation:** Errors use fixed codes and messages; privacy hits report location rather than matched text.

**Verification:** `tests.test_hostile.Hostile.test_errors_never_echo_input`; `tests.test_privacy.GenericRules.test_each_rule_reports_path_and_line_only` Files: `tests/test_hostile.py`, `tests/test_privacy.py`.

**Residual risk:** Paths and line numbers expose limited metadata.

**Tracking:** Source register TM-08; diagram work tracked in #152.

## Validation and lifecycle

### TM-09: Store verification treats missing, corrupt, or unverifiable state as success.

**Abuse case:** Store verification treats missing, corrupt, or unverifiable state as success. Impact: A required integrity control is bypassed.

**Prerequisites:** A check encounters an unsupported runtime, invalid schema, broken invariant, or unreadable store.

**Mitigation:** Store verification fails closed with exit code 8 and fixed output; mutations use transactions that rollback or report an ambiguous commit.

**Verification:** `tests.test_store_check.ReportTests.test_an_unindexed_task_body_without_a_database_fails_closed`; `tests.test_store.TransactionTests.test_failed_rollback_closes_the_connection_and_fails_closed` Files: `tests/test_store.py`, `tests/test_store_check.py`.

**Residual risk:** Fail-closed behavior can reduce availability.

**Tracking:** Source register TM-09; diagram work tracked in #152.

### TM-10: A model or wrapper records human approval or an accepted approval decision.

**Abuse case:** A model or wrapper records human approval or an accepted approval decision. Impact: Human authority is forged.

**Prerequisites:** An attacker can request a transition or decision with a false actor.

**Mitigation:** Lifecycle and decision validation require actor `human` for approval.

**Verification:** `tests.test_hostile.Hostile.test_only_a_human_can_approve`; `tests.test_hostile.Hostile.test_decision_by_non_human_actor` Files: `tests/test_hostile.py`.

**Residual risk:** Actor labels do not authenticate a physical person.

**Tracking:** Source register TM-10; diagram work tracked in #152.

### TM-11: Oversized or deeply nested input exhausts local resources.

**Abuse case:** Oversized or deeply nested input exhausts local resources. Impact: Local denial of service.

**Prerequisites:** An attacker supplies records, evidence, graphs, targets, or exports.

**Mitigation:** Byte, depth, graph, target, and export limits fail with bounded errors before unbounded processing.

**Verification:** `tests.test_hostile.Hostile.test_depth_and_size_limits`; `tests.test_hostile.Hostile.test_oversize_evidence_and_records` Files: `tests/test_hostile.py`.

**Residual risk:** Many individually valid operations can still consume disk.

**Tracking:** Source register TM-11; diagram work tracked in #152.

### TM-12: Lifecycle or database event history is illegal, reordered, deleted, edited, or detached from current state.

**Abuse case:** Lifecycle or database event history is illegal, reordered, deleted, edited, or detached from current state. Impact: Controls are bypassed or audit history is misleading.

**Prerequisites:** An attacker can submit invalid history or modify the database.

**Mitigation:** Actor and transition rules, append-only triggers, sequence and hash chains, replay, and store verification fail closed.

**Verification:** `tests.test_hostile.Hostile.test_forged_history_and_events`; `tests.test_hostile.Hostile.test_chain_matches_independent_recomputation`; `tests.test_hostile.Hostile.test_reordered_deleted_edited_events` Files: `tests/test_hostile.py`.

**Residual risk:** A same-user attacker can rebuild the database and audit export together.

**Tracking:** Source register TM-12; diagram work tracked in #152.

### TM-13: Unknown fields carry hidden or future semantics past the current reader.

**Abuse case:** Unknown fields carry hidden or future semantics past the current reader. Impact: Confused-deputy behavior.

**Prerequisites:** An attacker adds fields to versioned input.

**Mitigation:** Schemas reject unknown fields at every validated object level.

**Verification:** `tests.test_hostile.Hostile.test_unknown_field_in_nested_object` Files: `tests/test_hostile.py`.

**Residual risk:** Legitimate fields require a coordinated version change.

**Tracking:** Source register TM-13; diagram work tracked in #152.

### TM-14: A mutation commits only part of its task, event, queue, lease, graph, or slot changes.

**Abuse case:** A mutation commits only part of its task, event, queue, lease, graph, or slot changes. Impact: Inconsistent state and unreliable evidence.

**Prerequisites:** A process is interrupted or storage fails during a mutation.

**Mitigation:** Related SQLite changes run in one write transaction and rollback on failure; ambiguous commits are reconciled by idempotency key.

**Verification:** `tests.test_store_queue_safety.OneTransactionTests.test_every_operation_is_exactly_one_write_transaction`; `tests.test_store_queue_safety.CrashTests.test_a_kill_at_every_stage_of_every_operation_leaves_nothing_half_written` Files: `tests/test_store_queue_safety.py`.

**Residual risk:** A commit can be durable while its acknowledgement is lost.

**Tracking:** Source register TM-14; diagram work tracked in #152.

## Queue and leases

### TM-15: Two workers claim the same task.

**Abuse case:** Two workers claim the same task. Impact: Duplicate work.

**Prerequisites:** Concurrent claim transactions target one ready task.

**Mitigation:** SQLite write serialization, task-state checks, and one live lease row give one winner.

**Verification:** `tests.test_store_queue_safety.RaceTests.test_two_processes_claiming_one_task_have_exactly_one_winner` Files: `tests/test_store_queue_safety.py`.

**Residual risk:** External side effects outside the store are not serialized.

**Tracking:** Source register TM-15; diagram work tracked in #152.

### TM-16: The supplied clock moves backward or far forward.

**Abuse case:** The supplied clock moves backward or far forward. Impact: Leases expire incorrectly or history is reordered.

**Prerequisites:** A caller supplies a time inconsistent with stored chain tips.

**Mitigation:** Queue operations reject backward time; lease lifetime and renewal ceilings bound stored leases.

**Verification:** `tests.test_store_queue.OperationTests.test_a_clock_earlier_than_the_log_fails_closed`; `tests.test_store.LeaseConsistencyTests.test_total_lifetime_and_renewal_count_are_capped` Files: `tests/test_store.py`, `tests/test_store_queue.py`.

**Residual risk:** A forward jump can expire non-apply work early.

**Tracking:** Source register TM-16; diagram work tracked in #152.

### TM-17: A forged, copied, or stale lease is presented.

**Abuse case:** A forged, copied, or stale lease is presented. Impact: Work advances without the current claim.

**Prerequisites:** An attacker guesses or reads lease data.

**Mitigation:** A 128-bit lease id and generation must match the current lease row and latest claim.

**Verification:** `tests.test_store_queue.OperationTests.test_presented_lease_must_match`; `tests.test_store_queue.OperationTests.test_a_stale_generation_is_refused_after_a_second_claim` Files: `tests/test_store_queue.py`.

**Residual risk:** A same-user process that reads the bearer value can use it.

**Tracking:** Source register TM-17; diagram work tracked in #152.

### TM-18: A dependency cycle, self-edge, dangling edge, or invalid graph update is accepted.

**Abuse case:** A dependency cycle, self-edge, dangling edge, or invalid graph update is accepted. Impact: Tasks wait forever or readiness is wrong.

**Prerequisites:** A caller submits invalid dependency changes.

**Mitigation:** Graph validation rejects missing nodes and cycles; graph proof and edge changes commit atomically with queue history.

**Verification:** `tests.test_dependencies.Cycles.test_add_refuses_self_two_node_and_long_cycles_without_change`; `tests.test_store_queue_safety.WriteOrderTests.test_a_graph_change_writes_its_edges_and_its_entry_together` Files: `tests/test_dependencies.py`, `tests/test_store_queue_safety.py`.

**Residual risk:** A valid but incorrect edge can still stall work.

**Tracking:** Source register TM-18; diagram work tracked in #152.

### TM-19: A completed task is reopened, its id is reused, or an older store is restored.

**Abuse case:** A completed task is reopened, its id is reused, or an older store is restored. Impact: Closed work or history is rewritten.

**Prerequisites:** A caller requests an illegal transition or restores old state.

**Mitigation:** Done-state rules reject reopening and reuse; the separate verified audit export detects an older or divergent database.

**Verification:** `tests.test_store.TransitionTests.test_reopen_and_done_rules`; `tests.test_audit_export.RestoreTests.test_a_restored_older_database_is_refused_by_readers_and_writers` Files: `tests/test_audit_export.py`, `tests/test_store.py`.

**Residual risk:** Rolling back the database and export together is not detected.

**Tracking:** Source register TM-19; diagram work tracked in #152.

### TM-20: An expired or superseded worker submits with an old generation.

**Abuse case:** An expired or superseded worker submits with an old generation. Impact: Stale output overwrites a newer attempt.

**Prerequisites:** A lease expires or a later claim wins.

**Mitigation:** Every lease-bearing operation matches the current id and generation; expiry removes the old lease and apply slots transactionally.

**Verification:** `tests.test_store_queue.OperationTests.test_a_stale_generation_is_refused_after_a_second_claim`; `tests.test_store_queue_safety.WriteOrderTests.test_the_lease_ends_after_its_slots_and_after_the_entry` Files: `tests/test_store_queue.py`, `tests/test_store_queue_safety.py`.

**Residual risk:** Side effects already made outside the store are not undone.

**Tracking:** Source register TM-20; diagram work tracked in #152.

## Apply and recovery

### TM-21: Two apply operations reserve overlapping targets, or a target path is unsafe.

**Abuse case:** Two apply operations reserve overlapping targets, or a target path is unsafe. Impact: Lost updates or unsafe filesystem access.

**Prerequisites:** Concurrent apply claims name overlapping or hostile targets.

**Mitigation:** Normalized targets are reserved all-or-none in SQLite apply slots; acquisition refuses overlap and unsafe existing path components.

**Verification:** `tests.test_store_queue.ApplyTests.test_all_or_none_and_overlap_is_refused`; `tests.test_store_queue_adapter.FlowTests.test_apply_targets_refuse_existing_symlinks_and_hard_links` Files: `tests/test_store_queue.py`, `tests/test_store_queue_adapter.py`.

**Residual risk:** Slots are advisory and do not bind a later write to the checked inode.

**Tracking:** Source register TM-21; diagram work tracked in #152.

### TM-22: Generated queue text or a report is treated as authoritative queue state or executable instruction.

**Abuse case:** Generated queue text or a report is treated as authoritative queue state or executable instruction. Impact: Forged readiness or injected instructions.

**Prerequisites:** An attacker edits generated or untrusted text.

**Mitigation:** Retired with the file protocol (removed in C7 phase 2): queue state now comes from verified SQLite rows and chains, and the store does not read the former queue file.

**Verification:** `tests.test_store.VerifyTests.test_a_consistent_store_has_no_findings` covers the current source of truth. Files: `tests/test_store.py`.

**Residual risk:** Other tools must continue to treat reports as data.

**Tracking:** Source register TM-22; diagram work tracked in #152.

### TM-23: A worker renews a lease indefinitely.

**Abuse case:** A worker renews a lease indefinitely. Impact: Starvation and denial of service.

**Prerequisites:** A worker can renew a live lease.

**Mitigation:** Lease duration and renewal count are capped.

**Verification:** `tests.test_store.LeaseConsistencyTests.test_total_lifetime_and_renewal_count_are_capped`; `tests.test_store.LeaseConsistencyTests.test_renewal_count_ceiling` Files: `tests/test_store.py`.

**Residual risk:** A worker can hold work for the bounded lease duration.

**Tracking:** Source register TM-23; diagram work tracked in #152.

### TM-24: A crash leaves a half-written mutation or inconsistent lease or apply-slot state.

**Abuse case:** A crash leaves a half-written mutation or inconsistent lease or apply-slot state. Impact: Tasks remain stuck or sources of truth disagree.

**Prerequisites:** A process stops during a queue operation.

**Mitigation:** The file-protocol pending files and lock directories are retired with the file protocol (removed in C7 phase 2); SQLite transactions leave no half-written mutation, and verification detects inconsistent rows.

**Verification:** `tests.test_store_queue_safety.CrashTests.test_a_kill_at_every_stage_of_every_operation_leaves_nothing_half_written`; `tests.test_store.VerifyTests.test_slot_without_a_live_apply_lease` Files: `tests/test_store.py`, `tests/test_store_queue_safety.py`.

**Residual risk:** SQLite and the filesystem can still fail outside their documented guarantees.

**Tracking:** Source register TM-24; diagram work tracked in #152.
