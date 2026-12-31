# Task router

Run from one trusted working directory so hooks and launchers use the same configuration, usage sample and reservations. The router uses local Python rules and makes no model calls. A recommendation consumes no slot. Admission is a separate operation.

## Configure

Save this example as `shit.toml`. An empty `[router]` table selects all defaults. Both commands accept `--config FILE` for an alternative standalone file or a complete [project configuration](config.md). Relative paths start at the working directory. Keep the file under the project configuration size limit of 8192 bytes.

```toml
[router]
default_class = "implementer"
small_files = 3
small_lines = 100
standard_files = 10
standard_lines = 500
scarce_pool = "scarce"
weekly_cap_pct = 40.0
pace_cap = 1.0
reduce_at_pct = 25.0
max_concurrent_scarce = 2
lead_model = "complex"
activity_path = ".shit/router-activity.jsonl"
telemetry_path = ".shit/router-telemetry.jsonl"

[router.agent_types]
audit-team = "security-review"

[router.tiers]
T0_MECHANICAL = { pool = "local", model = "mechanical", effort = "low" }
T1_SMALL = { pool = "general", model = "small", effort = "low" }
T2_STANDARD = { pool = "general", model = "standard", effort = "medium" }
T3_COMPLEX = { pool = "scarce", model = "complex", effort = "high" }
CYBER_SECURITY = { pool = "cyber", model = "cyber", effort = "high" }

[pace_guard]
pace_file = ".shit/pace.json"
max_age_seconds = 1800
min_elapsed_percent = 14.2857
min_used_percent = 0.0
```

Replace pool and model values with exact deployment identifiers. Keep the cyber pool and model exclusive to security work. A configured `[routing].cyber_model` must agree with the cyber tier. Use a different model identifier for each pool. Negative sizes, negative limits, nonfinite thresholds and unknown settings are rejected.

## Get a recommendation

```sh
shit router --task-class mechanical --target-path src/auth.py
shit router --task-class implementer --file-count 4 --diff-lines 120
shit router --task-class reviewer --effort high --round-number 2 --escalation-proof '{"high_findings":1}'
```

The first example returns T2 at medium effort because the [framework classifier](../shit/frameworks.py) recognizes a boundary. Security reviews always use CYBER_SECURITY. Otherwise, exceeding either standard limit or requesting design or architecture work selects T3. Exceeding either small limit, review work or a security path selects at least T2. Remaining mechanical work uses T0 and ordinary small tasks use T1. Repeat `--target-path` and `--label` for multiple values. The file count is at least the number of supplied paths.

For T0 through T2, high effort requires an explicit operator `--override` or round two or later with evidence. Supply a positive integer `high_findings`, repeated occurrences of the same test identifier in `failed_tests`, or `revert_proof_passed` set to false. The router validates the evidence structure. The caller must obtain evidence from trusted review and test results. An operator flag is a local acknowledgment and provides no authentication.

Class declarations can come from `SHIT_TASK_CLASS`, a line beginning with `class:` in a brief, or the dispatched agent type. Map custom dispatch roles to recognized classes in `[router.agent_types]`. Built-in classes cannot be remapped. Unknown values, duplicate brief declarations and conflicting security classifications fail closed. With no declaration the configured default applies. Use [routing task classes](routing.md) or a supported role such as `implementer`, `reviewer`, `mechanical` or `adversarial-reviewer`.

## Admit and release workers

Publish a fresh JSON object in the configured pace file with numeric `used_percent`, `elapsed_percent` and `updated_at` (Unix seconds). Run `shit pace` to check the reading. The [pace guard](pace-guard.md) calculation floors elapsed time and applies the minimum usage setting. Missing, stale or invalid readings produce null values and prevent new scarce admissions. At either weekly limit the guard denies scarce work. Starting at 25 percent used, the default limit drops from two slots to one. Existing workers continue. Zero slots disables new scarce work.

```sh
shit router --reserve --session example --worker build --model complex
shit router --stop UUID --session example --worker build
```

Use the returned `id` in place of UUID. A standalone launcher can use the Python context manager `shit.router_guard.launch` with validated settings and trusted `used_pct` and `pace` readings to release its slot on exit. Choose one admission path per worker. The CLI reads quota from disk and ignores quota claims in tool events.

A host adapter sends one JSON object on standard input to `shit router --hook`. Exit 2 denies admission. On success, capture the returned reservation array and bind each child to its own session, worker and UUID. Example events follow, one per invocation.

```json
{"session_id":"example","tool_name":"swarm","tool_input":{"action":"add","name":"batch","count":2,"model":"small"}}
{"session_id":"example","tool_name":"SwarmModel","tool_input":{"target":"batch","model":"standard"}}
{"session_id":"example","hook_event_name":"Stop","worker":"batch-1","reservation":"UUID"}
```

Each numbered worker belongs to the exact group. A standalone worker has a null group. Duplicate worker names in a session and ambiguous switches are refused. The target `all` affects only named workers in that session. Anonymous slots require their own UUID and a null worker on Stop. Reservations persist across process exits. Retain the binding for cleanup if a launch fails or a child crashes.

Agent, Task and invoke_subagent events require a known model. For run_workflow use an inline `Script` such as `parallel(agent(model='small'), agent(model='small'))`. The static counter accepts direct calls with literal keyword arguments in a single pool. It reserves all children together. Split mixed pools into separate requests. Dynamic calls, loops, definitions, comprehensions, argument expansion and file-based scripts are refused. No workflow code runs during admission.

## Lead advice and outcomes

Pass a host event to `shit router --advice` with `session_id`, `task_class`, optional `deterministic_tier` and `host.active.modelName` or top-level `modelName`. Missing or conflicting active names suppress advice. At a pace below the cap, complex or unspecified tiers can trigger a suggestion once per session and task-class shift. The helper never changes a model. The hook denies coordinator switches. Only a trusted adapter may supply `approved_by_user=True` to the Python admission function after obtaining explicit approval outside tool input.

```sh
shit router --record-outcome <<'JSON'
{"deterministic_tier":"T2_STANDARD","model":"standard","effort":"medium","escalated":false,"rounds_to_clear":2,"quota_pct_delta":0.4}
JSON
shit pace --report
```

`shit router --report` produces the same grouped counts, escalation rates and average rounds and quota changes. A malformed line invalidates the report. Record outcomes after clearance. Reports do not change routing thresholds.

## Operational safeguards

- Confidentiality. Use a private state directory. Owner-only files store reservation identities, hashed advice keys and outcome metrics. Briefs and workflow source stay out of the ledgers.
- Integrity. A shared 0600 advisory lock serializes admission and atomic replacement. Unsafe links and malformed state fail closed. Protect configuration, host bindings and quota input from workers.
- Availability. Lock waits and file sizes are bounded. A stale reservation can delay work until the host sends the matching Stop. Advice failures stay silent. These checks apply only to integrations that invoke the guard.
