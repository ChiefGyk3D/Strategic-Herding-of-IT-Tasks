# Configuration reference

Start with [Configure a project](configuration.md) to choose the right file for a project, launcher or broker.

Settings live in `config.toml` at the project root. The file is optional for the task and record commands: without it every default below applies. The template is `templates/config.toml` (`shit assets export templates .`).

The whole file is checked on every command that reads settings, by `shit/config.py`. An unknown key or table, a wrong type, a duplicate key, a value that is out of range or a placeholder such as `<owner/repo>` left unfilled is refused with exit 3. A file over 8192 bytes is refused with exit 7 before it is parsed. Error messages are fixed strings and never repeat the rejected value. Exit codes are in [exit-codes.md](exit-codes.md).

"Used by" says which part of this edition reads the value today. Where it says "validated only", the key is checked and kept for future use and no command changes behavior because of it yet.

## Lease broker

`shit lease` uses a separate `[leases]` table in `shit.toml`. Use a trusted absolute path with `--config`. Clients default to `./shit.toml`. Keep the broker copy private to its service account. Clients need only `socket_path` and `broker_uid` under `[leases]`. The optional client `timeout_seconds` defaults to 120 (1 through 600). Use different UIDs for the broker, granting operator and caller.

For `shit overflow`, add the [repository classes, provider settings and optional per-lease budgets](overflow.md) to the broker's private `shit.toml`. Clients use the same socket settings as `shit lease`. The prepaid policy in the project's `config.toml` remains separate.

Set `data_class` under `[repos."owner/repo"]` or `[dlp.repos."owner/repo"]` in the broker file. The broker derives `owner/repo` from the lease issue `owner/repo#N`. The stricter entry wins if both apply. A missing or unknown class defaults to `private`. This blocks overflow until the operator classifies the repository, so a caller cannot authorize disclosure by labeling a prompt public. See [how the broker classifies a request](overflow.md#how-the-broker-classifies-a-request).


Example broker configuration (replace the example UIDs and paths with local values)

```toml
[leases]
socket_path = "/run/lease-broker/approval.sock"
broker_uid = 2101
operator_uid = 2102
caller_uid = 2103
store_path = "/var/lib/lease-broker/leases"
allowed_scopes = ["api-overflow", "branch-push"]
max_ttl_seconds = 43200
signer = "external"
helper = "/opt/lease-broker/bin/keychain-signer"
```

The [signer guide](key-approval-ux.md) describes the helper contract and the `fido2` alternative with `key`, `allowed_signers`, `principal` and optional `firmware`. Use absolute paths. Protect configuration files and their parent directories from other writers. Keep the socket directory separate from the private store. Give the operator and caller group access to the socket (0660) and traversal permission on its directory. Neither needs write permission on that directory.

The example shows the defaults for `allowed_scopes` and `max_ttl_seconds`. The optional `signer_timeout_seconds` limits each signer invocation (default 20, range 1 through 600). For OpenSSH, `ssh_keygen` selects an absolute executable path.

Run `shit lease serve --config /etc/lease-broker/shit.toml` as the configured broker UID on Linux with Unix socket peer credentials (`SO_PEERCRED`). The broker needs an existing parent directory for the store and creates its private store directory on first use. Restart the broker to load policy changes. See [task-scoped leases](approval.md#task-scoped-leases) for the grant and debit workflow.

## Top level

| Key | Default | Effect |
|---|---|---|
| `schema_version` | none, required | Must be the integer `1`. Any other value is refused. |

## `[approval]`

| Key | Default | Effect |
|---|---|---|
| `no_key_ack_days` | `90` | Integer from 1 to 365; expiry duration for a no-key acknowledgement. See [Approval tier record](approval.md). |
| `non_interactive` | `false` | Set to `true` for unattended runs. Even with a terminal, `shit approval acknowledge-no-key` immediately refuses the request and writes a JSON handoff to stderr without prompting or recording an acknowledgement. |
| `prompt_timeout_seconds` | `60` | Integer from 1 to 300. Limits how long the interactive no-key acknowledgement waits for input. A timeout leaves the request unapproved. |

## `[queue_providers]`

| Key | Default | Effect |
|---|---|---|
| `instances` | none | Up to 64 unique instance names, each a lowercase ASCII slug of 1–64 characters (`[a-z0-9][a-z0-9-]{0,63}`). Order is preserved; names are not normalized. |
| `caps` | none | Optional table mapping configured instance names to integer caps from 0 to 1000. A cap of zero refuses every new claim; an instance without a cap is unlimited. |

Caps are enforced from stage 4. A missing cap means unlimited; leave it out for unlimited.
A cap of 0 refuses every new claim for that instance.
Once any cap is set, a claim without a provider is refused for AI and script workers.

For example, `[queue_providers]` may contain `instances = ["worker-a"]`, followed by
`[queue_providers.caps]` and `worker-a = 2`. An absent section defines no instances or caps.
A cap coordinates cooperating callers sharing one store and using the same policy; it does not
authenticate a provider, and separate stores do not share a limit. When any cap is configured,
AI and script claims must name a provider. Human claims omit it. Existing unidentified
non-human leases block new capped claims until they end.
The proposed reviewer-provider registry is separate pending a design decision on unification.

## `[project]`

| Key | Default | Effect |
|---|---|---|
| `name` | none, required | Lowercase slug naming the project. Validated only. |

## `[tracker]`

| Key | Default | Effect |
|---|---|---|
| `repository` | none, required | Issue tracker reference as `owner/repo`. Validated only. |
| `host` | the GitHub CLI's default host | Optional host name of a self-hosted code host (no scheme, port or path). Used by `shit threads --config`, see [threads.md](threads.md). |

## `[roles]`

| Key | Default | Effect |
|---|---|---|
| `names` | `implementer`, `reviewer`, `researcher`, `planner` | Role names a brief may use: lowercase slugs, no duplicates, 1 to 16. Counted against `listed_roles_max` by `shit check`. |

## `[review]`

| Key | Default | Effect |
|---|---|---|
| `destination` | none, required | Plain text, at most 500 characters: who reviews and where the report goes. Validated only. |

## `[storage]`

| Key | Default | Effect |
|---|---|---|
| `root` | none, required | Must be exactly `.shit`, so state can never be redirected outside the project. |

## `[worktree]`

| Key | Default | Effect |
|---|---|---|
| `root` | none, helper disabled | Absolute directory outside the repository. Use a single leading slash and no empty, `.` or `..` components. |
| `mode` | `"0700"` | Use `"0700"` for owner-only access or `"0750"` for group read and traversal. Both values must be quoted. |

See the [worktree guide](worktree.md) for a configuration example, the
`shit-worktree add AGENT BRANCH` command and the Linux user private group
checks for a `0775` ancestor. The helper applies `mode` to the checkout.
Missing parent directories get `0700`. Existing parent permissions stay unchanged.

Git runs with a `0077` umask by default or `0027` for `"0750"`. Choose `"0750"` only
if the owning group may read the checkout and can traverse the existing parent directories.
It refuses to reuse a destination, ignores Git environment overrides and disables Git hooks.
It rejects repositories with local Git filters, includes, `credential.helper`,
`core.fsmonitor`, `core.hooksPath`, `core.sharedRepository`, `core.sshCommand` or
`core.worktree`. After a failed checkout, check for a remaining branch or partial
checkout before retrying. The helper leaves nonempty directories intact.

## `[log]`

| Key | Default | Effect |
|---|---|---|
| `file` | none, required (template: `.shit/events.jsonl`) | Log file path. Must stay under `.shit/` and contain no `..`. Validated only. |

## `[privacy]`

| Key | Default | Effect |
|---|---|---|
| `scan` | `true` | `true` or `false`. Fails closed: absent means on. Validated only; `shit privacy-scan` always scans when you run it, see [privacy-scan.md](privacy-scan.md). |

Today, privacy and DLP checks combine `[dlp]` (3-axis decoupled DLP policy enforced by `shit dispatch-check` and `shit doctor`), `[privacy] scan` (validated only in `config.toml`; `shit privacy-scan` and the optional `shit init --hooks` pre-commit hook always run when invoked), `[dispatch_check] privacy_scan` (enforced fail-closed on worker briefs by `shit dispatch-check` and optionally `shit run`), `SHIT_DENY_FILE` (user-owned mode `0600` private deny list checked by `shit privacy-scan`, `[local_model]`, and `[overflow]`), and `[overflow] allowed_sensitivity` (fixed to `["public"]`). See [`[dlp]`](#dlp) below.

## `[local_model]`

| Key | Default | Effect |
|---|---|---|
| `context_tokens` | none, required | `32768` or `65536`. Must match the window the local server actually loaded. Ollama receives `num_ctx` on each call. See [local-models.md](local-models.md). |
| `enabled` | `false` | Validated only; **ignored from this file**. The tier is turned on only by the user's environment variable `SHIT_LOCAL_MODEL_ENABLED=1` (see [Environment variables](#environment-variables)). A repository that sets it gets no model call and a visible note (below). Off means nothing is ever sent and no connection is made. A file that sets `true` is accepted and ignored (a wrong type is still refused with exit 3). |
| `endpoint` | `""` | Validated only; **ignored from this file**. Set the server base URL in your environment using `SHIT_LOCAL_MODEL_ENDPOINT` or the per-node variables below. Plain `http` or `https`; no user name, password, query or fragment. A repository is not trusted and could aim the text at any service on this machine or elsewhere, so the exact host and port must also be listed by you in `SHIT_LOCAL_MODEL_HOSTS`, or the call is refused (`endpoint-not-trusted`). Nothing is trusted by default, not even loopback. The client skips DNS. It connects to IPv4 loopback for the reserved loopback alias and keeps the alias in the Host header and for TLS certificate verification. It refuses every other name, even if listed. For TLS to a listed address, the certificate must name that IP address. |
| `model` | `""` | Model name as the server knows it (letters, digits, `.`, `_`, `:`, `/`, `-`; up to 100 characters). Each node must specify or inherit a model. Without nodes or a model the tier stays off. |
| `backend` | `"ollama"` | Choose `ollama`, `llama-cpp` or `llama-swap`. |
| `nodes` | `[]` | Up to 16 ordered `[[local_model.nodes]]` tables. An empty list uses the single server. |
| `allow_cleartext` | `false` | Validated only; **ignored from this file**. Plain `http` to a host other than this machine is refused unless the user's `SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT=1` is set. Text then crosses the network unencrypted. |
| `timeout_seconds` | `30` | Integer from 1 to 300. Base wall-clock limit for a request, including connection, headers and body. |
| `cold_load_timeout_seconds` | `0` | Integer from 0 to 3600. Allow extra time to load a model. Zero uses the base timeout. |
| `ram_offload_timeout_seconds` | `0` | Integer from 0 to 3600. Allow extra time for inference using system RAM. Zero uses the base timeout. |
| `thinking_off` | `false` | Set to `true` to request that llama-cpp or llama-swap disable thinking. Ollama ignores this setting. |
| `unload_path` | `""` | Optional llama-swap POST route `/api/models/unload/<model>`. The final segment must match the effective model exactly and satisfy `[A-Za-z0-9][A-Za-z0-9._:-]{0,99}`. Empty disables the route. |
| `max_prompt_bytes` | `16384` | Integer from 1 to 1048576. Larger text is never sent. Must not exceed `context_tokens` minus `max_output_tokens`. |
| `max_response_bytes` | `65536` | Integer from 1024 to 1048576. The most reply bytes read; more is refused. |
| `max_output_tokens` | `512` | Integer from 16 to 4096. Sent as `num_predict` to Ollama or `max_tokens` to the other backends. A reply cut at this limit is refused. |

Generation uses the largest of the three timeouts. All pool probes share the top-level `timeout_seconds` budget. Each probe request is also capped by the node's `timeout_seconds`. Explicit unload uses the node's `timeout_seconds`. No model is unloaded automatically.

Each node needs a unique `id` matching `[A-Z][A-Z0-9_]{0,31}`. It inherits `model`, `backend`, all three timeouts, `thinking_off` and `unload_path` from `[local_model]` unless it sets them explicitly. No other node keys are accepted. See [local models](local-models.md) for examples.

The settings that grant trust come from your environment, never from the repository: whether the tier is on, the endpoint, which host and port are trusted, and the cleartext opt-in. `context_tokens`, `model` and the limits may be set in the file. If the file sets `enabled`, `endpoint` or `allow_cleartext` to anything but its default, the value is not used, and in `mode = "local"` `shit digest` prints one fixed line on standard error naming the keys (never the values). Unless you enabled the tier yourself, the header says `requested=local fallback=repo-settings-ignored` and nothing is sent.

Before anything is sent, the text and the raw input it was made from are scanned for secret patterns and, when `SHIT_DENY_FILE` is set, for your deny-file terms; a hit, or a deny file that cannot be read, sends nothing (`sensitive-text`).

The tier is used only by commands that say so (today `shit digest` with `mode = "local"`), and any refusal or failure leaves that command's plain result. See [the design](design/local-model-tier.md).

## `[limits]`

Optional. With no `[limits]` table nothing is measured.

| Key | Default | Effect |
|---|---|---|
| `instruction_max_bytes` | not set | Largest size in bytes of each instruction file at the project root, 1 to 10000000. Checked by `shit check`. |
| `listed_roles_max` | not set | Largest number of names in `[roles] names`, 1 to 10000000. Checked by `shit check`. |
| `on_exceed` | `warn` | `warn` prints a warning and exits 0; `fail` exits 7. |

## `[store]`

| Key | Default | Effect |
|---|---|---|
| `backend` | `sqlite` | The only accepted value. The removed `files` value is refused. See [store.md](store.md). |
| `busy_timeout_ms` | `60000` | How long a write waits for the store lock, 0 to 600000 milliseconds. 0 fails at once. A wait that runs out is exit 13 (`store busy`), safe to retry. Used by every task, record, queue and idle command. |

## `[model_output]`

Limits for the shared validator of model replies ([model-output-validation.md](model-output-validation.md)). Validated only, because this edition has no model-output caller yet.

| Key | Default | Effect |
|---|---|---|
| `max_bytes` | `65536` | UTF-8 bytes accepted before parsing, 1 to 10000000. |
| `max_depth` | `20` | Nesting depth accepted in parsed JSON, 1 to 100. |
| `allow_links` | `false` | Whether text fields may contain links. |
| `allow_markup` | `false` | Whether text fields may contain HTML or Markdown that renders. |
| `on_reject` | `block` | `block` or `flag`. Both reject the text; `flag` also counts and logs the reason. There is no allow-through mode. |

## `[idle]`

Used by `shit ready` and `shit idle check`; see [idle-policy.md](idle-policy.md). Nothing polls: the check runs when a hook or a person calls it.

| Key | Default | Effect |
|---|---|---|
| `dispatch` | `false` | Run one bounded dispatch pass when the idle verdict finds ready work and no live workers. |
| `mode` | `warn` | `off` does nothing, `warn` prints one line when workers are free and work is ready, `block` also asks the caller to hold the end of a turn (only when the caller passes `--owner-answered`). |
| `capacity` | `6` | Worker capacity, 1 to 1000. Idle means fewer live workers than this and at least one ready task. |
| `min_gap_seconds` | `300` | A block is suppressed while the previous block is newer than this, 0 to 86400. |
| `max_blocks_per_hour` | `3` | At most this many blocks in any hour, 0 to 1000. 0 never blocks. |
| `source` | `queue` | Where ready work comes from: `queue` (the SQLite queue) or `file`. Idle dispatch requires `queue`. |
| `ready_file` | none | Required when `source` is `file`. A path under `.shit/` holding `{"ready": ["task-id"], "workers": 0}`. |
| `message` | `dispatch ready work before ending the turn` | Wording after the counts, one line, at most 500 characters, no record text. |

## `[yardstick]`

Weights for `shit yardstick --config config.toml` ([yardstick.md](yardstick.md)). The report multiplies each event count by its weight and sums them into effort points. Points are an estimate that you tune, not a measurement. Each key is an integer from 0 to 1000 and defaults to `1`.

| Key | Event counted |
|---|---|
| `task_created` | tasks created |
| `state_transition` | task moves |
| `brief_recorded` | briefs recorded |
| `report_recorded` | reports recorded |
| `decision_recorded` | decisions recorded |
| `evidence_recorded` | evidence recorded |
| `review_recorded` | reviews recorded |
| `command_failed` | commands that failed |

## `[router]`

The [task router](router.md) reads `shit.toml` by default. Use `--config config.toml` to share project settings. Its tier tables map task sizes to pool, model and effort. The same file controls concurrency, weekly thresholds, local state paths and the advisory lead target. The optional `[pace_guard]` table supplies the weekly input and damping settings.

| Keys | Defaults | Purpose |
|---|---|---|
| `default_class`, `agent_types` | `implementer`, empty map | Class for undeclared work and mappings from dispatch roles to known classes. |
| `small_files`, `small_lines`, `standard_files`, `standard_lines` | 3, 100, 10, 500 | Exceeding either file or line threshold raises the minimum tier. |
| `tiers` | [Five built-in tiers](router.md#configure) | Set each tier's `pool`, `model` and `effort`. Keep the cyber tier exclusive to security work. |
| `scarce_pool`, `max_concurrent_scarce`, `reduce_at_pct` | `scarce`, 2, 25 | Limit concurrent reservations and reduce capacity as weekly use rises. |
| `weekly_cap_pct`, `pace_cap` | 40, 1 | Stop new scarce admissions at either limit. |
| `lead_model` | `complex` | Model suggested by `shit router --advice`. |
| `activity_path`, `telemetry_path` | `.shit/router-activity.jsonl`, `.shit/router-telemetry.jsonl` | Shared reservations and outcome records, respectively. |

## `[routing]`

Optional task-to-model routing; routing is off when the table is absent. Names are identifiers you define, not built-in providers. The resolver is a library used by adapters and is described in [routing.md](routing.md).

| Key | Default | Effect |
|---|---|---|
| `models` | `[]` | Every model name used elsewhere in the table must be listed here. |
| `local_models` | `[]` | Models that run locally. Each must be in `models`. |
| `cyber_model` | none | The operator-named model for security work. Must be in `models`, cannot be gated, and a security route must use exactly this id. It is refused for every non-security task class. |
| `gated_models` | `{}` | Table of model name to reason. These are returned only as ask-first suggestions, never automatic choices. |
| `pace_threshold` | none | Non-negative number. When current pace is strictly above it, `pace_models` replaces the primary list. With none, pace switching is off. |
| `web_read_roles` | `[]` | Role slugs allowed to use `web-read`; an empty list refuses it. |
| `live_host_roles` | `[]` | Role slugs allowed to use `live-host`; an empty list refuses it. |
| `no_network_models` | `[]` | Models whose worker has no network. Each must be in `models`; a `live-host` route listing one is refused. |
| `tasks` | `{}` | One sub-table per task class, `[routing.tasks.CLASS]`, described below. |

### Task route keys

| Key | Default | Effect |
|---|---|---|
| `models` | `[]` | Primary models for the class. Each must be listed in `[routing] models`. |
| `fallbacks` | `[]` | Models ordered after the primary (or pace) models. |
| `pace_models` | `[]` | Models that replace the primary list when current pace is above `pace_threshold`. |
| `evidence` | none | Optional text noting the evidence for the route, at most 500 characters. |

## Environment variables

Trust-granting settings and operator overrides live in the user's environment, outside any repository.

| Variable | Effect |
|---|---|
| `SHIT_TASK_CLASS` | Task class supplied by the trusted launcher for [router admission](router.md#admit-and-release-workers). |
| `SHIT_DENIAL_BREAKER` | Select `report` or `enforce` for the [review gate](review-gate.md). Set thresholds with `SHIT_DENIAL_BREAKER_STREAK`, `SHIT_DENIAL_BREAKER_WINDOW` and `SHIT_DENIAL_BREAKER_WINDOW_DENIALS`. |
| `SHIT_STATE_DIR` | Base directory for denial breaker state when no explicit breaker directory is set. |
| `SHIT_APPROVED_TOOLS`, `SHIT_TOOLS_CACHE` | Local manifest and advisory cache for [tool verification](tools-verify.md). |
| `SHIT_DENY_FILE` | Path of the private deny list for `shit privacy-scan`, `[local_model]`, and `[overflow]`, used when `--deny-file` is not given. See [privacy-scan.md](privacy-scan.md). |
| `SHIT_LOCAL_MODEL_ENABLED` | Exactly `1` turns the local model tier on (see `[local_model]`). Any other value, or unset, leaves it off. |
| `SHIT_LOCAL_MODEL_ENDPOINT` | The base URL for a single server when there are no nodes. |
| `SHIT_LOCAL_MODEL_ENDPOINT_<ID>` | The base URL for the node with the matching `id`. For example, `id = "PRIMARY"` uses `SHIT_LOCAL_MODEL_ENDPOINT_PRIMARY`. Each endpoint still needs a matching entry in `SHIT_LOCAL_MODEL_HOSTS`. |
| `SHIT_LOCAL_MODEL_HOSTS` | Comma-separated `host:port` entries you trust, exact: an IP address or `localhost`, and the port (IPv6 in brackets, for example `[::1]:11434`). The endpoint must match one entry on host and port. An entry without a port, or with another name, trusts nothing. |
| `SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT` | Exactly `1` allows plain `http` to a host other than this machine. |
| `SHIT_OVERFLOW_*` | Operator grants for `[overflow]`: `ENABLED`, `ENDPOINT`, `MODEL`, `ALLOWED_MODELS`, `CREDENTIAL_REF`, `ALLOWED_SENSITIVITY`, `MAX_REQUEST_COST_MICROUNITS`, `PRICE_MICROUNITS`, and optional uppercase cap overrides (`MAX_PROMPT_BYTES`, `MAX_RESPONSE_BYTES`, `MAX_OUTPUT_TOKENS`, `TIMEOUT_SECONDS`). See [overflow.md](overflow.md). |
| `SHIT_CONTEXT_ROT_STATE_DIR` | Operator-selected private state directory for `shit context-rot`. See [context-rot.md](context-rot.md). |
| `SHIT_HOOK_STRICT` | Exactly `1` makes the optional `shit init --hooks` pre-commit hook fail with a non-zero exit code on privacy scan hits or scan errors. See [hooks.md](hooks.md). |
| `SHIT_REVIEW_GATE_BROKER` | Exactly `1` enforces read-only broker verification mode in `scripts/review_gate_run.py` and rejects `--record`. See [review-gate.md](review-gate.md). |
| `SHIT_APPROVAL_KEYS_DIR` | Default owner-only key roster directory for `tools/approval_keys.py` when `--dir` is omitted. |
| `SHIT_NON_INTERACTIVE` | Set `SHIT_NON_INTERACTIVE=1` to refuse `shit approval acknowledge-no-key` without a prompt, even without a project configuration file. This switch can only deny a request. It cannot turn off `[approval].non_interactive` or grant approval. |
| `SHIT_ASKPASS_TIMEOUT` | Askpass prompt timeout in whole seconds (`5` to `300`) for `tools/approval_askpass.py`. |
| `SHIT_ASKPASS_CONTEXT` | Optional sanitized prompt context string (up to 300 characters) passed to `tools/approval_askpass.py`. |

These are the user-controlled places for trust and runtime overrides, outside any repository.

## `[pace_guard]`

Optional advisory hook; see [pace-guard.md](pace-guard.md).

| Key | Default | Effect |
|---|---|---|
| `enabled` | `false` | Enable decisions. |
| `shift_threshold` | `1.0` | Minimum pace for shift. |
| `lean_threshold` | `2.0` | Minimum pace for lean. |
| `hard_threshold` | `3.0` | Minimum pace for hard. |
| `lockdown_threshold` | `4.0` | Minimum pace for lockdown. Thresholds must strictly increase and be non-negative finite numbers. |
| `shiftable_classes` | implementer classes, internal-text, review-non-security | Eligible routing classes. Security and design-and-judgment are always excluded. |
| `log_path` | `.shit/pace-guard.jsonl` | Confined decision log path. |
| `pace_file` | none | Optional JSON source under `.shit/`; must resolve to a different path from `log_path`. |
| `log_max_bytes` | `1048576` | Maximum log size in bytes (1 to 10000000). Logging stops at the cap; advice continues. Existing logs must have owner-only permissions. |
| `max_age_seconds` | `1800` | Maximum age of the source in seconds, an integer from 0 to 10000000. |
| `min_elapsed_percent` | `14.2857` | Lower clamp on the effective elapsed percent used for post-reset pace damping (0 to 100). |
| `min_used_percent` | `0.0` | Minimum used percent floor; below it, pace reads `0.0` (0 to 100). |

## `[context_rot]`

The [context monitor](context-rot.md) advises when to hand off a session or compact its context.

| Key | Default | Effect |
|---|---|---|
| `enabled` | `false` | Read Stop events and evaluate both policies. |
| `warn_first` | `true` | Warn before suggesting an action. |
| `consecutive_hits` | `2` | Distinct observations required in a row (1 to 100). |
| `cooldown_seconds` | `900` | Minimum interval between messages per policy (0 to 604800). |
| `max_scan_bytes` | `1048576` | Transcript tail size in bytes (1 to 8388608). |
| `scan_timeout_ms` | `100` | Transcript scan budget in milliseconds (1 to 1000). |

`[context_rot.split]` defaults to `signals = ["turns"]` and `[context_rot.compact]` to `signals = ["context_tokens"]`. Each accepts a nonempty list of distinct signals. Default thresholds are `turns` 120, `compactions` 2, `elapsed_minutes` 240, `context_tokens` 120000, `context_percent` 80 and `transcript_bytes` 1048576.

Set `weights` and `thresholds` as lists in signal order or tables keyed by every selected signal. Values must be positive. Weights default to equal shares and must sum to 1. Each signal contributes its weight times the fraction of its threshold reached, capped at its weight. Scores must satisfy `0 <= reset_score < warn_score <= suggest_score <= 1`. Defaults are 0.4, 0.6 and 0.8 respectively.

Optional `[context_rot.schema]` configures JSONL transcript extraction for alternate or custom clients. Dotted field paths accept 1 to 8 `[A-Za-z0-9_-]` segments (up to 128 characters); optional paths may be set to `""` to disable that field lookup.

| Key | Default | Effect |
|---|---|---|
| `type_path` | `"type"` | Dotted path to the event type or role string. |
| `human_types` | `["user"]` | Non-empty list of up to 16 type labels counted as human turns. |
| `content_path` | `"message.content"` (default schema) or `""` | Optional dotted path to message content for filtering non-human tool results; `""` counts any matching `human_types` row. |
| `assistant_types` | `["assistant"]` | Non-empty list of up to 16 type labels inspected for token usage. |
| `usage_path` | `"message.usage"` | Optional dotted path to a usage object on assistant rows. |
| `context_tokens_path` | `"context_tokens"` | Optional dotted path to an explicit numeric context token count on assistant rows. |
| `usage_fields` | `["input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"]` | 1 to 8 unique field names summed inside `usage_path` (the first is required; remaining fields default to 0 when absent). |
| `compaction_types` | `["system"]` | Non-empty list of up to 16 type labels matching compaction events. |
| `compaction_subtype_path` | `"subtype"` (when `compaction_types` is default or `compaction_subtypes` is set) or `""` | Optional dotted path to a compaction subtype field. |
| `compaction_subtypes` | `["compact_boundary"]` (when `compaction_subtype_path` is non-empty) or `[]` | Subtype labels required when `compaction_subtype_path` is non-empty; must be empty when `compaction_subtype_path` is `""`. |
| `timestamp_path` | `"timestamp"` | Optional dotted path to a timezone-aware ISO-8601 or Unix (seconds or milliseconds) timestamp used to derive `elapsed_minutes`. |

## `[overflow]`

For `shit overflow`, use the [lease broker](#lease-broker). The following project settings apply to the optional prepaid library flow described in [Optional overflow provider](overflow.md). Off by default. Operator grants (`SHIT_OVERFLOW_*` environment variables) are required alongside this table and can only narrow limits.

| Key | Default | Effect |
|---|---|---|
| `enabled` | `false` | Project opt-in; operator must also set `SHIT_OVERFLOW_ENABLED=1`. |
| `allowed_sensitivity` | `["public"]` | Allowed prompt sensitivity labels. Only `public` is accepted; any other label fails validation. |
| `require_approval` | `true` | Must remain `true`; every call requires an explicit approval verifier returning `True`. |
| `prepaid_only` | `true` | Must remain `true`; every call requires atomic prepaid budget reservation. |
| `max_request_cost_microunits` | `0` | Maximum cost per request in integer microunits (`0` to `2^63 - 1`); the lower of project and operator caps applies. |
| `max_prompt_bytes` | `16384` | Maximum UTF-8 prompt size in bytes (`1` to `1048576`). |
| `max_response_bytes` | `262144` | Maximum response body size in bytes (`1` to `1048576`). |
| `max_output_tokens` | `1024` | Maximum completion output tokens (`1` to `65536`). |
| `timeout_seconds` | `15` | Per-request wall-clock deadline in seconds (`1` to `300`). |

## `[text_guard]`

Optional hook for long issue and pull request text; see [text-guard.md](text-guard.md). Off by default.

| Key | Default | Effect |
|---|---|---|
| `enabled` | `false` | Enable the guard. |
| `mode` | `"warn"` | `warn` reports and allows; `block` denies. |
| `max_chars` | `400` | A body longer than this needs evidence. Integer from 1 to 1000000. |
| `local_commands` | `["ollama", "llm-local"]` | Command names whose run earlier in the turn counts as evidence: 1 to 16 names of letters, digits, `.`, `_` and `-`. |
| `marker` | `"local-llm"` | The word before `: n/a` in the opt-out line. A lowercase word of letters, digits and `-`. |
| `allowed_reasons` | `code`, `implementation`, `state-change`, `security`, `credentials`, `verbatim` | The opt-out reason must begin with one of these categories. Configure 1 to 32 lowercase words. A hyphen also matches a space. |
| `log_path` | `.shit/text-guard.jsonl` | Confined decision log path (counts and labels only). |
| `log_max_bytes` | `1048576` | Maximum log size in bytes (1 to 10000000). Logging stops at the cap; the decision continues. |

## `[secrets.PROVIDER]`

Optional, one table per AI provider. Reference only: SHIT never fetches or stores a secret. See [Secrets backends](secrets-backends.md) for each backend's helper.

| Key | Default | Effect |
|---|---|---|
| `backend` | none | One of the six backends listed in [Secrets backends](secrets-backends.md). An unknown backend is a config error. |
| `reference` | none | An operator-assigned identifier beginning `ref/`. Never a secret value; values that look like credentials are rejected. |
| `project`, `config` | none | Required for the first backend in that list only: lowercase slugs naming its project and config (use the dev config first). |

## `[quota]`

Optional weekly quota meter, file-only; see [weekly quota meter](quota.md) for formats and limits. Without a path the meter is off.

The team must copy external usage data into the repository; see [getting the data into the repository](quota.md#getting-the-data-into-the-repository).

| Key | Default | Effect |
|---|---|---|
| `path` | none | A snapshot file or session-events directory relative to and confined under the repository root; absolute paths, `..`, and symlink components are rejected. |
| `max_age_seconds` | `1800` | Maximum age of the reading in seconds, an integer from 0 to 10000000. |

## `[digest]`

Optional settings for `shit digest`; see [digest](digest.md). The defaults apply when the table is absent.

| Key | Default | Effect |
|---|---|---|
| `threshold_bytes` | `2000` | Integer from 1 to 10000000. Safe UTF-8 input at or under this size passes through unchanged; must not exceed `max_output_bytes`. See [digest](digest.md). |
| `digest_highlight_terms` | `["error", "warning", "fail", "fatal", "traceback", "exception", "panic", "assert"]` | Up to 64 literal case-insensitive substrings, each 1–128 characters with no control characters. |
| `max_output_bytes` | `4000` | Integer from 1024 to 65536. The most bytes the digest may print. |
| `mode` | `"deterministic"` | `deterministic` or `local`. `local` asks the optional local model (see `[local_model]`) for a short summary printed above the deterministic digest. When the tier is off or fails, the deterministic digest is printed and the header says `requested=local fallback=REASON`. |

## `[merge_watch]`

Optional standalone watcher settings; the gate, method, forge CLI and required checks are required when the table exists. See [merge watcher](merge-watch.md).

| Key | Meaning |
| --- | --- |
| `gate` | Required gate name, also listed in required_checks. |
| `method` | `merge`, `squash`, or `rebase`. |
| `threads` | `refuse` (default) or `ignore`. |
| `wait_seconds` | Total deadline, 1–3600 seconds; default 60. |
| `forge_cli` | Executable name: lowercase ASCII slug beginning with a letter. |
| `required_checks` | Nonempty list of unique check names, including the gate. |
| `protect_paths` | List of up to 64 unique relative ASCII paths (maximum 200 characters); a trailing slash protects a directory. Default `[]` turns the whole feature off, so a pull request can change the gate. When non-empty, the built-in baseline always protects `config.toml`, `scripts/merge_watch.py`, `scripts/gate_grammar.py`, `scripts/gate_yaml.py`, and `scripts/gh_adapter.py`; the recommended list is the gate workflow and the scripts it calls. |
| `gate_files` | Up to 16 unique relative ASCII file paths, at most 200 characters each, using the same path rules as `protect_paths` without trailing slashes. Every file must be covered by an explicit `protect_paths` file or directory entry. Default `[]` disables the check; the grammar is enforced when `gate_files` is non-empty. |
| `grammar_interpreters` | Up to 16 unique lowercase ASCII slugs (maximum 64 characters). Commands that wrap or do not run a script are rejected. When enabled and absent, defaults to `["python3", "bash"]`. |
| `grammar_flags` | Up to 16 unique flags, each a single dash and one ASCII letter or digit, or `--` followed by a lowercase ASCII letter and lowercase letters, digits or dashes, maximum 64 characters. Flags that supply code or suppress execution are rejected. List only flags that take no value: the grammar cannot know interpreter flag arity, and a flag that consumes the next token could swallow the script. The operator remains responsible for the meaning of every allowed flag. When enabled and absent, defaults to `["-e"]`. |
| `grammar_setup_installers` | A unique subset of `apt`, `apt-get`, `aptitude`, `dnf`, `yum`, `zypper`, and `apk`. Only these package managers have modeled `update` and `install` commands; other installers must go through a protected script. Absent defaults to `[]`, so setup attestation is unavailable. |
| `grammar_max_bytes` | Integer from 1024 to 262144; when enabled and absent, defaults to 65536. |
| `grammar_max_lines` | Integer from 10 to 20000; when enabled and absent, defaults to 2000. |
| `env_pass` | Optional list of up to 32 unique uppercase environment names (maximum 64 characters); names cannot start with a digit, `LD_` or `PYTHON`, or be `PATH` or `HOME`. Only set names are passed. |

For example, `bash -n scripts/check.sh` and `python3 --version scripts/check.py` can exit successfully without running the protected script.

A pull request can add a sibling module that shadows an import and exits successfully before a protected Python check runs. Similar sibling files can affect other interpreters, so protecting only the script file is insufficient. List its containing directory as a directory entry such as `scripts/ci/`; a root-level script requires `./` to protect the whole repository.

## `[run]`

| Key | Default | Effect |
|---|---|---|
| `adapter` | none | Adapter used by dispatch. |

`[run]` accepts `timeout`, a recommended launcher timeout in seconds from 1 to 86400 (default 600). SHIT exports this value and never launches the tool.

## `[dispatch]`

The dispatcher reads this table and `[routing]` from the validated project `config.toml` when no configuration dictionary is supplied. The dispatcher checks elapsed monotonic time between items; an individual exporter can run longer than the limit.

| Key | Default | Effect |
|---|---|---|
| `export_dir` | `.shit/exports` | Absolute path to a private directory directly under project state. |
| `limit` | `100` | Maximum items per pass, 1 to 1000. |
| `max_seconds` | `60` | Maximum elapsed seconds before starting another item, 1 to 3600. |
| `lease_seconds` | `900` | Duration requested for each claim, 60 to 86400 seconds. |
| `on_report` | `false` | Run a bounded dispatch pass after adding a report. |
| `task_class` | `implementer-well-specified` | Known routing task class used for each dispatch. |

`[run] adapter` selects the adapter for dispatch: `antigravity`, `prompt`,
`codex`, `claude`, or `copilot`. It has no default; dispatch requires one. `[dispatch] export_dir`
is an absolute path to a directory directly under the project's `.shit` directory;
the default is `.shit/exports`. The directory must be owned by the caller and
must not be a symlink or writable by group or others. Exported plans are as
sensitive as their briefs.

Dispatch uses one validated configuration snapshot for routing and plan export. Provider instances are tried in their configured order.

Report-triggered passes use `[dispatch] limit` and `max_seconds`, defaulting to 10 items and 5 seconds when unset; an exporter already running may exceed the time bound.

CLI, report, and idle passes share `run_configured_pass`; see [queue entry points](queue.md#entry-points) for their output and bounds.

Dispatch defaults are CLI and idle: 100 items and 60 seconds; report: 10 items and 5 seconds. `[dispatch] limit` and `max_seconds` override these defaults for every trigger; the ceilings of 1000 items and 3600 seconds still apply.

## `[dispatch_check]`

Optional policy for `shit dispatch-check` (see [dispatch-check.md](dispatch-check.md)). When the table is absent, safe defaults apply. Unknown keys, duplicate keys, and invalid issue matchers are rejected.

| Key | Default | Effect |
|---|---|---|
| `clients` | registered adapter names | Non-empty list of 1 to 32 unique lowercase client slugs allowed to launch workers. |
| `worker_kinds` | `implementer`, `reviewer`, `researcher`, `planner`, `security`, `transcriber` | Non-empty list of 1 to 32 unique lowercase worker kind slugs accepted by `--kind`. |
| `require_kind` | `false` | Require `--kind` to be passed on every invocation. |
| `security_kinds` | `["security"]` | Up to 16 unique lowercase slugs allowed to use `[routing] cyber_model` when configured. |
| `require_model` | `true` | Require `--model` to be supplied and non-empty. |
| `allowed_models` | `{}` | Table mapping `"*"`, a configured client, or a configured worker kind to a non-empty list of up to 64 exact model identifiers. |
| `denied_models` | `[]` | List of up to 64 model identifiers refused via case, Unicode, and punctuation folding. |
| `require_issue_ref` | `true` | Require at least one matching issue or task reference in the brief header. |
| `issue_patterns` | `["task_id"]` | Non-empty list of 1 to 16 unique linear-time issue matchers: named built-ins (`task_id`, `github`, `hash`, `jira`) or fixed-prefix numeric templates (`prefix:<PREFIX>`, where `<PREFIX>` is 1 to 32 characters of `[A-Za-z0-9._/#-]` starting with an alphanumeric character). Default `["task_id"]` matches default `issue_lookup = "store"`; add `github`, `hash`, `jira`, or `prefix:` when using `issue_lookup = "file"`, an in-process tracker callable, or opt-in `issue_lookup = "pattern_only"`. Arbitrary regexes are rejected. |
| `issue_ref_header_lines` | `5` | Number of leading non-blank lines (outside HTML comments and fenced code blocks) searched for issue references, 0 to 50. Use `1` for strict line-1 enforcement or `0` to search the full brief. |
| `issue_lookup` | `"store"` | Verification mode for matched issue references: `store` (default: verifies a non-closed task in the `.shit/` store), `file` (verifies against a confined JSON open-issues list under `.shit/`), or opt-in `pattern_only` (syntax-only matching with no tracker verification). |
| `issue_file` | none | Required when `issue_lookup` is `file`. Confined path under `.shit/` holding `{"open": ["..."]}`. |
| `max_brief_bytes` | `65536` | Maximum brief size in bytes, 1 to 262144. |
| `privacy_scan` | `true` | Scan the brief for secret patterns and deny if any match (never echoing matched text). |
| `require_capabilities` | `{}` | Table mapping `"*"` or a configured worker kind to a non-empty list of control names from `shit.adapters.CONTROLS` that the client must declare at `"prevention"` level. |
| `strict_brief_format` | `false` | Also validate the brief against the full structured `shit.brief` contract. |
| `enforce_on_run` | `false` | Also run the `[dispatch_check]` policy inside `shit run` before exporting a plan. |

## `[dlp]`

Optional 3-axis decoupled DLP policy (`shit/dlp_policy.py`, `#425`) enforced by `shit dispatch-check` and checked for repository `data_class` drift by `shit doctor`. In `shit dispatch-check`, DLP enforcement is opt-in: it activates when `[dlp]` is present in `config.toml` or when any DLP flag (`--data-class`, `--repo`, `--target-path`) is passed. Once active, any omitted keys inside `[dlp]` (including an empty `[dlp]` table) fail closed to `default_data_class = "private"` and `local_providers`-only (`["local"]`) for `private`, `sensitive`, and unclassified repositories, and Tier-0 content DLP (secret shapes + `custom_terms`) always runs regardless of `[dispatch_check] privacy_scan`. Caller `--data-class` and `--repo` flags may only tighten classification, never relax below a configured project or repository class. The same table can also live in a standalone `.toml` or `.json` policy file (up to 64 KiB, allowing only `schema_version`, `dlp`, and optional `tracker` with `repository`) passed to `shit doctor --config FILE`.

All provider names are operator-defined lowercase slugs; no vendor, host, or account is hardcoded.

| Key | Default | Effect |
|---|---|---|
| `default_data_class` | `"private"` | Fallback class for unlisted or unlabeled repositories: `"private"` or `"sensitive"` only. `"public"` and `"internal"` are rejected. |
| `data_class` | none | Optional explicit data classification for this repository (`"public"`, `"internal"`, `"private"`, `"sensitive"`). Omitting it fails closed to `default_data_class` and triggers a `shit doctor` drift warning. |
| `local_providers` | `["local"]` | Non-empty list of up to 64 unique lowercase provider slugs considered local-only. `sensitive` and unclassified repositories permit only these providers. |
| `public_only_providers` | `[]` | Up to 64 unique lowercase provider slugs restricted to `"public"` data only (must be disjoint from `local_providers`). Rejected in `internal`, `private`, and `sensitive` allowlists. |
| `providers` | `public = ["*"]`, `internal = ["*"]`, `private = local_providers`, `sensitive = local_providers` | Axis 1 per-class provider allowlist matrix (`[dlp.providers]`). `"*"` is allowed alone on `"public"` or `"internal"` only (still excluding `public_only_providers` on `"internal"`), never on `"private"` or `"sensitive"`. `"sensitive"` accepts only `local_providers`. |
| `rule_strictness` | `{}` | Axis 2 per-class strictness table (`[dlp.rule_strictness.<class>]`) mapping configurable workflow rules (`missing-issue-ref`, `unverified-issue-ref`, `missing-kind`, `strict-brief-format`, `missing-capability`, `local-step`, `research-route`, `pace-route`) to `"block"`, `"warn"`, or `"off"`. Immutable security rules (`local-only`, `provider-disallowed`, `unclassified`, `path-unconfined`, `secret-shape`, `private-term`, `privacy-scan`, `no-model`, `unknown-model`, `denied-model`, `cyber-model`, `approval-required`, `approval-unavailable`, `classifier-unavailable`) cannot be weakened below `"block"`. |
| `private_paths` | `[]` | Axis 3 list of up to 64 repo-relative POSIX globs tightened to at least `"private"`. |
| `sensitive_paths` | `[]` | Axis 3 list of up to 64 repo-relative POSIX globs tightened to `"sensitive"`. |
| `public_paths` | `[]` | Axis 3 list of up to 64 repo-relative POSIX globs that may relax `"internal"` or `"private"` repo files to `"public"` only when verified under `--repo-root` as an existing single-link regular file with a literal first segment and no sensitive path segments. Rejected on `"sensitive"` repositories and never widens an explicit CLI `--data-class`. |
| `repos` | `{}` | Optional multi-repository map (`[dlp.repos."owner/repo"]`, up to 256 unique entries) with per-repo `data_class`, `private_paths`, `sensitive_paths`, and `public_paths`. |
| `tracked_repos` | `[]` | Optional list of up to 256 unique `owner/repo` slugs checked by `shit doctor` for missing `[dlp.repos]` entries or missing explicit `data_class`. |
| `custom_terms` | `[]` | Up to 128 unique literal terms (3 to 128 characters, case/width/combining-mark folded, linear-time) checked alongside `shit privacy-scan` rules without echoing matched text. |
| `classifier` | `{enabled = false, endpoints = [], on_unavailable = "degrade_to_deterministic"}` | Optional hardware-agnostic model-backed classifier (`[dlp.classifier]`): tracks 6-state availability (`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`) and explicit `on_unavailable` (`degrade_to_deterministic`, `fail_closed`, or `prompt_owner`). Tier-0 deterministic DLP runs 100% offline with zero GPU assumption. |

### 3-axis `[dlp]` example and `warn`-mode rollout

```toml
[dlp]
default_data_class = "private"
data_class = "private"
local_providers = ["local"]
public_only_providers = ["public-overflow"]
private_paths = ["ops/**"]
sensitive_paths = ["secrets/**"]
public_paths = ["docs/public/**"]

[dlp.providers]
public = ["local", "corp-zero-train", "public-overflow"]
internal = ["local", "corp-zero-train"]
private = ["local", "corp-zero-train"]
sensitive = ["local"]

[dlp.rule_strictness.public]
missing-issue-ref = "warn"

[dlp.classifier]
enabled = false
endpoints = []
on_unavailable = "degrade_to_deterministic"
```

When rolling out stricter workflow checks on non-sensitive repositories, start by setting configurable workflow rules (such as `missing-issue-ref` or `strict-brief-format`) to `"warn"` under `[dlp.rule_strictness.public]` while keeping immutable security controls (`secret-shape`, `private-term`, `local-only`, `unclassified`, `path-unconfined`) strictly at `"block"`. Run `shit doctor --strict-data-class --expect-data-class owner/repo=public` in CI to catch missing or drifted repository classifications offline.

## `[budgets]`

Optional per-task and per-swarm budget circuit breakers (`shit/budgets.py`, `#434`) enforcing bounded execution limits (OWASP ASI08/ASI10) offline with zero GPU dependency. When `[budgets]` is present in `config.toml`, at least one `max_*` limit must be configured; unknown keys, boolean values for numeric fields, non-finite numbers, negative or zero limits, and conflicting unit pairs (`max_wall_minutes` with `max_wall_seconds`, or `max_cost_per_task` with `max_cost_microunits`) are rejected with exit code 3.

| Key | Default | Effect |
|---|---|---|
| `max_turns` | unset | Optional positive integer ceiling (1 to 100000) on agent turns per task or swarm. |
| `max_tool_calls` | unset | Optional positive integer ceiling (1 to 10000000) on tool invocations. |
| `max_wall_minutes` | unset | Optional positive integer ceiling (1 to 43200) on wall-clock duration in minutes (converted to `max_wall_seconds`; cannot be combined with `max_wall_seconds`). |
| `max_wall_seconds` | unset | Optional positive integer ceiling (1 to 2592000) on wall-clock duration in seconds (cannot be combined with `max_wall_minutes`). |
| `max_cost_per_task` | unset | Optional positive finite number (up to 1000000) on cost/credit spend per task, converted to exact integer microunits (`max_cost_microunits`; cannot be combined with `max_cost_microunits`). |
| `max_cost_microunits` | unset | Optional positive integer ceiling (1 to 1000000000000) on cost in integer microunits (cannot be combined with `max_cost_per_task`). |
| `max_tokens` | unset | Optional positive integer ceiling (1 to 1000000000000) on token usage. |
| `max_subagents` | unset | Optional positive integer ceiling (1 to 100000) on spawned subagents. |
| `max_retries` | unset | Optional positive integer ceiling (1 to 100000) on retry attempts. |
| `soft_warn_pct` | `75` | Integer percentage (1 to 99) at which budget evaluation returns `verdict = "warn"` (`action = "warn"`, exit 0). Hard pause-and-escalate is fixed at `100%` (`verdict = "trip"`, `action = "pause_and_escalate"`, exit 1) and stays tripped until an audited `reset_budget(..., reason=...)`. |

State files live in a caller-owned `0700` directory verified component-by-component with `O_NOFOLLOW`, serialized under an advisory `flock` lock (`.budgets.lock`, mode `0600`), written atomically as exact `0600` regular single-link files with embedded canonical `state_sha256` (unkeyed `integrity = "sha256"`, or keyed `integrity = "hmac-sha256"` when `hmac_key` is passed), and verified fail-closed on every read (`BudgetTamperError` on tampering, key/mode mismatch, symlinks, hardlinks, wrong modes, duplicate JSON keys, or file swaps).

Unkeyed SHA-256 detects accidental corruption. With a protected `hmac_key` (16 to 4096 bytes), every write increments a signed `seq`, including resets and compensating writes after a failed task and swarm update. Before replacing the state file, the writer appends a chained HMAC record to its `.json.journal` companion and calls `fsync`. This owner-only `0600` journal grows by 72 bytes per write. Each read verifies the history, the latest state digest and the process high-water mark for that path. A missing or mismatched journal, an interrupted publication or a legacy keyed state without a sequence blocks execution pending operator review.

For protection across processes or restarts, keep the key isolated and use operator-enforced append-only storage that prevents journal replacement, truncation and deletion, or run the broker and its state directory under a separate UID. A writer with the same UID can otherwise restore both files together and present a valid older history to a new process.

### `[budgets]` example

```toml
[budgets]
max_turns = 40
max_tool_calls = 200
max_wall_minutes = 30
max_cost_per_task = 5.0
soft_warn_pct = 75
```

### Worker stdout and artifact DLP (`shit.stdout_dlp`)

`shit/stdout_dlp.py` provides deterministic, bounded O(n) streaming redaction (`StreamRedactor`, `redact_text`, `scan_for_secrets`, `redact_stream`, `redact_file`) sharing secret shapes with `shit/privacy.py` and custom terms with `[dlp]` (`shit/dlp_policy.py`, `#425`).

- **Mask or block:** supports `mode = "mask"` (default, deterministic `[REDACTED:<class>]` placeholders) and sticky `mode = "block"` (raises `DlpBlockedError` with class labels only, never echoing raw secret text, and keeps blocking all subsequent `feed()`/`flush()` calls).
- **Split-boundary and obfuscation safety:** maintains a visible-character overlap window (`overlap_chars`, default 256, configurable 64 to 4096), collapses consecutive invisible characters, holds open partial secret/PEM/URL-credential/JSON-assignment anchors, handles linear-time open `eyJ` JWT tails (failing closed as `[REDACTED:jwt]` with continuation drain past 4096 visible characters), collapses multi-line PEM blocks with bounded memory, and scans both raw text and an NFKD + invisible/combining-mark-stripped projection mapped back to raw offsets (matching `DlpPolicy.custom_terms` diacritic folding).
- **Configurable deny terms:** accepts `policy` (`DlpPolicy`), explicit `deny_terms`, or `load_private_terms_from_env()` reading `SHIT_DENY_FILE` (exact mode `0600`, single-link regular file owned by caller) and `SHIT_DENY_TERMS` (fail-closed on untrusted paths, non-`0600` files, or folded term lengths outside 3 to 200 characters).
- **Artifact I/O:** `redact_file` opens regular single-link sources with `O_NOFOLLOW | O_NONBLOCK`, enforces byte limits, and writes redacted output atomically with mode `0600`.

### Per-swarm read-only shared context index (`shit.shared_index`)

`shit/shared_index.py` builds and verifies content-addressed, read-only SHA-256 context bundles (`build_bundle`, `verify_bundle`, `load_verified_manifest`, `read_bundle_file`, `search_bundle_symbols`) so parallel swarm workers share one verified snapshot without duplicate repository reads or forge fetches.

- **Contents:** verified repository blobs (`blobs/<sha256>`), stdlib symbol outlines (Python AST classes/functions/methods, Markdown headings, shell functions), optional DLP-checked forge `issues_json`, and optional `data_class`-isolated `memory_snapshot_json`.
- **Confinement and DLP:** refuses bundle directories inside the repository, enforces the `DlpPolicy` classification floor (cannot relax below `dlp.data_class` or `dlp.default_data_class`), walks repository files with `O_NOFOLLOW` confinement (`shit.dlp_policy.confine_repo_path`), skips sensitive paths and credential filenames (`.git`, `.env`, `.ssh`, `.netrc`, `.pgpass`, `.htpasswd`, `id_rsa`, `*.pem`, `*.key`, `secrets`, `credentials`, case-insensitively), scans file contents, filenames, repository basenames, forge issues, and memory snapshots through `shit.stdout_dlp` (recording DLP skips by class only with hashed path labels for secret-bearing filenames), and cleans up partial artifacts on error.
- **Read-only integrity and `data_class` isolation:** defaults to `data_class = "private"` with exact `0400` files inside exact `0700` directories (`0444` inside `0755` is permitted only with `world_readable = True` on scoped `data_class = "public"` bundles without `issues_json` or `memory_snapshot_json`). Both `issues_json` entries and `memory_snapshot_json` entries default fail-closed to `"private"` when `data_class` is omitted; entries stricter than the bundle `data_class` are excluded at build time and verified at read time, and `max_data_class` on `verify_bundle`, `load_verified_manifest`, `read_bundle_file`, and `search_bundle_symbols` fails closed (`BundleIsolationError`) on cross-class reads.

- Readers rescan the decoded manifest and blob text with built-in DLP defaults and reject matches even when the digests agree. The digests cannot authenticate the author. Custom deny terms apply at build time and are never stored in the bundle.

## `[pool_guard]`

Optional policy for `shit pool-guard` (see [pool-guard.md](pool-guard.md)). The same table can live in a standalone `.toml` or `.json` file passed with `--config FILE`, which may hold only `schema_version` and `pool_guard` and is limited to 64 KiB; inside `.shit/config.toml` it shares that file's 8 KiB limit. Unknown keys, duplicate keys, `NaN` and out-of-range numbers are rejected, and a corrupt policy always makes the gate exit 2.

| Key | Default | Effect |
|---|---|---|
| `mode` | `"block"` | `block`, `warn` or `off`. |
| `spread_pct` | `8.0` | Number above 0 and at most 100: deny when the target pool's weekly percent is this many points above the coolest eligible worker pool. |
| `short_window_hot_pct` | `80.0` | Short-window percent at or above which the short-window rule applies. |
| `short_window_cool_pct` | `50.0` | Short-window percent below which a worker pool counts as cool; must be below the hot value. |
| `weekly_high_pct` | `70.0` | Weekly percent at or above which a pool is denied while an eligible worker pool is below it; must be below `lockdown_pct`. |
| `lockdown_pct` | `95.0` | Weekly percent at or above which a pool is no longer eligible for work. |
| `stale_seconds` | `1800` | Positive number: older readings, or readings dated over 300 seconds ahead, are unknown. |
| `fail_closed_on_missing` | `false` | `true` denies when usage is unknown; `false` allows with a notice on standard error. |
| `readiness_enabled` | `false` | Verify each candidate pool's local readiness (enabled flag, executable/config file checks, and readiness observations) before routing to it. |
| `readiness_stale_after_s` | `300.0` | Positive finite number up to `10000000.0`: maximum age in seconds of a pool readiness observation. |
| `readiness_fail_closed` | `true` | `true` treats unknown readiness as unavailable; `false` permits routing when readiness is unknown. |
| `snapshot_path` | none | Path to the read-only JSON usage snapshot. |
| `highwater_path` | none | Optional JSON file for peak usage per pool and window. Relative paths start in the working directory. Omit to disable state reads and writes. |
| `highwater_jitter_seconds` | `60.0` | Maximum difference in reset times for the same window, from 0 through 3600 seconds inclusive. |
| `pools` | none | Up to 32 pools, each a table with `role`, `priority`, `command_hint`, `match_clients`, `match_models`, `match_commands`, `enabled`, `executable`, and `config_path`. |
| `default_pool` | none | Pool used when a subagent call names no matching model. |
| `primary_pool` | none | Optional configured worker pool name. Setting a primary replaces weekly spread balancing with ordered pace-based routing into `spillover_pools`. |
| `spillover_pools` | `[]` | Ordered list of distinct configured worker pool names used when `primary_pool` exceeds `primary_pace_limit`. |
| `primary_pace_limit` | `1.0` | Positive finite number: pace ratio above which work shifts from `primary_pool` to `spillover_pools`. |
| `window_seconds` | `604800.0` | Positive finite pace window duration in seconds (default 7 days). |
| `min_elapsed_percent` | `14.2857` | Floor for elapsed percentage in the weekly pace calculation. Set to 0 for the raw ratio. |
| `min_used_percent` | `0.0` | Minimum usage before weekly pace triggers spillover. Short-window and lockdown checks still apply. |
| `exempt_subagents` | `[]` | Subagent types allowed unless the target pool is at lockdown. |
| `security_exempt_flags` | `["--class security", "--class=security", "--class security-review"]` | Flags that make a shell command immune from balance blocks when they appear, once and unquoted, among that command's own arguments; also names the structured task classes that count as security. See [pool-guard.md](pool-guard.md). |

## Standalone gates and system policy

Several security controls run outside `config.toml` so a repository cannot weaken host or operator policy:

| Control | Entry point / storage | Reference |
|---|---|---|
| Tier-2 rootless Podman worker isolation | `scripts/podman_run.py` CLI flags (`--image`, `--require-digest`, `--worktree`, `--timeout`, `--network`, resource caps) | [podman-isolation.md](podman-isolation.md), [podman-stage2-architecture.md](podman-stage2-architecture.md) |
| Approved tools and artifact registry | `shit tools` and `shit registry` use a separate manifest. The default update cooldown is seven days. | [tools-verify.md](tools-verify.md) |
| Guard replay, D6 checks, trajectory evaluation and diff packing | Separate Python module entry points take input files and thresholds. | [eval-loop.md](eval-loop.md) |
| Pre-PR adversarial review gate | `scripts/review_gate_run.py` flags (`--base`, `--ledger`, `--receipts-dir`, `--broker`, `--require`) and `SHIT_REVIEW_GATE_BROKER` | [review-gate.md](review-gate.md) |
| Pre-clone guard | `scripts/clone_guard_run.py` standalone policy file (trusted hosts, owners, optional pinned scanner) | [clone-guard.md](clone-guard.md) |
| Fail-closed hook wrapper | `scripts/failclosed_run.py` built-in `antigravity` / `codex` profiles or standalone client TOML | [failclosed.md](failclosed.md) |
| System policy precedence | `shit system-policy` (`/etc/shit/` taking precedence over `~/.config/shit/`, read-only in Stage 1) | [system-policy.md](system-policy.md) |
| Hardware-key approval UX | `scripts/key_ux_run.py` (Stage 1 signed receipt workflow, allowed-signers file, replay directory) | [key-approval-ux.md](key-approval-ux.md), [approval.md](approval.md) |
| Trust-zone local memory | `shit mem` (`$XDG_STATE_HOME/shit/mem` or `--root`, separate database per zone) | [memory.md](memory.md) |

## Planned configuration extensions

The settings below are **not yet accepted** by `shit/config.py`. Adding unimplemented tables or keys to `config.toml` today fails closed with exit code 3. They are documented here so operators can compare current controls against tracked roadmap work (see [roadmap.md](roadmap.md)).

### Planned `[dlp]` extensions (`#111`)

The core 3-axis `[dlp]` policy (`#425`) is live and enforced above. Follow-on issue `#111` tracks file-type-aware allowlists and additional tunable secret pattern packs.

### Other tracked configuration extensions

| Planned area | Tracking issues | Summary |
|---|---|---|
| Multi-node local LLM queue and affinity | `#393`, `#392`, `#382` | Priority queue, model affinity, busy-skip for public helper text, workstation GPU pause/yield toggle, and local-first routing policy. |
| Adapter telemetry and project budgets | `#420`, `#421` | Configurable adapter token/cache/reasoning telemetry and per-project budget scorecards. |
| Declarative policy-as-code engine | `#438`, `#431` | Unified policy schema with optional Cedar/OPA PDP sidecar and typed worker capability manifests. |
| Config file size limit or template split | `#319` | Revisit the 8192-byte `config.toml` ceiling or move commented examples out of `templates/config.toml`. |
