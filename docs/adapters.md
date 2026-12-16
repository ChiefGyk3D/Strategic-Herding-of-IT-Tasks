# Adapters

Adapters are optional. A brief and a report header work by hand; an adapter only saves typing for a worker whose tool it knows. One adapter is chosen per worker by configuration. Code lives in `shit/adapters/`.

| Adapter | Output | Default permissions |
|---|---|---|
| `antigravity` | argument array (`agy`), brief as one prompt argument | plan mode with terminal sandbox enabled (`--mode plan --sandbox`) |
| `claude` | argument array, brief on standard input | plan mode (read and propose only) |
| `codex` | argument array, brief on standard input | read-only sandbox |
| `copilot` | argument array, brief as one prompt argument | no allow flag passed; tool use is denied or prompts, and unattended runs deny |
| `prompt` | plain text to copy; no command | none (the worker pastes the answer back) |

For `antigravity`, flags were verified on Antigravity CLI `1.5.31`: `--mode plan`, explicit `--sandbox` (headless `--sandbox` defaults to false), `--output-format text`, and `-p <prompt>` with standard input empty because `agy` reads its prompt from the `-p` argument rather than stdin. `--disable-slash-commands` is on its safe extra-argument list; `--dangerously-skip-permissions` is refused unless an explicit per-run override is given.

For `copilot`, standard input stays empty because the tool ignores it when a prompt argument is given. `--no-ask-user` is on its safe extra-argument list, so a configured unattended run cannot stall on a question.

Flags for the other tools follow each tool's command-line reference at the time of writing and have not been run in this repository; check them with the tool's `--help` before relying on them.

## What an adapter does

- `prepare(brief_text, config=None, override=False)` validates the brief with the brief contract, then returns a plan: prompt, argument array (or none), standard input, permissions, files, allowed environment names, timeout and any override. `Plan.describe()` is the text for `run --dry-run`.
- `parse_output(text)` finds the report header in an answer (a pasted one included), bounds it and validates it with the report-header contract.
- `adapters.doctor()` describes every adapter: name, what it needs, what it never does, default permissions, and declared control capabilities (`controls`).
- `adapters.capabilities(overrides=None)` returns the validated control-capability table for every registered adapter, optionally applying strict per-installation overrides validated by `adapters.validate_capabilities(table)`.

## Control capabilities

Each registered adapter must explicitly declare a capability level for every control in `adapters.CONTROLS`. There are no silent defaults: omitting a control, naming an unknown client or control, or using a level outside `adapters.CAPABILITY_LEVELS` (`prevention`, `detection`, `unsupported`) fails with exit code 2 (`ContractError`).

- `prevention`: the client enforces the control at the execution boundary before an action runs.
- `detection`: the client surfaces telemetry, audit signals, or wrapper-dependent coverage rather than native execution-boundary prevention.
- `unsupported`: the client provides no verified mechanism for the control in its default adapter invocation.

| Client | `pre_action_hook` | `hook_fail_closed` | `agent_identity` | `write_surface_gate` | `dispatch_brief_gate` | `sandbox_network_off` | `usage_meter` |
|---|---|---|---|---|---|---|---|
| `antigravity` | `prevention` | `detection` | `prevention` | `prevention` | `prevention` | `prevention` | `detection` |
| `claude` | `prevention` | `detection` | `prevention` | `prevention` | `prevention` | `unsupported` | `detection` |
| `codex` | `unsupported` | `unsupported` | `detection` | `prevention` | `detection` | `prevention` | `detection` |
| `copilot` | `unsupported` | `unsupported` | `unsupported` | `prevention` | `detection` | `unsupported` | `unsupported` |
| `prompt` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `detection` | `unsupported` | `unsupported` |

On Antigravity CLI `1.5.31`, `PreToolUse` hooks support JSON deny (`exit 0` with `{"decision": "deny", "reason": "..."}`), host payloads carry `rootConversationId`, `conversationId`, and `modelName` with launcher environment propagation, and `agy usage --json` reports structured quota buckets. User and workspace hook crashes, timeouts, or non-zero exits fail open unless wrapped in an exit-0 fail-closed bridge, so `hook_fail_closed` is declared as `detection` by default; per vendor docs, organization-enforced hooks fail closed.

Installations with different verified policy (for example, organization-enforced Antigravity hooks or a hardened Claude sandbox) can pass a complete per-client override mapping to `adapters.capabilities(overrides=...)` or check one with `adapters.validate_capabilities(table)`. Every overridden client must still declare every control explicitly.

## What an adapter never does

It never starts a process, opens a network connection, writes a file, or reads the environment. The brief text reaches the tool as data (standard input or one array element), never as part of a shell string. Running the plan is the worker's act, or the task command's, which must use the argument array without a shell, pass only `clean_env(os.environ)`, and enforce `plan.timeout`.

## Limits and refusals

| Case | Exit code |
|---|---:|
| Unknown adapter, unknown configuration key, malformed argument, timeout out of range, invalid or incomplete capability declaration | 2 |
| Brief or header rejected by its contract, no header in the answer | 3 |
| Brief over 64 KiB, answer over 256 KiB | 7 |
| Extra argument that is not on the adapter's safe list, without an explicit per-run override | 10 |

Hostile characters (control, bidirectional override, zero-width) are refused in the brief and the answer. An override allows only a printable-ASCII argument of at most 200 characters, at most eight of them, and is listed in the plan so the caller can log it. Errors never echo the rejected value.
