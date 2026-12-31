# Fail-closed hook wrapper

Some AI coding clients treat a failing guard hook (exit 1, crash, timeout, or malformed JSON) as an allow and continue running the tool call. A guard that fails open is a guard that turns itself off whenever it breaks.

`scripts/failclosed_run.py` sits between the AI client and the guard command. It runs the guard as an explicit argument vector with no shell, bounds input, output, and wall-clock time, kills the guard's process group before reaping it, and turns every error or ambiguous result into an explicit denial in the target client's blocking format.

Pure configuration loading, argument parsing, verdict judging, and protocol formatting live in `shit/failclosed.py` (which imports no process-launching or network modules, preserving [H-29d and H-29f](hostile-fixtures.md)). Process execution lives outside the package in `scripts/failclosed_run.py`. At module top level, `scripts/failclosed_run.py` imports only `os` and `sys`; before importing any other standard-library module or `shit.failclosed`, it sanitizes `sys.path` to drop `""`, relative entries, the script directory, and `PYTHONPATH` entries, keeping only standard-library installation prefixes and the verified repository root. If any import still fails, it falls back to an inline emergency denial path.

## Usage

```sh
python3 scripts/failclosed_run.py --client codex --timeout 25 -- /path/to/guard --flag
python3 scripts/failclosed_run.py --client antigravity --timeout 10 -- /path/to/guard --flag
python3 scripts/failclosed_run.py --config /etc/shit/failclosed.toml --client internal_cli --deny-protocol claude_json -- /path/to/guard
```

Options before `--`:

| Option | Purpose |
| --- | --- |
| `--client NAME` | Required client profile name (built-in or from `--config`). Repeated flags are denied. |
| `--user-config PATH` | Explicitly trust a private user policy outside the working directory and Git checkouts. Mutually exclusive with `--config`. |
| `--config PATH` | Optional root-owned strict `.toml` or `.json` configuration file (at most 65,536 bytes, regular file, every path component walked from `/` with `O_NOFOLLOW`). Repeated flags are denied. |
| `--deny-protocol PROTO` | Optional install-time deny protocol (`stderr`, `antigravity_json`, or `claude_json`). Required for any custom exit-0 client so config-load failures still emit that client's exit-0 deny JSON. Rejected if repeated or if it conflicts with the loaded client's `deny_format`. |
| `--timeout SECONDS` | Optional positive finite timeout up to the client profile's `timeout_ceiling`. Defaults to top-level `default_timeout` if set in config, else the client profile's `default_timeout`, else `25`. Repeated flags are denied. |
| `--silent-allow` | Accept exit 0 with truly empty stdout (`""`) as an allow. Without it, empty stdout is denied. Whitespace is never silence. |
| `-- <guard argv...>` | Guard command and arguments. Overrides any `guard` configured in `--config`. |

The first argument after `--` must be an absolute executable path. The same
rule applies to the configured `guard`. The wrapper never searches `PATH`
for the guard. It passes the remaining arguments verbatim.

## Built-in client profiles

| Client | `default_timeout` | `timeout_ceiling` | `deny_exit` | `deny_format` | `allow_format` |
| --- | --- | --- | --- | --- | --- |
| `codex` | `25` | `570` | `2` | `stderr` | `passthrough` |
| `antigravity` | `10` | `120` | `0` | `antigravity_json` | `antigravity_json` |

- `codex` blocks on exit 2 with the diagnostic line on stderr. On allow, validated guard stdout passes through unchanged (or empty stdout when `--silent-allow` is enabled). Its `570` s ceiling leaves a 30 s margin inside Codex's 600 s default outer hook timeout.
- `antigravity` blocks on exit 0 with `{"decision": "deny", "reason": "shit fail-closed: denied: ..."}` on stdout (plus the same diagnostic line on stderr). On allow, the wrapper emits `{"decision": "allow"}` on stdout so Claude-shaped `hookSpecificOutput` JSON is never forwarded. Its `10` s default timeout leaves headroom inside typical 15 to 25 s configured outer timeouts and Google's 30 s default when omitted, and its `120` s ceiling caps configured runs.
- Always configure `--timeout` (and `timeout_ceiling`) below the client's outer hook timeout with enough margin to kill the guard process group and deliver the denial before the client gives up.

## Configuration file

Pass `--config PATH` with a `.toml` or `.json` file to add custom clients, override built-in client profiles, or set a default `default_timeout`, `silent_allow`, or `guard` command. Unknown keys, duplicate JSON keys, non-finite numbers (`NaN`, `Infinity`), lone UTF-8 surrogates, deep nesting (over 32 levels), `..` path components, symlinked parent directories, final symlinks, FIFOs, and files over 65,536 bytes are rejected fail-closed.

The loader walks from `/` with `O_NOFOLLOW`, opening each child relative
to its parent's descriptor. It checks ownership and permissions with
`fstat` and reads the configuration from the same descriptor it validated.

### Policy ownership

Use `--config /etc/shit/failclosed.toml` for a system policy. The default
`read_config_bytes` and `load_config` policy requires UID 0 on the file and
every directory from `/` down. None may be group- or other-writable, even
with the sticky bit. Only this fully root-owned path qualifies inside the
working directory or a checkout. Both policies require a single-link file.
Keep the wrapper, invocation arguments and guard executable under trusted
control too. A root-managed installation protects policy from an unprivileged
agent sharing the invoking user's UID. It cannot constrain a root agent.

For a private installation, explicitly select `--user-config PATH` or pass
`allow_user_owned=True` to either loader. Supply a trusted path such as
`~/.config/shit/failclosed.toml` expanded by the caller. The effective user
must own the file (0600) and its immediate directory (0700). Earlier
directories must belong to root or the effective user and deny group and
other writes, except for root-owned sticky ancestors. The walk rejects the
current directory and any directory with a `.git` entry, including worktree
files and dangling links. These checks cannot protect user policy from
another process with the same UID. That process can rewrite policy or
change the directory during the walk. Use system policy for that threat.

### Gate decision records

`FileRecorder` requires an absolute path in a 0700 directory owned by the
verifier's effective UID. Symlink components and any `.git` entry in the
directory or its ancestors cause refusal. The recorder pins the directory
with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and verifies its
type, owner and mode with `fstat`. It opens, creates, checks and rotates
records relative to that descriptor. It creates new files exclusively,
syncs the record and syncs directory changes through the pinned descriptor.

Before and after appending, the recorder checks the active name against the
open file and walks the configured path again to compare its device and
inode with the pinned directory. The gate repeats the directory check just
before execution, after any target revalidation. A mismatch before execution denies the action and may
leave an entry on disk. A failure recording the outcome after execution
raises `ExecutedUnrecorded`.

These checks detect changes at the time of inspection. A same-UID worker
can still swap names after the final check or rewrite the chain. For strict
enforcement, run the verifier under a separate account with the directory
and its ancestors protected from the worker, or isolate the worker in a
Tier-2 Podman container without mounting the record path. Keep the record
directory outside all worker-writable workspaces.

### Example TOML

```toml
schema_version = 1
silent_allow = false
guard = ["/usr/local/bin/my-guard", "--strict"]
diagnostic_hooks = ["my-guard"]

[clients.internal_cli]
deny_exit = 0
deny_format = "claude_json"
allow_format = "passthrough"
default_timeout = 10
timeout_ceiling = 120
silent_allow = true
```

Top-level keys (all optional):

- `schema_version`: integer `1`.
- `default_timeout`: positive finite number up to `3600` seconds. When unset, the selected client profile's `default_timeout` applies (or `25` if the profile omits it). Must also fit within the selected client's `timeout_ceiling` unless `--timeout` overrides it.
- `silent_allow`: boolean (default `false`).
- `guard`: non-empty list of up to 128 UTF-8 argument strings with no NUL bytes and an absolute executable path in element 0.
- `diagnostic_hooks` lists up to 64 unique executable basenames approved for disclosure. The default is an empty list. Each name must match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. List only public names.
- `diagnostic_categories` selects a subset of the [denial categories](#denial-categories). The default includes every category. Unknown or duplicate entries invalidate the configuration.
- `pass_env`: optional list of up to 64 unique environment variable names (matching `[A-Za-z_][A-Za-z0-9_]{0,63}`) to forward to the guard subprocess in addition to the [guard environment](#guard-environment). Names starting with `LD_`, `DYLD_`, or `PYTHON` (case-insensitive) are rejected.
- `clients`: table of up to 64 client profiles merged onto the built-in defaults. Client names match `[a-z0-9][a-z0-9_-]{0,63}`.

Per-client keys under `[clients.<name>]`:

- `deny_exit` (required): integer `0` to `255`. Any custom client with `deny_exit = 0` requires `--deny-protocol` on the command line so a missing or unreadable config file still denies in the right exit-0 JSON format. Built-in client names (`codex`, `antigravity`) cannot change `deny_exit`, `deny_format`, or `allow_format` (only `default_timeout`, `timeout_ceiling`, and `silent_allow` may be tuned); define a custom client name for any other protocol.
- `deny_format` (required): `"stderr"`, `"antigravity_json"`, or `"claude_json"`. Configuring `"stderr"` with `deny_exit = 0` is refused because stderr-only exit 0 fails open.
- `allow_format` (required): `"passthrough"` or `"antigravity_json"`.
- `timeout_ceiling` (required): positive finite number up to `3600` seconds.
- `default_timeout` (optional): positive finite number up to `timeout_ceiling`.
- `silent_allow` (optional): boolean override for this client (`--silent-allow` on the CLI always enables silent allow).

## Denial categories

With the example policy, a failed launch can produce this diagnostic.

```text
shit fail-closed: denied: hook-missing hook=my-guard
```

The hook name appears
only when the invoked command matches the configured `guard` exactly and
the executable basename is in `diagnostic_hooks`. If the command starts an
interpreter, the executable is the interpreter. Arguments stay private.

| Category | Meaning |
| --- | --- |
| `hook-missing`, `hook-not-executable` | The OS reported a missing executable or interpreter, or refused execution. |
| `hook-unsafe-path` | The guard command failed absolute path validation. |
| `hook-timeout`, `hook-closed-stdin`, `hook-output-limit` | The guard timed out, closed input early, or exceeded an output limit. |
| `hook-invalid-json`, `hook-invalid-answer`, `hook-no-answer`, `hook-no-decision` | Output failed JSON validation, violated the verdict schema, was empty, or lacked an explicit decision. |
| `hook-failed` | A launch or execution error occurred, including signal death or an unexpected exit code. |
| `git-credential-helper-unallowlisted`, `worktree-policy-denied` | The guard reported this exact policy code. |
| `hook-denied` | A guard denied the call or the selected category was suppressed. |
| `wrapper-invalid-settings`, `wrapper-event-timeout`, `wrapper-event-limit` | The wrapper refused its configuration, arguments or input. |
| `wrapper-write-failed`, `wrapper-terminated`, `wrapper-failed` | The wrapper encountered an output error, termination signal or internal failure. |

Guards can report either policy code as the entire stderr on exit 2
(one final newline is optional), or as the exact `permissionDecisionReason`
or `reason` in an explicit JSON denial on exit 0. These labels describe
what the guard reports. The wrapper does not inspect Git or worktree state.
Other text is discarded. Use `diagnostic_categories = []` to collapse
diagnostics to `hook-denied` once a valid policy has loaded. Import failures
use `wrapper-load-failed` before any configuration is available.

For `hook-missing` or `hook-not-executable`, run [doctor's hook and Git preflight](doctor.md#hook-and-git-preflight) against the same policy. If the executable passes, check the interpreter named in the script and whether the filesystem allows execution. For `git-credential-helper-unallowlisted`, check the helper against the same [clone guard policy](clone-guard.md) with `shit doctor --clone-guard-config FILE`. For `worktree-policy-denied`, check the reporting guard's policy. The [worktree helper](worktree.md) has its own path and permission checks.

## Guard environment

The wrapper pins `PATH=/usr/bin:/bin` for helpers started by the guard.
Even listing `PATH` in `pass_env` cannot override it.

By default the wrapper forwards only these variables when present.

- `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `TERM`, `TZ` and `TMPDIR`
- All names starting with `LC_`
- Exactly `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME` and `XDG_RUNTIME_DIR`

List any additional names individually in `pass_env`, including other
`XDG_` names and any `SHIT_` or `SAFO_` variables. The wrapper always
strips names starting with `LD_`, `DYLD_` or `PYTHON` regardless of case.

## Verdict rules and hardening

The wrapper has no prompt handler. When a guard exits 0 with `decision: ask` or `hookSpecificOutput.permissionDecision: ask`, the wrapper immediately denies the call. Its usual denial prefix is followed by the [approval handoff](approval.md) JSON with reason `no-handler`. Guard-supplied prompt text is discarded. Each client keeps its configured denial format and exit code.

- **Allow**: guard exited 0 after reading the event on stdin, with an explicit protocol-valid allow decision in valid UTF-8 JSON: either `hookSpecificOutput.permissionDecision == "allow"` (using only `hookSpecificOutput` and `systemMessage`, and only supported `hookSpecificOutput` keys, with `systemMessage`, `hookEventName`, `permissionDecisionReason`, and `additionalContext` as strings and `updatedInput` as an object), or exact `{"decision": "allow"}` when `allow_format` is `"antigravity_json"`. Empty objects `{}`, `{"hookSpecificOutput": {}}`, and `{"systemMessage": "..."}` without an explicit allow decision are denied. Truly empty stdout (`""`) is allowed only when `silent_allow` is active. Duplicate keys, `NaN`/`Infinity`, lone surrogates, deep nesting, malformed optional field types, and unsupported keys (`continue`, `stopReason`, `suppressOutput`) are denied.
- **Deny**: everything else (guard exit 2 or deny JSON, any other non-zero exit, signal death, timeout, guard closing stdin before reading the full event, unreadable or oversize stdin/stdout/stderr, invalid JSON, bad arguments, broken config, `SIGTERM`, or an unexpected wrapper exception).
- **Stderr hygiene**: the wrapper emits the same bounded denial line on stderr and in protocol-specific JSON. It never forwards guard stderr or arbitrary JSON reasons.
- **Stdout delivery guarantee**: for `antigravity_json` and `claude_json` clients with `deny_exit = 0`, the wrapper verifies the complete deny JSON was written to stdout before returning `0`. If stdout is closed, full, already received a partial allow write, or already delivered an allow before a late `SIGTERM`, the wrapper writes the diagnostic line to stderr, never appends a second JSON object to stdout, and exits `2`.
- **First-flag fallback binding**: on CLI parse, config-load, or pre-import errors, the fallback denial protocol binds to the first `--client` or `--deny-protocol` before `--`. A later injected `--client antigravity` or `--deny-protocol antigravity_json` cannot flip a Codex installation into exiting 0.
- **Process-group cleanup**: the guard runs in its own session (`start_new_session=True`). On normal completion, the wrapper waits for the leader to exit without reaping (`os.waitid(..., WEXITED | WNOWAIT | WNOHANG)`), kills the process group with `SIGKILL` before PID reuse is possible, and then reaps the leader. On timeout, `SIGTERM`, or error, the process group is killed and reaped while the leader is still unreaped.

## Security impact

Following the [design principles](design-principles.md):

- **Confidentiality**: fixed categories and explicitly published hook basenames limit disclosure at the cost of detailed troubleshooting text.
- **Integrity**: every parse error, timeout, crash, signal, partial write, ambiguous empty object, or unsupported field collapses to a client-valid deny rather than allowing an unguarded tool call.
- **Availability**: stdin reading, guard execution, stdout/stderr capture (4 MiB event cap, 1 MiB guard stream cap), and denial writes are strictly bounded so a stalled client or guard cannot hang the hook.
- **Hardening level**: strict fail-closed wrapper with bounded non-blocking I/O, component-by-component `O_NOFOLLOW` config reads, strict schema validation, and process-group teardown; no container or cgroup sandboxing of the guard itself.

## Limits

- **Pre-interpreter failure**: a failure before Python starts the script (missing interpreter or `SIGKILL` to the wrapper itself) cannot be intercepted by the wrapper. Deployments needing that closed must place a minimal shell shim in front.
- **Detached new-session descendants**: a trusted guard must not spawn detached descendants in a new session (`setsid()`) that hold inherited pipes or continue running after the guard exits. Descendants that leave the guard's process group escape `killpg()` and can hold pipes open until timeout. Use a service-manager scope, cgroup, or container when hard descendant containment is required.
- **Closed or full stdout on exit-0 JSON clients**: when a client's sole blocking channel (stdout for `antigravity_json` and `claude_json` clients with `deny_exit = 0`) is closed or permanently full, the wrapper cannot deliver the JSON denial; it writes the diagnostic line to stderr and falls back to exit `2` rather than returning `0` silently. The client or outer hook policy must treat that non-zero transport failure safely.
