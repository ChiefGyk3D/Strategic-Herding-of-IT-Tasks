# Pool guard

`shit pool-guard` is a fail-closed pool-balance gate. A "pool" is any quota you meter separately: a vendor account, a plan tier, a seat group. The gate reads a read-only usage snapshot, works out which pool a tool call would spend from, and denies the call when that pool is much hotter than the coolest eligible worker pool. Work gets spread before one pool runs dry.

It is pure Python. It starts no process and opens no network connection. By default it writes nothing. Every pool name, model, command and hint comes from your configuration; nothing about any vendor is built in.

Use the [task router](router.md) for model recommendations and reservations. This gate checks the proposed pool against your snapshot. An allow consumes no router slot.

## Usage

```sh
shit pool-guard --config FILE [--snapshot PATH] [--highwater PATH] --hook
shit pool-guard --config FILE [--snapshot PATH] [--highwater PATH] --target-pool NAME [--task-class CLASS] [--json]
shit pool-guard --config FILE [--snapshot PATH] [--highwater PATH] --status [--json]
```

- `--hook` reads one PreToolUse event from standard input (at most 1 MiB). It writes nothing to standard output. An allow exits 0, silently. A deny prints one sanitized reason line to standard error and exits 2.
- `--target-pool NAME` is the direct check for a launcher: may this pool receive new work now? `--task-class CLASS` names the class of work; a security class is never blocked.
- `--status` prints each configured pool's trusted usage and exits 0. Unknown or untrusted values print as `unknown`, never as `0%`.
- `--json` writes a structured verdict (or status) to standard output. It is not accepted with `--hook`.
- `--config FILE` is a `.toml` or `.json` file holding a `pool_guard` table (and optionally `schema_version = 1`). Without it, the gate reads the `[pool_guard]` table of `.shit/config.toml` in the working directory. A missing policy exits 2. The gate does not search the repository root for `config.toml` or use the router's `shit.toml`.
- `--snapshot PATH` overrides `snapshot_path` from the policy. A relative path is resolved from the working directory.
- `--highwater PATH` enables peak tracking or overrides the policy's `highwater_path` for this invocation.

## Exit codes

| Exit code | Meaning |
|---:|---|
| `0` | Allowed (a warn-mode warning or a missing-data notice may be printed to standard error), or `--status` printed cleanly. |
| `2` | Denied, or failed closed on any error: invalid arguments, `--help` or `-h` in any mode, a corrupt or unsafe policy, a malformed or oversize event, an unknown pool, or any unexpected exception. |

`--help` exits 2 on purpose, like `shit dispatch-check`: a launcher or hook that treats exit 0 as allow cannot be bypassed by `--help`.

## Example policy

This is a generic example with a lead pool, two worker pools, a spillover worker pool and a security pool. The names, models and commands are placeholders; use your own.

```toml
schema_version = 1

[pool_guard]
mode = "block"
spread_pct = 8.0
short_window_hot_pct = 80.0
short_window_cool_pct = 50.0
weekly_high_pct = 70.0
lockdown_pct = 95.0
stale_seconds = 1800
fail_closed_on_missing = false
snapshot_path = "/var/lib/quota/pools.json"
exempt_subagents = ["research"]

[pool_guard.pools.lead]
role = "lead"
priority = 0
command_hint = "dispatch this to the worker-a launcher"
match_models = ["lead-model", "lead-model-*"]

[pool_guard.pools.worker-a]
role = "worker"
priority = 1
command_hint = "run it with worker-a-cli"
match_models = ["worker-a-model"]
match_commands = ["worker-a-cli"]

[pool_guard.pools.worker-b]
role = "worker"
priority = 2
command_hint = "run it with worker-b-cli"
match_models = ["worker-b-model"]
match_commands = ["worker-b-cli"]

[pool_guard.pools.spillover]
role = "worker"
priority = 9
command_hint = "run it with spillover-cli (last resort, metered)"
match_commands = ["spillover-cli"]

[pool_guard.pools.security]
role = "security"
priority = 0
match_models = ["security-model"]
match_commands = ["security-cli"]
```

The same table works as JSON: `{"schema_version": 1, "pool_guard": {...}}`.

### Policy keys

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"block"` | `block` denies, `warn` allows with a warning on standard error, `off` allows everything (the policy is still validated). |
| `spread_pct` | `8.0` | Number above 0 and at most 100. Deny when the target pool's weekly used percent is at least this many points above the coolest eligible worker pool. |
| `short_window_hot_pct` | `80.0` | Deny when the target's short window (for example 5 hours) is at or above this while an eligible worker has a confirmed short window below `short_window_cool_pct`. |
| `short_window_cool_pct` | `50.0` | The "cool" bound for the short-window rule. Must be below the hot bound. |
| `weekly_high_pct` | `70.0` | Deny when the target's weekly percent is at or above this while an eligible worker pool is below it, even inside the spread. Must be below `lockdown_pct`. |
| `lockdown_pct` | `95.0` | A pool at or above this is not eligible to receive work. A non-security call to a pool at or above it is denied when an eligible pool exists. |
| `stale_seconds` | `1800` | A reading older than this, or dated more than 300 seconds in the future, is unknown. |
| `fail_closed_on_missing` | `false` | `false` allows with a visible notice when the target's usage is unknown; `true` denies (exit 2). |
| `readiness_enabled` | `false` | Verify each candidate pool's local readiness (enabled flag, executable/config paths, and readiness observations) before routing to it. |
| `readiness_stale_after_s` | `300.0` | Maximum age in seconds of a pool readiness observation (positive finite number up to `10000000.0`). |
| `readiness_fail_closed` | `true` | `true` treats unknown readiness as unavailable; `false` permits routing when readiness is unknown. |
| `snapshot_path` | none | Path to the read-only JSON snapshot. |
| `highwater_path` | none | Optional JSON file for peak usage per pool and window. Relative paths start in the working directory. Omit to disable state reads and writes. |
| `highwater_jitter_seconds` | `60.0` | Maximum difference in reset times for the same window, from 0 through 3600 seconds inclusive. |
| `pools` | none | Table of pool definitions (below). |
| `default_pool` | none | Pool used for a subagent call that names no model, or none that matches. Without it, the only `lead` pool is used; if there is not exactly one, the call is allowed with a notice. |
| `primary_pool` | none | Optional configured worker pool name. Setting a primary replaces weekly spread balancing with ordered pace-based routing into `spillover_pools`. |
| `spillover_pools` | `[]` | Ordered list of distinct configured worker pool names used when `primary_pool` exceeds `primary_pace_limit`. |
| `primary_pace_limit` | `1.0` | Positive finite pace threshold above which work shifts from `primary_pool` to `spillover_pools`. |
| `window_seconds` | `604800.0` | Positive finite pace window duration in seconds (default 7 days). |
| `min_elapsed_percent` | `14.2857` | Lower clamp on effective elapsed percent for post-reset weekly pace damping (0 to 100; set to `0` for the raw ratio). |
| `min_used_percent` | `0.0` | Minimum weekly used percent floor before pace triggers spillover (0 to 100). Short-window hot and lockdown rules remain unconditional. |
| `exempt_subagents` | `[]` | Subagent types allowed regardless of balance, unless the target pool is at or above `lockdown_pct`. |
| `security_exempt_flags` | `["--class security", "--class=security", "--class security-review"]` | Flags that make a shell command unconditionally immune from balance blocks. A flag counts only as an unquoted word among the arguments of the one command it is meant for: not in another command of the same line, not inside quotes, and not in a `#` comment. A flag name that appears twice on one command (for example `--class security --class implementer`) grants nothing. A `--class VALUE` entry also names the structured task classes (`--task-class`, or `task_class` / `class` on an Agent call) that are security work. |

A pool table has `role` (`lead`, `worker` or `security`, default `worker`), `priority` (integer 0 to 1000; lower wins a tie, default 0), `command_hint` (one line, at most 200 characters, shown in a deny), `match_clients` (up to 16 lowercase client slugs scoping `match_models` overlap checks), `match_models` and `match_commands` (lists; a trailing `*` matches a prefix), `enabled` (boolean, default `true`), and optional absolute paths `executable` and `config_path` verified when readiness checks are enabled. A command may belong to only one pool, and model patterns may not overlap within the same client scope. Unknown keys anywhere are rejected.

## Usage snapshot

The snapshot is JSON, at most 1 MiB, read through the same confined reader as the policy: every component from `/` is opened with `O_NOFOLLOW`, the file with `O_NONBLOCK`, and it must be a regular single-link file. A symlink, FIFO, directory, hard link, oversize file, duplicate key, `NaN` or `Infinity` makes the whole snapshot unusable. Two shapes are accepted:

```json
{"pools": {"worker-a": {"weekly_used_pct": 2.0, "short_used_pct": 5.0, "as_of": 1800000000}}}
```

`as_of` is epoch seconds or an ISO 8601 time with a time zone; a top-level `as_of` applies to pools that have none. The second shape is the `quota` object written by [FAFO](https://github.com/ChiefGyk3D/FAFO): either a `windows` list (with `label` `wk`/`weekly` or `5h`/`short`, `used_percent`/`used_pct`, and `as_of`, `taken - age_s`, or per-window `captured_at`) or a flat Codex row (`wk`/`weekly`, `5h`/`five_hour`, `as_of`, `stale`: `0`/`false`). An entry with `stale` true or `1` is unknown. Each entry's `age_s` is counted back from the snapshot's own top-level `taken` time (epoch seconds or an ISO 8601 time with a time zone), so the reading's time is `taken - age_s` and an old snapshot ages out. It is never counted from the moment the gate runs. With no valid `as_of`, `captured_at`, or `taken - age_s`, the entry is undated and therefore unknown.

A reading is never invented. A missing value, a value outside 0 to 100, a stale or undated entry, or a future-skewed entry is unknown, and an unknown pool is skipped as a comparison target.

### Optional peak tracking

Set `highwater_path = "state/peaks.json"` in `[pool_guard]` or pass `--highwater state/peaks.json`. Use a separate file for each set of pools. Hook, target and status checks share peaks when they use the same file. Only fresh readings for configured pools with a future reset time participate. The snapshot stays read-only.

Generic snapshots can include `weekly_resets_at` and `short_resets_at` on each pool. In the quota format, windows can supply `resets_at`, `reset_time` or `resets_in_s`. Flat rows accept the generic reset fields or `wk_resets_in_s` and `5h_resets_in_s`. Absolute times use epoch seconds or timezone-aware ISO 8601. Relative seconds count from the reading time or the snapshot's `taken` time.

If weekly usage falls from 38% to 6% with the same reset time, the gate still uses 38%. Small timestamp changes within `highwater_jitter_seconds` keep the original reset time as the reference. A later reset beyond that tolerance starts a new peak. An older window cannot replace a newer one. Once the stored reset expires, the next valid reading starts fresh. Short and weekly peaks are independent.

The gate creates missing directories with mode `0700` and the state file with mode `0600`. Use a private parent directory owned by the running user. Linux also permits group access for a user-private group. State is limited to 16 KiB. If the path contains a symlink, permissions are unsafe, the file is corrupt or oversized, or the directory lock stays busy for 0.25 seconds, the gate uses the snapshot percentage for that reading.

## Decision order

1. A tool that is not an `Agent`, `Task`, `invoke_subagent`, `Bash` or `run_command` call is allowed immediately and silently. So is a shell command that matches no pool's `match_commands`. A shell command is split into commands at `;`, `&&`, `||`, `|`, `&`, parentheses, and an unquoted newline; every command that matches a pool is checked, and a deny for any one of them denies the whole call.
2. Security work is allowed unconditionally: a shell command whose own arguments carry a `security_exempt_flags` flag exactly once, an Agent call whose structured `task_class` (or `class`) field names a security class or a `security` pool, a call aimed at a `security` pool, and a `--task-class` that names a security class. An Agent call's prompt, description and subagent text are never searched for flags.
3. A subagent type in `exempt_subagents` is allowed unless the target is at or above `lockdown_pct`.
4. The target's usage must be known. If not, `fail_closed_on_missing` decides.
5. The eligible pools are `worker` pools other than the target, with a known weekly reading below `lockdown_pct`, ordered by weekly percent, then `priority`, then name. The target is denied at lockdown, on the spread rule, on the weekly-high rule, or on the short-window rule, naming the target percent, the cooler pool's percent, the spread limit and the cooler pool's `command_hint`. When no eligible pool is cooler, the call is allowed: blocking it would only stall work.

A deny reason is one sanitized line. It never contains prompt text, command text, paths, or secrets.

### Shell hook limits

Shell hook mode reads the command text; it does not run a shell, so it refuses what it cannot verify instead of guessing:

- A command name built by the shell is denied: an unescaped `$` or backtick outside single quotes in the command word (`$cmd go`, `"$cmd" go`, ``wo`printf rker-a-cli` go``, `wo$(printf rker-a-cli) go`). Arguments may still use `$` and substitutions (`echo "hello $USER"`, `git commit -m "$(cat f)"`).
- `eval` with a `$` or backtick in its text, and `sh`, `bash`, `zsh`, `dash` or `ksh` with `-c` and such a script, are denied. A static `eval 'text'` or `-c 'text'` is checked as a command of its own. `builtin` and `setsid` are unwrapped like `command`, so `builtin eval "$x"` is denied too.
- A shell that reads its commands from standard input is denied, because the text is not on the command line: a pipe into it (`echo ... | bash`), a `<`, `<<` or `<<<` redirection, `-s`, a dynamically built shell option (`bash "$OP" ...`), or no script operand at all (bare `bash`). Regular static script invocations (`bash scripts/build.sh`, `source ./env.sh`) are intentionally allowed in hook mode so developer tooling and virtualenvs keep working; wrapper scripts that dispatch workers should enforce the gate directly via `shit pool-guard --target-pool` (below). `source` and `.` are denied when given a built operand (`source "$f"`) or a process substitution (`source <(...)`).
- A security flag grants nothing when a built word (`$EXTRA`, `"$(...)"`) appears among the arguments before an unquoted `--`, since that word could be a second `--class`. Words after `--` are positional and do not matter.
- A `$(...)`, backtick, or `<(...)` / `>(...)` process substitution (outside quotes) is parsed with quote-aware balancing, so it ends at its real closing parenthesis and never reads the commands after it. A pool command anywhere inside one is denied, even with a security flag. An unclosed or too deeply nested (more than 16 levels) substitution is denied. In `warn` mode these findings allow with a visible warning instead.

For an enterprise wrapper script, the recommended boundary is structured: have the launcher call `shit pool-guard --target-pool NAME --task-class CLASS`, which takes no shell text at all, instead of relying on shell hook mode to recognize the command.

## Hook wiring

`shit pool-guard --hook` follows the same exit-code contract as `shit dispatch-check`, so the [fail-closed hook wrapper](failclosed.md) turns it into the right answer for each client:

```sh
python3 scripts/failclosed_run.py --client antigravity --timeout 10 --silent-allow -- \
  python3 -m shit pool-guard --config /etc/shit/pools.toml --hook
```

For Codex or Claude Code use the same command with `--client codex` (exit 2 and a stderr reason is their native deny). For Antigravity a deny is exit 0 with `{"decision": "deny", ...}` on standard output, which the wrapper writes.

Use [dispatch-check](dispatch-check.md) to vet a worker's brief and `pool-guard` to vet which pool pays for it; a launcher runs both:

```sh
shit dispatch-check --client NAME --brief-file brief.md --model MODEL_ID --kind implementer || exit 2
shit pool-guard --config /etc/shit/pools.toml --target-pool worker-a --task-class implementer || exit 2
```

## CIA impact

- **Confidentiality.** The gate only reads two local files and writes one line to standard error. It never sends data anywhere. Reasons carry pool names, percentages and your own `command_hint`, never prompt or command text.
- **Integrity.** A corrupt, symlinked, oversize or mistyped policy always denies (exit 2), including when the policy says `mode = "off"`. Duplicate keys, `NaN`, unknown keys and out-of-range numbers are rejected, so two parsers cannot read the same policy two ways. Unknown usage is never treated as 0 percent.
- **Availability.** A missing, stale or future-dated snapshot allows with a visible notice unless you set `fail_closed_on_missing = true`, so a broken meter does not stop work by default. Security work is never blocked by balance, and an everything-saturated state allows instead of stalling. Set `fail_closed_on_missing = true` where an unmetered spend is worse than a stopped tool.

## Limits

- This is a cost-routing control, not an authorization boundary. A caller who can write the command can also add a security flag to it, or set the structured task class; the flags exist so that adversarial security review is never diluted. They are matched as whole unquoted words among the arguments of the one matched command, or in the structured task class field, and never in free-form prompt text.
- Matching is by configured model and command words only. A call that spends from a pool by some other route is not seen.
- The gate does not refresh the snapshot. Whatever writes the snapshot owns its freshness; `stale_seconds` bounds how old a reading may be.
