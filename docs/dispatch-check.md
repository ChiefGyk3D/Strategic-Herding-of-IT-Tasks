# Dispatch check

`shit dispatch-check` is a fail-closed pre-launch gate that worker launchers call before starting any worker client. It validates the client name, optional worker kind, model identifier, adapter capability declarations, brief headers, issue tracker verification, and brief file hygiene without starting any subprocess or opening any network connection.

## Usage

```sh
shit dispatch-check --client NAME --brief-file FILE [--model MODEL] [--kind KIND] [--config FILE] [--data-class CLASS] [--target-path PATH]... [--repo OWNER/REPO] [--repo-root DIR] [--json]
```

Call it in a worker launcher before spawning the target client, binding the checked brief bytes by SHA-256 to eliminate check-then-use (TOCTOU) races:

```sh
verdict=$(shit dispatch-check \
  --client codex \
  --brief-file brief.md \
  --model MODEL_ID \
  --kind implementer \
  --json) || exit 2
# Verify the exact brief bytes handed to the worker match verdict["brief_sha256"].
```

Alternatively, enable `[dispatch_check] enforce_on_run = true` in `config.toml` so `shit run` checks the exact in-memory brief bytes inside the same process before exporting a plan (zero TOCTOU).

For machine-readable output, pass `--json`:

```sh
shit dispatch-check --client claude --brief-file brief.md --model MODEL_ID --json
```

Output is one JSON object on standard output: `{"allowed": true, "reasons": [], "brief_sha256": "<64-hex>"}` or `{"allowed": false, "reasons": ["..."]}` (including `"brief_sha256"` whenever the brief file was read and valid UTF-8, and omitting it when the file could not be read). Without `--json`, allowed invocations exit 0 silently and denied invocations print one fixed or sanitized single-line `dispatch-check: <reason>` message per reason to standard error.

## Exit codes

| Exit code | Meaning |
|---:|---|
| `0` | Allowed. Only returned when every configured check passes. |
| `2` | Denied. Every error and non-check path fails closed: `--help` / `-h` (so help flags can never bypass a launcher checking exit 0 as allow), invalid arguments, missing/unreadable/symlink/hard-linked/non-regular/oversize brief or config file, symlink working directory, invalid UTF-8, NUL or control/bidi characters, unknown client or worker kind, missing or disallowed model, brief `role:`/`class:` mismatch, missing or unverified issue reference, missing required adapter capability, detected secret content, or any unexpected exception. |

Reasons never include brief prose, matched secret text, raw file paths, lookup-supplied text, or raw exception messages.

## Policy configuration

All rules are configured in the optional `[dispatch_check]` table of `config.toml` (see [config.md](config.md)). When `--config FILE` is omitted, `shit dispatch-check` reads `config.toml` from the project root if present, or applies safe defaults when no configuration file exists. When `--config FILE` is passed, the file must exist and be a valid regular single-link TOML file (no symlinks anywhere in the path).

Key capabilities:

- **Clients and worker kinds**: defaults to the registered adapter names (`antigravity`, `claude`, `codex`, `copilot`, `prompt`) and default worker kinds (`implementer`, `reviewer`, `researcher`, `planner`, `security`, `transcriber`). Both lists are fully configurable.
- **Brief role/class binding and cyber-tier isolation**: visible `role:` and `class:`/`task_class:` headers in the brief are always inspected (even when `strict_brief_format` is `false`). Any declared `role:` or `class:` must agree with `--kind`. Whenever `--kind` is in `security_kinds` or `--model` matches a configured `[routing] cyber_model`, the brief itself must explicitly declare a security role or security class and agree with `--kind`, preventing an ordinary `role: implementer` or unlabeled brief from being dispatched with a cyber model.
- **Model policy**: `require_model` defaults to `true`. Configure `allowed_models` globally (`"*"`), per client, or per worker kind (exact case-sensitive match on the allow side), and `denied_models` (case/Unicode/punctuation-folded match on the deny side). When `[routing] cyber_model` is configured, any model folding to it is refused unless `--kind` is in `security_kinds`, the brief declares a matching security role/class, and the model matches the exact configured cyber model ID.
- **Linear-time issue matchers and tracker lookup**: `require_issue_ref` defaults to `true` and checks the first `issue_ref_header_lines` non-blank lines outside HTML comments and fenced code blocks using provably linear-time matchers (`task_id`, `github`, `hash`, `jira`, or fixed-prefix templates `prefix:<PREFIX>`). Arbitrary user regular expressions are not accepted, eliminating ReDoS by construction. By default, `issue_lookup` is `"store"` and `issue_patterns` is `["task_id"]`, verifying that an extracted task slug exists and is not closed in the project `.shit/` store. Configure `github`, `hash`, `jira`, or `prefix:<PREFIX>` when using `issue_lookup = "file"` (with `issue_file` pointing to a confined `.shit/` JSON snapshot `{"open": [...]}`), an in-process Python `issue_lookup` callable, or explicit opt-in `issue_lookup = "pattern_only"` (syntax-only matching without tracker verification, never default). Lookup-supplied free-text reasons from callables are discarded and replaced with fixed reason strings.
- **Capability checks**: `[dispatch_check.require_capabilities]` checks `shit.adapters.capabilities()` so worker kinds requiring execution-boundary controls (such as `write_surface_gate` or `sandbox_network_off`) deny clients whose declared level is not `"prevention"`.
- **Brief hygiene and privacy**: bounded component-by-component reads with `O_NOFOLLOW` and `O_NONBLOCK` refuse symlinks in the file path or working directory, FIFOs, directories, devices, and hard links. `privacy_scan` defaults to `true` and denies briefs containing detected secrets or credential patterns without echoing the secret. Set `strict_brief_format = true` to also enforce the full structured `shit.brief` header contract.
- **3-axis decoupled DLP policy (`[dlp]`)**: opt-in in `shit dispatch-check`, activating when `[dlp]` is present in `config.toml` (even an empty `[dlp]` table) or when `--data-class`, `--target-path`, or `--repo` is supplied. Once active, `shit dispatch-check` evaluates `repo_class` (configured project/repo classes take precedence; CLI `--data-class` and `--repo` can only tighten, never relax or widen an unclassified repo), `path_class` (single-walk descriptor-relative `O_NOFOLLOW` confinement under `--repo-root`, returning `target_path_sha256` digests in `--json` output so launchers can verify verified target bytes before use just like `brief_sha256`), and immutable Tier-0 `content_dlp` (secret/deny-term/custom-term scan plus one-way prompt downgrade headers, active even when `[dispatch_check] privacy_scan = false`). Unclassified repositories stay local-only, multi-link hard links always fail closed, tightening path policies (`sensitive_paths`, `private_paths`) fail closed if `--target-path` or `--repo-root` is omitted, and Axis-2 `rule_strictness` applies `warn`/`off` only to configurable workflow rules while immutable security rules always block. See [`[dlp]` in config.md](config.md#dlp).
- **Optional `shit run` integration**: set `enforce_on_run = true` under `[dispatch_check]` to also run these checks inside `shit run` before exporting a plan (see [run.md](run.md) and [launcher.md](launcher.md)).
