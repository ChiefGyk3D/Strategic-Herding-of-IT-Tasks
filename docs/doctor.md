# Doctor

```text
shit doctor [--strict-data-class] [--expect-data-class OWNER/REPO=CLASS] [--config FILE] [--hook-binary PATH ...] [--clone-guard-config FILE] [--failclosed-config FILE | --user-failclosed-config FILE]
shit doctor --hooks-e2e [--json] [--client NAME ...] [--failclosed-config FILE | --user-failclosed-config FILE]
```

Run `shit doctor` inside a project to check Python 3.13 or newer, the store folder permissions, store presence, schema and readability, the Git branch, configured adapter commands on PATH, and offline `[dlp]` repository `data_class` drift. Provider entries in `config.toml` select the adapters to check. When none are configured, doctor lists the built-in adapters as optional. The prompt adapter needs no command. Missing configured adapters are notes and do not cause failure.

Doctor reads Git metadata without launching a process. A detached HEAD is reported as `detached`; the dirty working-tree state is `not checked (doctor does not launch git)`. File names and paths are not printed. Repository text in output is escaped.

When `config.toml` declares `[dlp]` or `[tracker]` (or when `--config FILE`, `--strict-data-class`, or repeatable `--expect-data-class OWNER/REPO=CLASS` is passed), doctor runs an offline read-only `data_class` drift check (`shit/dlp_policy.py`). It flags repositories in `dlp.tracked_repos` missing explicit entries, repositories omitting an explicit `data_class`, and any mismatch against `--expect-data-class`. Without `--strict-data-class`, drift findings are printed as `WARN: data_class drift: ...` notes; with `--strict-data-class`, any finding or missing/invalid configuration fails closed with exit 8. `--config FILE` accepts either a full `config.toml` or a standalone `.toml`/`.json` DLP policy file (opened once with `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks, hard links, FIFOs, and oversize files).

A project without a store reports `store: not initialized (run shit init)` as a note. The check is read-only and makes no network requests. It opens an existing database in immutable mode and checks WAL and shared-memory sidecar state before and after opening the database, and refuses a non-empty WAL or a changed sidecar state because the snapshot could omit newer changes. It also rechecks that the database parent still matches the validated store directory after opening. Close other store users and retry after the log has been checkpointed.

## Hook and Git preflight

Use the same policy file the [fail-closed wrapper](failclosed.md#denial-categories) loads. For example, to check a system policy and then test the client protocols, run these separately.

```sh
shit doctor --failclosed-config /etc/shit/failclosed.toml
shit doctor --hooks-e2e --failclosed-config /etc/shit/failclosed.toml
```

If the wrapper overrides the configured guard on its command line, pass the actual executable's absolute path to `--hook-binary` on the first command. A passing synthetic test alone cannot tell you whether that executable exists.

Ordinary `shit doctor` checks each absolute path supplied with repeatable `--hook-binary PATH`. Supply `--failclosed-config FILE` or `--user-failclosed-config FILE` to also check the executable in the wrapper policy's `guard` argument list. The [wrapper's trust rules](failclosed.md) apply to the policy file. With no binaries selected, doctor reports `hook binaries: none configured`. It does not discover client settings, interpret shell commands, or execute hooks.

The check covers up to 128 paths. It walks directories without following symlinks. Only root and the effective user may own components. World writes are refused. Group writes require a verified Linux single-member user private group. The final file must be regular, free of set-user-ID and set-group-ID bits, and executable by its owner for user-owned files or by others for root-owned files checked by a non-root user. This is a mode check. Mount restrictions and script interpreters are outside its scope.

Doctor checks Git configuration at these locations.

- The system file defaults to `/etc/gitconfig`. Setting `GIT_CONFIG_NOSYSTEM=1` skips the system file even when `GIT_CONFIG_SYSTEM` overrides its path.
- Doctor checks `~/.gitconfig` and the XDG Git config unless `GIT_CONFIG_GLOBAL` replaces both.
- Doctor checks the repository's `.git/config` even when run from a subdirectory. In a linked worktree, it uses `commondir` to locate the shared repository config. Doctor does not support `GIT_DIR` or `GIT_COMMON_DIR`. If either is set, it warns and exits with code 8.
- Doctor also checks any file named by `GIT_CONFIG`.

The `/dev/null` character device disables a file source. Each file is limited to 64 KiB. Doctor compares every nonempty `credential.helper`, including host-specific entries, with the [clone guard](clone-guard.md) defaults or the exact `[clone_guard].allowed_credential_helpers` list in `--clone-guard-config FILE`. An empty helper resets the list and cannot hide a previous finding.

Doctor reads up to 128 numbered `GIT_CONFIG_COUNT` settings. Includes such as `include.path` and `includeIf.*.path`, any `GIT_CONFIG_PARAMETERS`, malformed numbered settings, unsupported syntax such as continued lines, and unreadable explicit files produce a warning and exit 8. Includes are never followed. These checks use fixed messages and omit paths, arguments, values, and exception text. Run the separate synthetic check below to exercise the client protocols.

## Synthetic end-to-end hook self-test (`--hooks-e2e`)

Run `shit doctor --hooks-e2e` as the standard offline package-level self-test, followed by `python3 scripts/hooks_e2e_run.py --require-installed` as the post-install and post-config live-executable verification command before starting a real session. Per [H-29d and H-29f](hostile-fixtures.md), `shit doctor --hooks-e2e` runs 100% in-process with zero subprocesses, network, or GPU dependency inside an isolated `0700` temporary directory and tears down all fixtures in `finally`.

```sh
shit doctor --hooks-e2e
shit doctor --hooks-e2e --json
shit doctor --hooks-e2e --client codex --client antigravity
```

To spawn and verify the actually installed executable hook wrappers (`scripts/failclosed_run.py`, installed `shit`, and `scripts/review_gate_run.py`) as live subprocesses outside the pure package boundary, run:

```sh
python3 scripts/hooks_e2e_run.py
python3 scripts/hooks_e2e_run.py --json --require-installed
python3 scripts/hooks_e2e_run.py --command-dir /path/to/bin --scripts-dir /path/to/scripts
```

### Isolation guarantees

- Creates a verified owner-only `0700` temporary directory outside live user config and state (`~/.config`, `~/.local/state`, `$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`, `$SHIT_STATE_DIR`). Fails closed if `TMPDIR` is untrusted, symlinked, relative, or inside live user config or state.
- Writes synthetic `0600` offline configuration, repository, brief, pool-usage, and hook telemetry fixtures with zero mutation to live user state and removes the directory in `finally` (reporting failure if teardown does not complete cleanly).
- `scripts/hooks_e2e_run.py` strips ambient tokens and filters `PATH` to trusted absolute directories before spawning child processes with explicit argument lists (`shell=False`), bounded timeouts, incremental output caps, and process-group teardown.

### What it verifies

1. **`SessionStart` binding and hook telemetry**: verifies `dlp_policy` classification and `.repo` session binding for synthetic public, private, and unmapped repositories (unmapped fails closed to `sensitive` / local-only), plus `shit hooks status --json` over synthetic throwaway guard logs.
2. **`PreToolUse` fail-closed wrapper protocol (`shit/failclosed.py` and `scripts/failclosed_run.py`)**: verifies synthetic public allow, private-repo deny, and hostile failure modes (crash exit 1, empty JSON object `{}`, unsupported key `{"continue": true}`, duplicate JSON keys, and empty stdout without `--silent-allow`) for every selected client (`codex`, `antigravity`, and any custom client from `--failclosed-config` or `--user-failclosed-config`).
3. **`PreToolUse` dispatch guard and DLP (`shit dispatch-check`)**: verifies synthetic public allow (with 64-hex `brief_sha256`), private-repo cloud deny, private-repo local allow, unmapped-repo cloud deny, hostile prompt-header trust upgrade deny (`data_class: public` on a private repo), one-way prompt-header downgrade deny (`data_class: private` on a public repo), secret-shaped payload deny without echoing the synthetic token, symlink brief confinement deny, `--target-path` traversal deny, invalid `--data-class` deny, and `--help` fail-closed exit 2.
4. **`PreToolUse` pool guard and review gate (`shit pool-guard`, `shit/review_gate.py`, and `scripts/review_gate_run.py`)**: verifies safe read-only commands (`git status`) and docs-only PRs are allowed while hot-pool dispatches, malformed `PreToolUse` JSON, unreviewed code PRs, and wrapped `env gh pr create` bypasses are denied.

### CIA triad impact

- **Confidentiality**: confirms private-repo, unmapped-repo, secret-shape, and hostile-bypass blocks enforce before live work starts, without mutating live state or echoing synthetic tokens.
- **Integrity**: detects packaging drift, broken client protocol shims, and guard regressions mechanically after package install or configuration changes.
- **Availability**: catches `SessionStart` and `PreToolUse` deadlocks offline with bounded timeouts and deterministic pure-ASCII output.

## Exit codes

Exit 8 means hook or Git preflight failed, Python is below the supported floor, an existing store is unreadable or has an unsupported schema, the store folder has any permission or special mode bits outside owner-only 0700, adapter or `[dlp]` configuration is invalid, `--strict-data-class` detected drift or missing configuration, `--hooks-e2e` encountered an untrusted temporary base, invalid fail-closed config, missing required binary, teardown failure, or any stage mismatch, a non-empty write-ahead log is present, or sidecar state changes during the check. Exit 0 means no failure was found, including when the store or adapters are absent (or when all executed `--hooks-e2e` cases pass). Exit 2 means invalid arguments (including malformed `--expect-data-class`, unknown `--client`, or incompatible option combinations). See [exit codes](exit-codes.md).
