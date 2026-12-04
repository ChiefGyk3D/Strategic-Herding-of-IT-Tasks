# Merge watcher

This optional helper invokes an operator-supplied forge adapter from PATH. A bundled [GitHub CLI adapter](merge-watch-github.md) is available; you may also use another adapter you trust, with credentials configured for it. Run from the project root, after adding this to `config.toml`:

```toml
[merge_watch]
gate = "CI green"
method = "squash"
threads = "refuse"
wait_seconds = 120
forge_cli = "example-forge"
required_checks = ["CI green", "security"]
env_pass = ["FORGE_TOKEN"]
protect_paths = [".github/workflows/ci.yml", "scripts/ci/"]
```

Run `python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567` with the actual PR number and pinned lowercase commit SHA. The configured tracker repository is passed to the adapter. The watcher passes only `PATH`, `HOME`, `LANG`, `LC_ALL`, and `TMPDIR` when set, plus set variables explicitly named in `env_pass`. Name the forge credential in `env_pass` explicitly. Names must be unique uppercase letters, digits or underscores, start with a letter or underscore, and be at most 64 characters; at most 32 names are allowed. `LD_` and `PYTHON` prefixes, `PATH`, and `HOME` are prohibited. The adapter must protect credentials and never expose them in its outputs. Use a trusted PATH and adapter. The GitHub adapter accepts only GH_TOKEN or GITHUB_TOKEN as credentials.

`protect_paths` defaults to an empty list, which turns the whole feature off; a pull request can then change the gate. When the list is non-empty, `config.toml` and `scripts/merge_watch.py` are always protected by a built-in baseline that cannot be removed from the list. The recommended list is the gate workflow and the scripts it calls. Configure up to 64 unique relative paths, each at most 200 characters, using ASCII letters, digits, dot, dash, underscore and forward slash; leading slashes, empty components and `..` components are rejected. A trailing slash protects a directory and its descendants. Paths are normalized and matched case-sensitively, without globs: case-only differences do not match. Unicode look-alikes and trailing slashes in changed paths are invalid adapter answers. Only changed protected paths are considered, so a separate `judge_changed_only` setting would duplicate the default behavior. To allow a particular protected change, append `--allow-gate-change HEAD` with the exact pinned lowercase head; the watcher prints a fixed message when it uses the allowance.

The adapter protocol is JSON on stdout, no stdin. Arguments are `REPOSITORY PR status HEAD`, `REPOSITORY PR head`, `REPOSITORY PR changed HEAD`, `REPOSITORY PR gatefiles PATH HEAD`, and `REPOSITORY PR merge METHOD HEAD`. Status returns exactly `{"head":"<40 lowercase hex>","checks":{"CI green":"green","security":"green"},"unresolved_threads":0}`. Each required check must be `green`, `red`, or `pending`. The adapter must return complete, current check and review-thread data, including all pages, and associate checks with the supplied head. Head returns `{"head":"<40 lowercase hex>"}`. Changed returns exactly `{"head":"<40 lowercase hex>","changes":[{"status":"renamed","path":"new/path","previous_path":"old/path"}]}` for the supplied head, with at most 1000 changes. Each change has exactly `status` and `path`, plus `previous_path` only for `renamed` and `copied`, where it is required. Status must be `added`, `modified`, `deleted`, `renamed`, or `copied`. The adapter must report renames and copies with the old path; the watcher refuses answers that do not. Both paths are checked against the protected entries. Each path follows the same character and component rules as protected paths, is at most 300 characters, and cannot end in a slash. A mismatched head or malformed answer refuses the merge. For each configured gate file in order, gatefiles reads the requested path at the supplied immutable head and returns exactly `{"head":"<40 lowercase hex>","path":"<requested path>","content":"<UTF-8 text>"}`. Head and path must exactly match the request. Content must contain no NUL and fit the configured byte and line limits. Each complete JSON answer must be smaller than 65536 bytes; JSON overhead and escaping can make content near `grammar_max_bytes` impossible to return even when it meets that content limit. Oversized answers are refused, never truncated. A failed or timed-out call needs a human and prevents merge. With no configured files no gatefiles call is made. The content is held in memory and is not parsed yet. Merge must atomically reject a changed head and return `{"merged":true}` only after success. The adapter is responsible for enforcing that atomic comparison and forge-side rules. The watcher cannot detect a naive adapter that ignores the pinned head at merge time. A nonzero exit, invalid or oversized output, missing data, or unknown state needs a human. Pending checks are polled within the total deadline. A timed-out merge may have succeeded; inspect the forge before retrying.

The watcher cannot make its status read and merge atomic over checks and threads: the pinned head guarantees only the same commit. Forge branch protection is the authority at merge time; keep it enabled. The watcher is a second safeguard.

Contract the adapter must keep:

- Return complete, current checks and review threads for the supplied head.
- Return all changes for the supplied head when protection is enabled, including old paths for renames and copies.
- Refuse the merge unless the head still matches and the forge's required-check and review rules are satisfied at merge time.
- Return `{"merged":true}` only after a successful merge.

| Exit | Meaning |
| --- | --- |
| 0 | Merged |
| 1 | Required check failed |
| 2 | Usage or config error |
| 3 | Unresolved threads |
| 4 | Head moved |
| 5 | Deadline expired |
| 10 | Needs a human |
| 11 | Gate files changed, needs a human |

The watcher refuses duplicate JSON keys at any depth, non-finite JSON constants, a thread count above 100000, a missing or unknown check, malformed response, or failed adapter call. After every call, including successful calls, it sends SIGKILL to the adapter's process group before a bounded wait to reap the direct adapter. On timeout it first sends SIGTERM. Adapters must not rely on background children. Descendants that start their own session with `setsid()` escape that process group and may survive. Use a service-manager scope, container or cgroup when hard containment of adapter descendants is required. For example (UNVERIFIED: systemd flags could not be checked in this sandbox): `systemd-run --user --scope -p MemoryMax=512M python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567`. SIGKILL is sent before reaping the leader, preventing reuse of its process-group ID before the signal. It rereads the head before merging and supplies the pin to the merge operation. Thread refusal is the default; `ignore` is an explicit opt-out. Adapter output is never printed.

Rejecting non-finite JSON constants during parsing is defense in depth: later response type checks also reject them.

## Gate workflow grammar (adapter validation, stage 2)

The grammar check is **not enforced yet**. The adapter response is validated, but workflow content is not parsed; see the [gate workflow grammar design](design/gate-workflow-grammar.md). A non-empty `gate_files` enables its configuration: at most 16 unique relative ASCII file paths, each at most 200 characters, with no leading slash, empty or `..` component, NUL, or trailing slash. Each must be covered by an explicit `protect_paths` exact entry or directory prefix; the built-in baseline does not count.

When enabled and absent, `grammar_interpreters` defaults to `["python3", "bash"]` (at most 16 unique lowercase ASCII slugs) and `grammar_flags` defaults to `["-e"]` (at most 16 unique flags beginning with `-` or `--` followed by an ASCII letter or digit and then ASCII letters, digits or dashes). `grammar_setup_installers` defaults to `[]`, making setup attestation unavailable; it permits at most 8 unique lowercase ASCII slugs. Slugs and flags are at most 64 characters. `grammar_max_bytes` defaults to 65536, range 1024–262144; `grammar_max_lines` defaults to 2000, range 10–20000. Limits are integers, not booleans. These defaults are applied only when enabled.

The planned grammar refusal exit code is **12**: gate workflow outside the grammar, needs a human. It is not implemented yet.
