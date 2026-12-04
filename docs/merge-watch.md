# Merge watcher

This optional helper invokes an operator-supplied forge adapter from PATH. It does not implement a particular forge CLI: use an adapter you trust, with credentials configured for that adapter. Run from the project root, after adding this to `config.toml`:

```toml
[merge_watch]
gate = "CI green"
method = "squash"
threads = "refuse"
wait_seconds = 120
forge_cli = "example-forge"
required_checks = ["CI green", "security"]
env_pass = ["FORGE_TOKEN"]
```

Run `python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567` with the actual PR number and pinned lowercase commit SHA. The configured tracker repository is passed to the adapter. The watcher passes only `PATH`, `HOME`, `LANG`, `LC_ALL`, and `TMPDIR` when set, plus set variables explicitly named in `env_pass`. Name the forge credential in `env_pass` explicitly. Names must be unique uppercase letters, digits or underscores, start with a letter or underscore, and be at most 64 characters; at most 32 names are allowed. `LD_` and `PYTHON` prefixes, `PATH`, and `HOME` are prohibited. The adapter must protect credentials and never expose them in its outputs. Use a trusted PATH and adapter. No adapter is bundled.

The adapter protocol is JSON on stdout, no stdin. Arguments are `REPOSITORY PR status HEAD`, `REPOSITORY PR head`, and `REPOSITORY PR merge METHOD HEAD`. Status returns exactly `{"head":"<40 lowercase hex>","checks":{"CI green":"green","security":"green"},"unresolved_threads":0}`. Each required check must be `green`, `red`, or `pending`. The adapter must return complete, current check and review-thread data, including all pages, and associate checks with the supplied head. Head returns `{"head":"<40 lowercase hex>"}`. Merge must atomically reject a changed head and return `{"merged":true}` only after success. The adapter is responsible for enforcing that atomic comparison and forge-side rules. The watcher cannot detect a naive adapter that ignores the pinned head at merge time. A nonzero exit, invalid or oversized output, missing data, or unknown state needs a human. Pending checks are polled within the total deadline. A timed-out merge may have succeeded; inspect the forge before retrying.

The watcher cannot make its status read and merge atomic over checks and threads: the pinned head guarantees only the same commit. Forge branch protection is the authority at merge time; keep it enabled. The watcher is a second safeguard.

Contract the adapter must keep:

- Return complete, current checks and review threads for the supplied head.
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

The watcher refuses duplicate JSON keys at any depth, non-finite JSON constants, a thread count above 100000, a missing or unknown check, malformed response, or failed adapter call. After every call, including successful calls, it sends SIGKILL to the adapter's process group before a bounded wait to reap the direct adapter. On timeout it first sends SIGTERM. Adapters must not rely on background children. Descendants that start their own session with `setsid()` escape that process group and may survive. Use a service-manager scope, container or cgroup when hard containment of adapter descendants is required. For example (UNVERIFIED: systemd flags could not be checked in this sandbox): `systemd-run --user --scope -p MemoryMax=512M python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567`. SIGKILL is sent before reaping the leader, preventing reuse of its process-group ID before the signal. It rereads the head before merging and supplies the pin to the merge operation. Thread refusal is the default; `ignore` is an explicit opt-out. Adapter output is never printed.

Rejecting non-finite JSON constants during parsing is defense in depth: later response type checks also reject them.
