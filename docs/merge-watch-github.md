# GitHub merge watcher adapter

Install the adapter in a trusted directory on PATH, for example:

```sh
install -m 755 scripts/gh_adapter.py "$HOME/.local/bin/shit-gh-adapter"
```

Configure the repository and adapter (replace the invented values with your own):

```toml
[tracker]
repository = "example/project"

[merge_watch]
gate = "gate / CI green"
method = "squash"
threads = "refuse"
wait_seconds = 120
forge_cli = "shit-gh-adapter"
required_checks = ["gate / CI green"]
env_pass = ["GH_TOKEN"]
protect_paths = [".github/workflows/", "scripts/ci/"]
```

`forge_cli` names the installed lowercase slug. A non-empty token is required: put exactly one of `GH_TOKEN` or `GITHUB_TOKEN` in `env_pass`. The adapter deliberately ignores stored gh logins by using a fresh private configuration directory. For example, with a token already in `GH_TOKEN`, run:

```sh
python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567
```

Use the exact check run name returned by GitHub, including any workflow prefix. The adapter reads all check and review-thread pages within bounded limits and refuses incomplete results. It counts outdated unresolved threads. It refuses unsupported file types and incomplete change lists.

Token permissions (UNVERIFIED): a fine-grained token may require repository Checks: read, Contents: read, and Pull requests: write for these reads and the merge; confirm the minimum permissions for your repository and GitHub deployment before use. GitHub's `--match-head-commit` provides the atomic head comparison; checks and threads can change independently. Keep branch protection enabled to enforce merge requirements at merge time. A timed-out merge may have succeeded: inspect GitHub before retrying.

Merge queues are unsupported: the adapter reports success only after GitHub confirms the pull request is merged.

The compare endpoint is called once with explicit base and head SHAs. GitHub returns files only on the first page and caps them at 300, so the adapter accepts at most 299 files and refuses 300 or more. It accepts `behind`: the head is an ancestor of the base, so the empty diff is safe for `protect_paths`.

Each gh call runs in a separate process group, which is terminated after exit or timeout. A descendant that calls `setsid()` can escape; use a service scope for stronger containment.

Each script named by a gate workflow must be a regular repository file at the pinned head. After every workflow passes the grammar, the watcher fetches each unique script through the pinned `gatefiles PATH HEAD` adapter call and discards its content before merging. The `grammar_max_bytes` and `grammar_max_lines` limits apply to scripts too; a larger script is refused. Raise `grammar_max_bytes` up to its configured limit or split the script. The reference adapter refuses symlinks, directories and submodules by type. Protect script directories by prefix: the gate-file change guard catches a parent directory converted into a symlink when that path is protected.

A pull request can add a sibling module that shadows an import and exits successfully before a protected Python check runs. Similar sibling files can affect other interpreters, so protecting only the script file is insufficient. List its containing directory as a directory entry such as `scripts/ci/`; a root-level script requires `./` to protect the whole repository.

When `protect_paths` is non-empty, the built-in baseline also protects `config.toml`, `scripts/merge_watch.py`, `scripts/gate_grammar.py`, `scripts/gate_yaml.py`, and `scripts/gh_adapter.py`.
