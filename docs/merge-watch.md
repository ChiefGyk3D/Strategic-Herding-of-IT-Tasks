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

Run the watcher from a trusted checkout of the base branch, not the pull request head: a pull request can add files, and import path hardening limits but does not eliminate that exposure. Run `python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567` with the actual PR number and pinned lowercase commit SHA. The configured tracker repository is passed to the adapter. The watcher passes only `PATH`, `HOME`, `LANG`, `LC_ALL`, and `TMPDIR` when set, plus set variables explicitly named in `env_pass`. Name the forge credential in `env_pass` explicitly. Names must be unique uppercase letters, digits or underscores, start with a letter or underscore, and be at most 64 characters; at most 32 names are allowed. `LD_` and `PYTHON` prefixes, `PATH`, and `HOME` are prohibited. The adapter must protect credentials and never expose them in its outputs. Use a trusted PATH and adapter. The GitHub adapter accepts only GH_TOKEN or GITHUB_TOKEN as credentials.

`protect_paths` defaults to an empty list, which turns the whole feature off; a pull request can then change the gate. When the list is non-empty, `config.toml`, `scripts/merge_watch.py`, `scripts/gate_grammar.py`, `scripts/gate_yaml.py`, and `scripts/gh_adapter.py` are always protected by a built-in baseline that cannot be removed from the list. The recommended list is the gate workflow and the scripts it calls. Configure up to 64 unique relative paths, each at most 200 characters, using ASCII letters, digits, dot, dash, underscore and forward slash; leading slashes, empty components and `..` components are rejected. A trailing slash protects a directory and its descendants. Paths are normalized and matched case-sensitively, without globs: case-only differences do not match. Unicode look-alikes and trailing slashes in changed paths are invalid adapter answers. Only changed protected paths are considered, so a separate `judge_changed_only` setting would duplicate the default behavior. To allow a particular protected change, append `--allow-gate-change HEAD` with the exact pinned lowercase head; the watcher prints a fixed message when it uses the allowance.

The adapter protocol is JSON on stdout, no stdin. Arguments are `REPOSITORY PR status HEAD`, `REPOSITORY PR head`, `REPOSITORY PR changed HEAD`, `REPOSITORY PR gatefiles PATH HEAD`, and `REPOSITORY PR merge METHOD HEAD`. Status returns exactly `{"head":"<40 lowercase hex>","checks":{"CI green":"green","security":"green"},"unresolved_threads":0}`. Each required check must be `green`, `red`, or `pending`. The adapter must return complete, current check and review-thread data, including all pages, and associate checks with the supplied head. Head returns `{"head":"<40 lowercase hex>"}`. Changed returns exactly `{"head":"<40 lowercase hex>","changes":[{"status":"renamed","path":"new/path","previous_path":"old/path"}]}` for the supplied head, with at most 1000 changes. Each change has exactly `status` and `path`, plus `previous_path` only for `renamed` and `copied`, where it is required. Status must be `added`, `modified`, `deleted`, `renamed`, or `copied`. The adapter must report renames and copies with the old path; the watcher refuses answers that do not. Both paths are checked against the protected entries. Each path follows the same character and component rules as protected paths, is at most 300 characters, and cannot end in a slash. A mismatched head or malformed answer refuses the merge. For each configured gate file in order, gatefiles reads the requested path at the supplied immutable head and returns exactly `{"head":"<40 lowercase hex>","path":"<requested path>","content":"<UTF-8 text>"}`. Head and path must exactly match the request. Content must contain no NUL and fit the configured byte and line limits. Each complete JSON answer must be smaller than 65536 bytes; JSON overhead and escaping can make content near `grammar_max_bytes` impossible to return even when it meets that content limit. Oversized answers are refused, never truncated. No merge call is started after a refusal, and the merge call is made once. A failed call needs a human. With no configured files no gatefiles call is made. All validated contents are held in memory and inspected before merge. Merge must atomically reject a changed head and return `{"merged":true}` only after success. The adapter is responsible for enforcing that atomic comparison and forge-side rules. The watcher cannot detect a naive adapter that ignores the pinned head at merge time. A nonzero exit, invalid or oversized output, missing data, or unknown state needs a human. Pending checks are polled within the total deadline. Any failure after the merge adapter is spawned, or an interrupt during spawn, may mean it succeeded; inspect the forge before doing anything.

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
| 12 | Gate workflow outside the grammar, needs a human |

The watcher refuses duplicate JSON keys at any depth, non-finite JSON constants, a thread count above 100000, a missing or unknown check, malformed response, or failed adapter call. After every call, including successful calls, it sends SIGKILL to the adapter's process group before a bounded wait to reap the direct adapter. On timeout it first sends SIGTERM. Adapters must not rely on background children. Descendants that start their own session with `setsid()` escape that process group and may survive. Use a service-manager scope, container or cgroup when hard containment of adapter descendants is required. For example (UNVERIFIED: systemd flags could not be checked in this sandbox): `systemd-run --user --scope -p MemoryMax=512M python3 scripts/merge_watch.py 123 0123456789abcdef0123456789abcdef01234567`. SIGKILL is sent before reaping the leader, preventing reuse of its process-group ID before the signal. It rereads the head before merging and supplies the pin to the merge operation. Thread refusal is the default; `ignore` is an explicit opt-out. Adapter output is never printed.

Rejecting non-finite JSON constants during parsing is defense in depth: later response type checks also reject them.

## Gate workflow grammar

The grammar is enforced when `gate_files` is non-empty, after all adapter responses are validated and before merge. Every gate file must be covered by an explicit `protect_paths` entry. Each script must be protected, and its containing directory must be covered by an explicit directory-prefix entry; the built-in baseline and exact-file entries do not satisfy the directory requirement. `--allow-gate-change HEAD` does not bypass this check.

Workflows must be ASCII only. The parser accepts two-space-indented mappings and sequences, plain and single- or double-quoted single-line scalars, comments, and literal block scalars (`|`, `|-`, `|+`). It refuses duplicate keys, anchors, aliases, tags, flow collections other than a simple `on: [pull_request]` trigger list, document markers, folded blocks, multiline plain or quoted scalars, tabs, control characters, and malformed or ambiguous input. It treats scalars as strings. Limits are `grammar_max_bytes` and `grammar_max_lines` (defaults 65536 and 2000), depth 12, 2000 nodes, and 1000 characters per line; the adapter response limit also applies.

The root permits `name`, `on`, `permissions`, and `jobs`; `concurrency` is refused. `on` accepts only `pull_request`, `push`, `workflow_dispatch`, and `merge_group`, as a scalar, a unique sequence, or a mapping. Mapping values must be empty or mappings containing only `branches`, `branches-ignore`, `paths`, `paths-ignore`, and `types`, each a sequence of scalars. Expressions and flow collections in filters are refused. Permissions at the root or job level must be `read-all` or a mapping of lowercase permission names to `read` or `none`. Missing permissions use repository defaults; operators should set those defaults. Jobs permit `name`, `runs-on`, `needs`, `permissions`, `timeout-minutes`, and `steps`; steps permit `name`, `id`, `run`, `shell`, and `timeout-minutes`. Timeouts are one to six ASCII digits. Other metadata has a restricted string, list, or mapping shape; jobs and steps must be nonempty. At most 200 jobs and 500 steps are accepted. Shell is `bash` or `sh` when supplied. Each nonblank, noncomment run line must be an allowed interpreter, optional allowed no-value flags, a literal protected repository script, and up to 16 bounded literal arguments. `grammar_interpreters` defaults to `python3` and `bash`; `grammar_flags` defaults to `-e`. The validator rejects flags that supply code or suppress execution and commands that wrap or do not run a script: `bash -n scripts/check.sh` and `python3 --version scripts/check.py` can exit successfully without running the script. The operator remains responsible for the meaning of every allowed flag. List only flags that take no value: the grammar cannot know interpreter flag arity, and a flag consuming the next token could swallow the script. See [configuration](config.md) for the ranges and path rules.

| Class | Example refused |
| --- | --- |
| workflow shape | a step with `uses` |
| expression | `${{ value }}` anywhere in the file |
| shell syntax | `python3 ci/check.py; other` |
| unsupported command | `python3 -c pass` |
| unprotected script | `python3 other/check.py` outside protected paths |

Each refusal prints `gate workflow refused: <class>; needs a human` and exits 12 without printing its detail or workflow content. `uses` steps are refused. The check does not run or evaluate workflows, expressions, scripts, actions, or installs. A protected script can do anything; acceptance does not establish its safety or replace forge protections.

Each script named by a gate workflow must be a regular repository file at the pinned head. After every workflow passes the grammar, the watcher fetches each unique script through the pinned `gatefiles PATH HEAD` adapter call and discards its content before merging. The `grammar_max_bytes` and `grammar_max_lines` limits apply to scripts too; a larger script is refused. Raise `grammar_max_bytes` up to its configured limit or split the script. The reference adapter refuses symlinks, directories and submodules by type. Protect script directories by prefix: the gate-file change guard catches a parent directory converted into a symlink when that path is protected.

A pull request can add a sibling module that shadows an import and exits successfully before a protected Python check runs. Similar sibling files can affect other interpreters, so protecting only the script file is insufficient. List its containing directory as a directory entry such as `scripts/ci/`; a root-level script requires `./` to protect the whole repository.


## Options

| Option | Purpose |
| --- | --- |
| `--allow-gate-change HEAD` | Permit a protected change at the pinned head. |
| `--allow-setup-line HEAD LINE` | Attest one exact setup line at the pinned head; repeat up to eight times. |

## Setup-line attestation

Configure `grammar_setup_installers` to a subset of `apt`, `apt-get`, `aptitude`, `dnf`, `yum`, `zypper`, and `apk`. This closed set contains package managers whose `update` and `install` commands are modeled; other installers must go through a protected script. Supply `--allow-setup-line HEAD LINE` for each line, with LINE as one shell argument. HEAD must equal the pinned head; the complete decoded workflow line must equal LINE byte for byte, including whitespace. Each allowance covers exactly one occurrence of that line across all jobs and gate files. Identical occurrences require separate allowances; extra allowances are unused. It is independent of `--allow-gate-change`. The watcher prints `setup line allowance used` for each consumed allowance.

| Setup grammar | Accepted | Refused |
| --- | --- | --- |
| Up to four parts joined by exactly ` && ` | `sudo apt-get update -qq && sudo apt-get install -y python3` | `apt-get update; apt-get install git` |
| Configured installer, optional leading `sudo`, then `update` or `install` | `apt-get update` | `sudo sh install git` |
| Flags `-y`, `-q`, `-qq`, `--yes`, `--quiet`, `--no-install-recommends` only | `apt-get install -y --no-install-recommends git make` | `apt-get install -o x git` |
| Update accepts flags only; install requires up to 32 plain lowercase package names | `apt-get install git` | `apt-get update git` or `apt-get install ./x.deb` |

Flags may repeat and may appear after package names. Package names ending in `-` or `+` are refused because apt treats them as removal or installation modifiers; this also refuses `g++`, which requires a protected script. Package names have at most 64 characters, start with a lowercase letter or digit, and otherwise contain only lowercase letters, digits, `+`, `.`, and `-`. Suffixes `.deb`, `.sh`, `.py`, `.pl`, and `.rb` are refused. Lines are limited to 500 characters. Invalid lines, an empty installer list, a wrong head, more than eight allowances and unused allowances are usage errors (exit 2) when the grammar scan completes without a refusal. A grammar refusal takes precedence (exit 12). A package can run code in CI; attestation does not establish package safety. Exact attestation is safer than loosening the general grammar because unrelated commands remain subject to the existing checks.


## Exit code contract

Each output line is fixed; notices `gate change allowance used` and `setup line allowance used` may precede the final message. Notices are included in the success text. The complete success text is written in one write and then flushed; consumers must rely on the exit status. A merge adapter spawn failure exits 10 and is safe to retry after fixing the adapter. Exit 13 means the adapter was spawned or an interrupt occurred during spawn. Output produced by imported code before the watcher can apply its sanitizer, such as a modified checker module in an untrusted checkout, is outside this contract. Run the watcher from a trusted checkout of the base branch: the protected built-in baseline can refuse changed gate_grammar.py, gate_yaml.py, or merge_watch.py with exit 11 only when the watcher itself is trusted. Refusal detail words are test-only and are never printed.

| Exit code | Fixed message | Meaning | Operator action |
| --- | --- | --- | --- |
| 0 | `merged` | Merge accepted | None |
| 1 | `check failed` | A required check failed | Inspect the check |
| 2 | `usage or config error` | Arguments or configuration are invalid | Correct the arguments or configuration |
| 3 | `threads unresolved` | Review threads remain unresolved | Resolve the threads |
| 4 | `head moved` | The head changed | Review the new head and retry |
| 5 | `timed out` | The deadline expired | Inspect the adapter and checks before retrying |
| 10 | `needs a human` | A response or operation could not be trusted, or the merge adapter failed to spawn | Inspect the adapter and configuration; a spawn failure is safe to retry after fixing the adapter |
| 11 | `gate files changed, needs a human` | A protected file changed | Review it and supply an exact-head allowance if appropriate |
| 13 | `merge outcome unknown; check the forge, do not replay; needs a human` | The adapter was spawned or spawn was interrupted; the merge outcome is unknown | Inspect the forge for the pull request's state before doing anything; never replay the merge until its outcome is established |
| 12 | `gate workflow refused: workflow shape; needs a human` | The workflow failed grammar inspection | Review the class below |
| 12 | `gate workflow refused: expression; needs a human` | The workflow failed grammar inspection | Review the class below |
| 12 | `gate workflow refused: shell syntax; needs a human` | The workflow failed grammar inspection | Review the class below |
| 12 | `gate workflow refused: unprotected script; needs a human` | The workflow failed grammar inspection | Review the class below |
| 12 | `gate workflow refused: unsupported command; needs a human` | The workflow failed grammar inspection | Review the class below |


The [grammar design](design/gate-workflow-grammar.md) and [setup-line attestation](design/gate-workflow-grammar.md#setup-line-attestation-and-refusal) explain the accepted forms and their limits. A human must review a refusal:

- **Workflow shape:** the workflow has a form the inspector cannot safely traverse. It refuses because execution might be hidden. Move commands into a protected script, or use an attestation for an eligible setup line.
- **Expression:** an expression can change execution at runtime. It refuses because static inspection cannot establish its result. Use a protected script with literal inputs, or an attestation for an eligible setup line.
- **Shell syntax:** the command contains shell syntax outside the supported literal form. It refuses because additional execution could be concealed. Move the work into a protected script, or attest an eligible setup line.
- **Unprotected script:** the script or its directory lacks the required protection. It refuses because its contents can change without the required review. Protect the script and directory, or attest an eligible setup line.
- **Unsupported command:** the command is outside the supported interpreter and script form. It refuses because its behavior is not modeled. Move it into a protected script, or attest an eligible setup line.
