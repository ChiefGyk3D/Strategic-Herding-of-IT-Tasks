# Review threads

`shit threads` and `scripts/threads_run.py` list the open review threads of a pull request, query lightweight merge-gate thread status, and answer review threads from a file: a reply by REST, a resolve by one GraphQL mutation per thread. They work on any repository and pull request; both are arguments. All traffic goes through the GitHub CLI (`gh`). The `shit` package and the plan contain no token and never read one. The launcher does read your token variables: it passes the pair that matches the trusted host to `gh` (and nothing else of your environment, see below), and never prints or logs their values or the output of `gh`.

This is the configurable port of a thread-handling tool from a companion setup (SHIT issues 55 and 446). Nothing in it is specific to one maintainer.

## Two parts, and why

1. **`shit threads` (inside the package) is a plan builder.** It checks its inputs and prints the exact `gh api` requests as one line of JSON. It never starts a process, opens a socket or reads the environment.
2. **`scripts/threads_run.py` (outside the package) is the launcher.** It reads a plan and runs it with `gh`.

The launcher is outside the `shit` package because SHIT forbids any module of the package from importing a process or network module (`docs/hostile-fixtures.md`, H-29d, enforced by `tests/test_hostile.py`). That rule keeps the wrapper itself from launching anything. The one place that does is a short script you can read in full, and **running it is your own step**: `shit` never calls it. Nothing in the package imports or starts it, and the plan is data you can read before you run anything.

## Use

```
shit threads [--config PATH] [--policy PATH] list   OWNER/NAME PR                      > plan.json
shit threads [--config PATH] [--policy PATH] status OWNER/NAME PR                      > plan.json
shit threads [--config PATH] [--policy PATH] apply  OWNER/NAME PR DISPOSITIONS.json    > plan.json
python3 scripts/threads_run.py [--config PATH] [--policy PATH] [--gh PATH] [--gh-config-dir PATH] [--allow-env NAME ...] plan.json
```

Run the launcher from the directory that holds `plan.json`; the plan file, the dispositions file, the optional policy file and the configuration file must be regular files below the working directory (a path outside it, a symlink, a FIFO and a hard-linked file are refused).

`--config` names a project configuration file (`templates/config.toml`). Its optional `[tracker] host` is the host name of the code host, for a self-hosted server; it is carried in the plan for reading, and it is the only host the launcher will talk to (see below). Without `--config`, or without a `host` key, the host is `github.com`. Pass the same `--config` to `shit threads` and to the launcher.

`--policy` names an optional strict JSON severity triage policy file (at most 16 KiB, nesting at most 4 levels). Without `--policy`, the built-in strict policy applies. Just like `--config`, the launcher never loads a policy file by default and never trusts policy choices from `plan.json`; pass the same `--policy` to both commands when customizing policy.

### The plan

One JSON object (schema `threads-plan`, `schema_version` 2): `schema`, `schema_version`, `kind` (`list`, `status` or `apply`), `host`, `repo`, `pr`, `requests`, and (for `apply`) `dispositions`. For `apply`, `requests` appear in this exact order: the thread read, an optional PR-commits read (present if and only if any disposition carries `fix_commit`), every reply, then every resolve (in the order of the dispositions file). Each request has `op`, `method`, `endpoint`, `query` (graphql only), `comment_id` and `fields`. A plan holds no token. The launcher does not trust the file: it accepts a plan only if it equals, key for key, the plan `shit threads` would build for the same repository, pull request, trusted host, trusted policy and bodies, so a hand-edited endpoint, query, severity, digest, policy field or extra key is refused with exit code 3 before any call.

### list

The launcher reads all unresolved threads, including outdated ones (marked `[outdated]`, because merge gates count unresolved outdated threads as blocking), up to 20 pages of 50 threads and up to 100 comments per thread. More than 1000 threads or more than 100 comments in a single thread fails closed (exit 8) instead of silently truncating. Resolved threads are dropped. Threads are printed grouped by file (each group starts with a `file: ` line, so a hostile path can never begin a line with `::`): the first comment's id, `file:line`, optional `[outdated]`, its 12-hex SHA-256 `[digest:...]` computed over the ordered, length-prefixed transcript of every comment in the thread, the author, the full comment body (never truncated to an unread summary), and an indented `reply <id> <author>: <body>` line for every follow-up comment in the thread. Every whitespace run (tabs, line breaks, the Unicode line and paragraph separators) is normalized to one space, and every other control, bidi, zero-width or format character is written as a `\u` escape. Every line that carries text from the API (a path, an author or a comment body) starts with `file: ` or with two spaces; the summary line and the empty-list line hold only the repository, the pull request number and a count. So a comment cannot start a CI workflow command (`::name::`) or move the cursor.

### status

`status` builds and runs a lightweight GraphQL query (`STATUS_QUERY`) that reads only thread `id`, `isResolved`, and `isOutdated` (up to 20 pages of 50 threads, outdated unresolved threads included, resolved dropped), without pulling comment bodies or failing on threads with more than 100 comments. This is intended for merge-gate callers that only need unresolved thread IDs and counts.

### apply

The dispositions file is a strict JSON list enforcing the read-first digest and severity triage policy. Every row requires:

- `comment_id`: positive integer printed by `list` (the thread's first comment id).
- `comment_digest`: exact 12-character lowercase hex digest printed by `list` (SHA-256 prefix over the full ordered, length-prefixed thread transcript).
- `severity`: one of `critical`, `high`, `medium`, `low`. When any comment in the live thread carries an explicit severity marker (`Severity: Critical`, `[High]`, `**High**`, or a line-leading `Critical:` / `High:` / `Medium:`), `severity` cannot be downgraded below that detected floor.
- `action`: one of `reply`, `reply_resolve`, `skip`.

Non-`skip` rows (`reply`, `reply_resolve`) also require:

- `resolution`: one of `fix`, `wontfix`, `ignore`, `defer`, `escalate`, `note` (`ignore` is always refused).
- `body`: non-empty reply text (at most 2000 characters, no control/bidi/zero-width characters; `\n` is allowed).

Optional policy fields (required depending on severity, resolution and configured policy):

- `fix_commit`: 7-40 lowercase hex git commit SHA (non-degenerate; required for `critical` and `high` `fix` dispositions by default; only allowed when `resolution` is `fix`; verified before any write to uniquely match an actual commit SHA on the pull request).
- `rationale`: concrete visible explanation (at least 12 base visible characters and at least 6 alphanumeric characters after collapsing whitespace and excluding Unicode Mark characters (`Mn`/`Mc`/`Me`), at most 1000 characters by default; rejects control, format, invisible filler and variation-selector characters).
- `owner_approved`: strict JSON boolean (`true` required before `reply_resolve` on a non-`fix` `medium` finding; never allowed to bypass `critical` or `high` fix requirements).

```json
[
  {
    "comment_id": 1001,
    "comment_digest": "5a21d0c18242",
    "severity": "high",
    "action": "reply_resolve",
    "resolution": "fix",
    "fix_commit": "a1b2c3d",
    "body": "Fixed in a1b2c3d."
  },
  {
    "comment_id": 1002,
    "comment_digest": "9f86d081884c",
    "severity": "medium",
    "action": "reply",
    "resolution": "escalate",
    "rationale": "Changing the public CLI schema needs owner confirmation first.",
    "body": "Escalated to owner before resolving."
  },
  {
    "comment_id": 1003,
    "comment_digest": "2c26b46b68ff",
    "severity": "low",
    "action": "reply_resolve",
    "resolution": "note",
    "rationale": "Noted style preference; keeping existing helper name for parity.",
    "body": "Noted; keeping existing helper name for caller parity."
  },
  {
    "comment_id": 1004,
    "comment_digest": "4e07408562be",
    "severity": "low",
    "action": "skip"
  }
]
```

- `reply` posts the body as a reply (`POST repos/OWNER/NAME/pulls/PR/comments/ID/replies`).
- `reply_resolve` posts the reply, then resolves that thread with one `resolveReviewThread` mutation.
- `skip` writes nothing (must not carry `body`, `resolution`, `fix_commit`, `rationale`, or `owner_approved`), but is still checked by the launcher against live thread existence, `comment_digest`, and detected severity floor.

### Severity triage policy

Built-in default policy:

- **Read first**: every row must carry the live 12-hex `comment_digest` printed by `list` over the full thread transcript. If any comment in the thread changed, a follow-up comment arrived, or the thread was unread, the launcher fails closed with exit 3 before writing anything.
- **No silent severity downgrade**: explicit structured severity markers anywhere in the thread (`Severity: Critical/High/Medium`, `[Critical]`/`[High]`/`[Medium]`, `**High**`, or a line-leading `Critical:`/`High:`/`Medium:`) raise the severity floor using an O(n) ReDoS-safe parser (possessive quantifiers, per-line `]` clipping, and an ASCII fast path). Any lower declared `severity` is refused with exit 3.
- **Critical / High**: dismissing (`wontfix`, `ignore`, `defer`, `note`) is blocked. Resolving (`reply_resolve`) requires `resolution: "fix"` and a `fix_commit` uniquely verified against the pull request's commits. `reply` without resolving allows `fix` (with verified `fix_commit`) or `escalate` (with concrete `rationale`). `owner_approved` cannot bypass this rule.
- **Medium**: `fix` is allowed for `reply` and `reply_resolve`. Non-fix dispositions (`escalate`, `defer`, `wontfix`) require concrete `rationale`, and resolving (`reply_resolve`) requires `owner_approved: true`. `ignore` and `note` are blocked.
- **Low**: `fix` is allowed. Non-fix dispositions (`note`, `wontfix`, `defer`, `escalate`) require concrete `rationale` and emit a `noted <id> [low/<resolution>]` audit line only after all writes for that disposition succeed. `ignore` is blocked.

Optional `--policy PATH` JSON keys (unknown keys, invalid bounds, duplicate keys, or attempts to weaken the mandatory safety floor are refused with exit 3):

- `min_rationale_chars` (int, `12..max_rationale_chars`, default `12`)
- `min_rationale_alnum` (int, `6..min_rationale_chars`, default `6`)
- `max_rationale_chars` (int, `12..4000`, default `1000`)
- `require_fix_commit_severities` (list of severities; must always include `"critical"` and `"high"`, default `["critical", "high"]`)
- `medium_non_fix_resolutions` (subset of `["escalate", "defer", "wontfix"]`, default all three)
- `low_non_fix_resolutions` (subset of `["note", "wontfix", "defer", "escalate"]`, default all four)
- `owner_approval_resolve_severities` (subset of `["medium", "low"]`; must always include `"medium"`, default `["medium"]`)
- `record_note_severities` (subset of `["low", "medium"]`, default `["low"]`)

**Refused when the plan is built** (`shit threads apply`, nothing printed): the file is read as strict JSON (at most 256 KiB, nesting at most 4 levels; duplicate keys, `NaN`, a byte order mark, invalid UTF-8 and lone surrogates refused). It must be a non-empty list of at most 200 rows conforming to the schema and policy above.

**Refused by the launcher before the first write:** a plan that does not validate under the trusted host and trusted policy (exit 3), any `comment_id` (including `skip` rows) that is not an unresolved thread of that pull request (exit 9), any `comment_digest` mismatch or declared severity below the thread's detected severity floor (exit 3), any `fix_commit` that does not uniquely match a commit on the pull request (exit 3), or any malformed or truncated GraphQL response (exit 8).

**After the first write:** one call at a time. A reply is never retried (a POST of unknown outcome could double-post). Resolves run only after every reply was accepted, and a resolve counts only when the answer says `isResolved` is true and carries no errors. A `noted` line is emitted only after the final write for that disposition (`reply` for `action: "reply"`, `resolve` for `action: "reply_resolve"`) succeeds. The first failure stops the run and prints how many writes were done; if replies were posted but a resolve failed, resolve that thread by hand or put it in a new file as `skip`.

### What the launcher passes to `gh`

**Host and credential.** A plan file is data anyone may have edited, and the credential goes to whatever host a call names, so the plan never chooses the host. The launcher takes the trusted host only from an explicit `--config PATH` (its `[tracker] host`), otherwise `github.com`. It never reads a configuration file by default, so a file left in the working directory cannot choose the host that receives your token. **A GitHub Enterprise or other self-hosted host needs `--config`**; without it only `github.com` is used. The launcher compares the plan file with the plan built for the trusted host: a null `host` in the file stands for the trusted host (so a null-host plan and a plan naming that host both run, with `--hostname` set to the trusted host), a host that equals it (case aside) is accepted, and anything else is refused before any call with exit code 3 (the message names no host). That substitution of the trusted host for a null is the one deliberate difference from a literal key-for-key match. A `--config` file that is unreadable is refused too (3, 5 or 9). Every call carries `--hostname HOST` for the trusted host.

**Call rules.** No shell (an argument list), stdin closed, a 60 second deadline per call. Output is read in bounded pieces: at most 4 MiB of standard output and of standard error; past that the child is killed and the run stops with exit code 7. Output of `gh` is checked and never shown. A read that returns two threads with the same comment id or the same thread id is refused (exit 8) before any write, because a reply and its resolve could land on different threads.

**Environment.** The launcher never passes your `HOME`. The child `gh` runs with a fresh, private `HOME`, `GH_CONFIG_DIR`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` and `TMPDIR`: new mode-0700 directories made for that run and removed when it ends, even on failure (see the residual below). They are made under a fixed, checked base, never one that your own `TMPDIR`, `TMP` or `TEMP` names (the launcher does not read those three): first `/run/user/UID` if it is yours, not a symlink and mode 0700; otherwise `/tmp`, then `/var/tmp`, if that directory is root-owned and sticky; in every case each ancestor must be owned by root or you and not writable by group or others (a root-owned sticky ancestor excepted). The new directory is made with `mkdtemp`, then checked by descriptor (owner, mode, device and inode). If no base qualifies, the launcher stops with exit 9 and a one-line message before any call. The subdirectories are made relative to the held descriptor, and where there is `/proc` the child's `HOME`, `XDG_*`, `TMPDIR` and `GH_CONFIG_DIR` are `/proc/self/fd/N/<name>` paths through that descriptor, so replacing the path after the check does not change what `gh` uses. The launcher also re-checks the directory (device, inode, owner, mode) immediately before launch (changed: exit 5, nothing run) and after the child exits (changed: exit 5 with a warning, the replaced directory left in place). Residual: a process running as you can still rename the directory, in which case the original is left behind instead of removed; and where there is no `/proc` the paths themselves are used, with only those two re-checks. So no `gh` configuration of yours applies (a `config.yml` can set `api_host` or `http_unix_socket`, which would send authenticated traffic elsewhere; `hosts.yml`, aliases, extensions, pager and proxy settings are equally out). The token then comes only from the token variable pair for the trusted host: `GH_TOKEN` and `GITHUB_TOKEN` for `github.com`; `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` for any other host, never both pairs. The rest of the child environment is `PATH`, `LANG`, `LC_ALL`, `TERM`, `TZ`, `USER`, `GH_PROMPT_DISABLED=1`, `GH_NO_UPDATE_NOTIFIER=1` and `NO_COLOR=1`. `GH_HOST` is not passed; every other variable of the launcher's environment is dropped from the child, as is a value with a control character. (The launcher itself reads only the names it needs; it never lets `TMPDIR`, `TMP` or `TEMP` choose where the private directory goes.)

**Using `gh`'s stored login: `--gh-config-dir PATH`.** If you rely on `gh auth login` rather than a token variable, opt in one configuration directory: an absolute path to an existing directory that you own, mode exactly 0700, with no symlink anywhere in the path, and with no directory above it writable by group or others (a root-owned sticky directory such as `/tmp` is the one exception; a sticky directory you own is refused). Relative: exit 2; missing: 9; anything else: 5. The launcher opens the directory once, checks that descriptor (owner, mode, device and inode against the earlier check), and sets `GH_CONFIG_DIR` to `/proc/self/fd/N` for it, so renaming or replacing the path after the check does not change which directory `gh` reads. Where there is no `/proc`, the path itself is used and the race on it remains. `HOME` stays private. Residual: a `config.yml` or `hosts.yml` in that directory can still redirect traffic or name a socket, so the trust boundary covers everyone who can write there, and everyone who could replace it through a parent directory you did not check.

**Proxy and certificate variables are refused.** A proxy variable together with a certificate authority variable can send your token through a server of someone else's choosing. So the launcher refuses to start (exit 3, naming only the variable) if `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (or their lowercase forms), `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `GIT_SSL_CAPATH` or `NODE_EXTRA_CA_CERTS` is set in its own environment. If you are behind a proxy you trust, opt in per name: `--allow-env HTTPS_PROXY` (repeatable). Only names on that fixed list are accepted, each passes exactly that one variable, and a token name or any other name is a usage error (exit 2). Opting in widens the credential trust boundary to that proxy or authority. `GH_CONFIG_DIR` and the `XDG_*` directories cannot be opted in with `--allow-env`: the child always gets private ones, and the only way to give `gh` a configuration directory is `--gh-config-dir` (below).

**Which `gh` runs (residual risk).** By default the launcher runs the first `gh` found on `PATH`, and gives it your token. Anyone who can put a file earlier on your `PATH`, or replace the selected program, receives the token; the launcher cannot tell a genuine `gh` from a replaced one. To narrow this, pass `--gh /absolute/path/to/gh`. The path must be absolute, without `..`, a regular file (not a symlink), executable, not writable by group or others, and owned by root or you (exit 5; missing, 9; relative, 2). Every directory above it, after resolving links, must be owned by root or you and not writable by group or others, except a root-owned sticky directory such as `/tmp` (exit 5). That establishes that no other non-root user can change the file or its directories through permissions; it does not stop root, or you (or a process running as you), from changing them, and a mode of 0755 on something another user owns is refused for that reason. The launcher opens the file once, checks that descriptor, and runs it through `/proc/self/fd/N` (the file's descriptor is passed to the child), so swapping the path after the check changes nothing. Where there is no `/proc`, the path itself is used and the check-then-use race on it remains. None of this makes the program itself trustworthy, and a hostile process running as you can still replace what you point at.

## Exit codes

The codes are the shared table in [exit-codes.md](exit-codes.md); no new code is added. The same codes apply to both parts.

| Code | Meaning for `threads` |
|---:|---|
| 0 | Done. |
| 2 | Arguments are invalid: bad repository name or number, or an unknown option. |
| 3 | The dispositions file, policy file, configuration or plan was rejected (including digest mismatch, severity downgrade, unverified `fix_commit`, host mismatch, or a proxy or certificate variable set without `--allow-env`). |
| 5 | A dispositions, policy, configuration, plan or `--gh` path violated confinement. |
| 7 | An input or the output of `gh` exceeded a size or depth limit (the child is killed). |
| 8 | GitHub did not answer as required, a thread exceeded 100 comments, or the read named a comment or thread id twice. Before any write this is a failed read (nothing was written). After the first write the printed lines show what was done and where it stopped. |
| 9 | A file, policy or configuration was not found, or a disposition `comment_id` is not an unresolved thread. Nothing was written. |
| 11 | `gh` is missing, cannot start, or a call timed out (60 seconds each). |

Tests: `tests/test_threads.py` (plan builder, validation, severity floor, O(n) ReDoS, policy, helpers) and `tests/test_threads_run.py` (the launcher, against a fake `gh` executable on a temporary `PATH`). `tests/test_hostile.py` H-29d, H-29f and H-29g keep every file under `shit/` free of the process-launching and reflection spellings they list (imports, `os` calls and aliases, `__dict__`, `vars`, `getattr` on a module, `eval`, `exec`, `__import__`, `sys.modules`, and the imports `builtins`, `types`, `inspect`, `gc`, `importlib`, `ctypes`, and deserializers and code loaders that can run code while loading (`pickle`, `shelve`, `marshal`, `dill`, `copyreg`, `runpy`, `zipimport`, `pkgutil` and similar), plus class and function walks such as `__class__`, `__bases__`, `__mro__`, `__subclasses__`, `__code__`, `__closure__`, `__reduce__`, and attribute access named `exec`, `eval` or `modules` on anything). H-29h adds a conservative rule: inside `shit/` the `os` module object may appear only as `import os`, `from os import <allowed name>` or the value of an attribute access from a reviewed allowlist of file and path primitives (H-29i checks that the list names no launcher and is fully used). `os.path` is a module that re-exports `os`, so it may only be the base of a call to a listed path function (`os.path.join(...)`); `os.path.os`, bare `os.path`, `from os import path`, `posixpath` and `genericpath` are failures, like any other use of the module object. These are static checks that cannot prove the absence of every possible spelling, and name the only scripts outside it that may launch one. No test touches the network or a real credential.
