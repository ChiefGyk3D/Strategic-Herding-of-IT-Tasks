# Optional external launcher

`python3 tools/shit-launch.py PLAN` runs a reviewed format 1 JSON export; use `-` to read it from standard input. This POSIX-only script is a convenience to review before use. It is not part of the installed package. It does not claim or update a task, prevent duplicate launches, or provide recovery records. Worker launchers should run `shit dispatch-check` (see [dispatch-check.md](dispatch-check.md)) on the brief and client policy before starting any worker command. Create plan files owner-only from the start (use `umask 077`) in a directory only you can write: a plan can contain a brief. Never reuse a file that was ever writable by another user; a writable descriptor can remain open after permissions change. Copy the reviewed plan to a new owner-only file instead.

Review the plan, run `sha256sum PLAN` on it, then launch with `--expect-digest HEX` using that value. A pinned digest detects a change to the bytes read between review and launch, including a rewrite through an already-open writable descriptor. Protect the digest itself when recording or passing it. Without a pinned digest, a previously opened writer can replace the plan after review.

The launcher accepts at most 1 MiB of JSON and a timeout of 1–86400 seconds. It passes only listed environment names that are set, executes the argument array without a shell in a new session, and closes standard input after sending the plan text. At timeout, or after the main child exits, it signals the process group with SIGTERM, then SIGKILL after 0.5 seconds. The `group_signaled` field is true when the launcher sent the cleanup signal to the process group because the group still existed at exit. This is normal and does not mean a leftover process was running; `timed_out` records whether the main child exceeded the deadline. It captures at most 262144 bytes per output stream, drains excess, and reports total bytes and truncation. Its JSON record contains the SHA-256 of the exact input bytes, adapter, exit status or signal, timeout, elapsed seconds and output counts. Output is omitted unless `--save-output PATH` creates a new owner-only file containing JSON strings; protect that file as sensitive. The launcher itself makes no network requests.

If setup or the read and write loop raises an exception after spawn, the launcher signals the child group with SIGTERM, waits 0.5 seconds, sends SIGKILL, and reaps the child before reporting the failure. Handlers for SIGTERM, SIGINT, and SIGHUP are installed before opening the working directory and spawning the child, and the previous handlers are restored afterward. A signal before spawn prevents it; a signal during spawn sets a flag that starts group cleanup once the spawn returns, with exit 30 and no result record.

The executable in `argv[0]` is resolved using the minimal child environment: PATH is passed only when listed and set; otherwise the platform default search path is used. Inspect the record to determine the child's outcome. Exit 0 means a result record was written, even if the child failed or timed out. Refusals print exactly the fixed line shown below to standard error; they do not include plan content or paths.

| Exit | Fixed message |
|---:|---|
| 14 | `plan-unreadable` |
| 15 | `plan-not-regular-or-symlink` |
| 16 | `plan-wrong-owner` |
| 17 | `plan-writable-by-others: do not reuse this file; copy the reviewed plan to a new file created owner-only (umask 077) and launch that` |
| 18 | `plan-too-large` |
| 19 | `plan-malformed-json` |
| 20 | `plan-schema` |
| 21 | `plan-format-version` |
| 22 | `argv-invalid` |
| 23 | `environment-invalid` |
| 24 | `cwd-invalid`, `cwd-invalid: directory is writable by others (chmod go-w DIR)`, `cwd-invalid: relative executable in a group-writable directory (use an absolute path or chmod g-w DIR)`, or `cwd-invalid: PATH is relative; use an absolute executable path` |
| 25 | `stdin-invalid` |
| 26 | `timeout-invalid` |
| 27 | `save-output-invalid` |
| 28 | `spawn-failed` |
| 29 | `internal` |
| 30 | `interrupted` |
| 31 | `digest-invalid` |
| 32 | `plan-digest-mismatch` |

The exported `cwd` must be a real path (for example, the output of `realpath`): every component is opened without following symlinks. The final directory must belong to the caller or root and must not be world-writable, including with the sticky bit. A group-writable directory is refused when `argv[0]` is relative, including a bare name; an absolute executable path is accepted. For a bare name, a listed and set PATH must contain only absolute, nonempty entries. The launcher passes the pinned directory descriptor to the child, which uses it for `fchdir` and closes it before exec; the executed program inherits no descriptor for the pinned directory from the launcher. The standalone launcher is single-threaded, so its `preexec_fn` can safely do this before execution.

The main child is observed with `waitid` without reaping; its zombie reserves the process group ID until SIGTERM and SIGKILL cleanup is complete. Remaining streams are drained for at most the 0.5-second cleanup grace plus a fixed 2-second interval after cleanup starts. If still open, they are closed, `streams_abandoned` is true, and each affected stream is marked truncated. A descendant that calls `setsid` escapes group signals and is not killed; its streams are cut off. SIGTERM, SIGINT, or SIGHUP to the launcher starts group cleanup and exits 30 (`interrupted`) without a result record.

## Threat model

Assets include environment values, plan contents, output, and the caller's files. An attacker may supply a hostile plan or task title, attempt shell injection, introduce malformed JSON, substitute a plan symlink, or exhaust memory with output. The launcher treats arguments as individual elements, rejects unsafe plan files and malformed input, filters the environment and bounds capture and post-spawn time. A plan file must be a regular file owned by the caller and not group or world writable; stdin is trusted to the caller. Duplicate JSON keys are refused. `--expect-digest` accepts exactly 64 lowercase hexadecimal characters and compares SHA-256 before plan validation or execution. The launcher compares two metadata snapshots and refuses an observed change of size, modification time or change time with `plan-unreadable`. This is defense in depth, not a guarantee: coarse timestamps and already-dirty shared mappings can hide a same-size change. Only `--expect-digest` binds execution to the reviewed bytes.

This is not a sandbox: a reviewed command can access the caller's files, network and inherited privileges, pass secrets to descendants, create a new session that escapes group termination, or change its own working directory. A malicious executable can do the same. Review the command, environment names and working directory before execution; never execute an untrusted plan. The launcher cannot guarantee cleanup after its own abrupt termination or system failure.

## Residual risks

Plan paths are opened component by component without following symlinks, including intermediate components; stdin is unchanged. Signals captured after execution and before handler restoration are reported as interrupted. A signal arriving after the previous handlers are restored follows those handlers.

A child can escape cleanup by creating a new session with `setsid`. Same-UID attackers are outside the threat model. Executables and their directories are not verified or pinned. Other users who can write an accepted group-writable cwd can still alter files the program reads there; the launcher cannot protect those files. A process can retain supplementary group credentials after its user is removed from a group in the identity databases, so the rule does not depend on those databases. The caller must ensure executable and PATH directories are trusted.

The wall-clock timeout starts after a successful spawn. A filesystem that never answers a lookup, such as a caller-created FUSE mount, can block spawning indefinitely. The caller must use trusted filesystems for cwd and PATH directories. SIGTERM, SIGINT, and SIGHUP set an interruption flag during spawn, which is honored when Popen returns.

Overrides are limited to 64 entries of at most 256 characters each.

Text-only adapter plans are not launchable.
