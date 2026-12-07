# Optional external launcher

`python3 tools/shit-launch.py PLAN` runs a reviewed format 1 JSON export; use `-` to read it from standard input. This POSIX-only script is a convenience to review before use. It is not part of the installed package. It does not claim or update a task, prevent duplicate launches, or provide recovery records. Keep the plan owner-only: it can contain a brief.

The launcher accepts at most 1 MiB of JSON and a timeout of 1–86400 seconds. It passes only listed environment names that are set, executes the argument array without a shell in a new session, and closes standard input after sending the plan text. At timeout it signals the process group with SIGTERM, then SIGKILL after 0.5 seconds. It captures at most 262144 bytes per output stream, drains excess, and reports total bytes and truncation. Its JSON record contains the SHA-256 of the exact input bytes, adapter, exit status or signal, timeout, elapsed seconds and output counts. Output is omitted unless `--save-output PATH` creates a new owner-only file containing JSON strings; protect that file as sensitive. The launcher itself makes no network requests.

Launcher exit codes are independent of SHIT's CLI codes: 0 means a result record was written, even if the child failed or timed out; 2 means input was refused or the launch or output operation failed. Inspect the record to determine the child's outcome.

## Threat model

Assets include environment values, plan contents, output, and the caller's files. An attacker may supply a hostile plan or task title, attempt shell injection, introduce malformed JSON, substitute a plan symlink, or exhaust memory with output. The launcher treats arguments as individual elements, rejects unsafe plan files and malformed input, filters the environment and bounds capture and time. A plan file must be a regular file owned by the caller and not group or world writable; stdin is trusted to the caller. Duplicate JSON keys are refused.

This is not a sandbox: a reviewed command can access the caller's files, network and inherited privileges, pass secrets to descendants, create a new session that escapes group termination, or change the working directory after validation. A malicious executable can do the same. Review the command, environment names and working directory before execution; never execute an untrusted plan. The launcher cannot guarantee cleanup after its own abrupt termination or system failure.
