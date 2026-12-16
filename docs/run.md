# Export a task plan

SHIT never launches; export the plan and give it to a launcher you control. Use `shit run TASK_ID --adapter codex` to print the argument array, one JSON-encoded element per line. The text and JSON formats both print the exact array, including any brief argument. `--show-brief` is retained as a compatibility option. An export containing the brief is as sensitive as the brief itself and must be stored owner-only. The command prints to standard output only; protect any file created by shell redirection. `--dry-run` is a compatibility no-op: every invocation exports only.

Codex and Claude carry the validated prompt, including the brief, on standard input. Antigravity and Copilot carry the complete prompt as a single argument array element after `-p`, with empty standard input. The text-only prompt adapter has no command array or standard input. Both CLI and dispatch JSON exports contain `format` (integer 1), `adapter`, `argv`, `environment`, `cwd`, `stdin`, `stdin_bytes`, `stdin_text` (the exact standard input text, or null when absent), `overrides`, and `timeout`. When there is no command array, `prompt` contains the copyable prompt. Text output reports standard input use and byte length without printing its content.

The plan includes the project root working directory, accepted overrides, and the recommended timeout. An adapter may allow individual extra arguments with `--override=NAME`; other overrides are refused. Supply `--class CLASS` to apply model routing; a configured cyber model requires a class.

The minimal environment allowlist is exported as data too: it names the variables the launcher should pass. Environment values are never printed. Set `[run]` `timeout` in `config.toml` to recommend 1 through 86400 seconds; the default is 600. The launcher is responsible for applying it.

`shit dispatch` uses `[run] adapter` to select the adapter and writes each plan
under `.shit/exports` by default. `[dispatch] export_dir` can select an absolute
path to a single directory directly under the project's `.shit` state directory.
The directory is opened relative to the validated state directory handle.
The directory must be owned by the caller and not group or world writable, and
must not be a symlink. Plans are created exclusively with owner-only permissions;
the filename contains the task ID only (`TASK.json`). Plan files contain the
brief and are as sensitive as the brief itself. Create the validated task brief
before dispatching. The dispatcher reports the filename for each export.

The package never launches a process: the hostile-input invariant forbids process creation throughout `shit`. The separate POSIX launcher is outside that package. For a command adapter, enable `[dispatch_check] enforce_on_run = true` in `config.toml` so `shit run` checks the exact in-memory brief bytes before exporting (zero TOCTOU), or have your launcher capture `brief_sha256` from `shit dispatch-check --json` and verify the exact brief bytes before spawning the worker. Export and review a plan, then capture the launcher result and record it against a task:

```sh
umask 077
# Option 1 (recommended): set [dispatch_check] enforce_on_run = true in config.toml.
# Option 2 (external launcher): run `shit dispatch-check --json` and verify `brief_sha256`
# matches the exact brief bytes handed to the worker before launching.
shit run TASK_ID --adapter codex --json > plan.json
python tools/shit-launch.py plan.json > result.json
shit run record result.json --task TASK_ID
```

See [dispatch-check.md](dispatch-check.md) for the full policy reference and digest-binding flow.

The launcher writes result JSON to standard output. Record only a successful launcher invocation; refusal output is not a result. The result contains a plan digest and stream counts, not an output digest or environment names. SHIT validates the result schema and rejects extra fields, including environment values. The private evidence file contains the validated result, the task ID, and the SHA-256 and size of the original result bytes. Accepted per-run adapter overrides are recorded as evidence before export. These evidence files are created in the project root with owner-only permissions and must be retained with the project. The repository ignores `run-evidence-*.json*`, including temporary files; other projects should configure their own ignore rules.

Each JSON export records the digest of its exact output bytes against the task before printing the plan. Preserve those bytes when passing the file to the launcher. Export evidence also records the adapter. Each export has its own nonce in its evidence record, including when plan bytes are identical. A result must match the task, digest, and adapter, and the number of recorded results must remain below the number of matching exports. Each validated result can be recorded only once per store, regardless of JSON formatting. Matching export consumption and result insertion are atomic. Each scan is limited to 10,000 matching task evidence records per prefix; exceeding the limit refuses recording. Evidence from older exports without an adapter must be replaced by a new export. Text exports are for inspection and cannot be passed to the launcher. Evidence insertion or directory synchronization failure stops the command.
