# Run a task

Use `shit run TASK_ID --adapter codex --dry-run` first to inspect the exact argument array and environment names. A dry run never starts a process. `--json` prints the plan as JSON. Task title and summary travel through the adapter's existing prompt channel.

The default uses the adapter's safe permissions. An adapter may allow individual extra arguments with `--override=NAME`; each accepted override appears in dry-run and run output. Other overrides are refused. The text-only prompt adapter has no command to launch.

The child receives only PATH, LANG, LC_ALL, TERM and any environment names declared by its adapter that are present. Values are never printed. `--timeout SECONDS` defaults to 600 and accepts 1 through 86400; on timeout the process group is killed. Captured output is limited to 1 MiB and truncation is reported. Run output reports the exit status, duration, timeout and truncation; captured tool output is not displayed.
