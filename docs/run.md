# Export a task plan

SHIT never launches; export the plan and give it to a launcher you control. Use `shit run TASK_ID --adapter codex` to print the exact argument array, one JSON-encoded element per line. `--json` exports the same data as JSON. `--dry-run` is a compatibility no-op: every invocation exports only.

The plan includes the project root working directory, whether standard input is used and its byte length, accepted overrides, and the recommended timeout. The validated brief is carried in the adapter's standard input plan, not in its argument array. An adapter may allow individual extra arguments with `--override=NAME`; other overrides are refused. The text-only prompt adapter has no command array.

The minimal environment allowlist is exported as data too: it names the variables the launcher should pass. Environment values are never printed. Set `[run]` `timeout` in `config.toml` to recommend 1 through 86400 seconds; the default is 600. The launcher is responsible for applying it.
