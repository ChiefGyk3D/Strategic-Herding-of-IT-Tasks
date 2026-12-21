# Context pressure and session handoff

Use `shit context-rot --stop` as an advisory Stop hook. It can suggest a fresh session or compaction. You decide whether to act. Enable it in the project's `config.toml` with the following table.

```toml
[context_rot]
enabled = true
```

Send one JSON object on standard input and close the stream within 0.5 seconds. The limit is 1 MiB. For example, this event supplies both default signals.

```json
{"hook_event_name":"Stop","session_id":"example","stop_id":"turn-42","turns":42,"context_tokens":75000}
```

Keep `session_id` stable and give each Stop a distinct `stop_id` so retries count once. An absolute `transcript_path` can supply human turn and compaction counts, elapsed duration from timestamps, and the latest assistant usage from a bounded JSONL tail; configure `[context_rot.schema]` for alternate or custom JSONL schemas. When `elapsed_minutes` is not supplied directly, the monitor derives it from configured transcript timestamps or from the persisted session start timestamp recorded on the first observed Stop. Missing signals leave the affected score unknown. A partial scan cannot establish a reset from truncated transcript counts or tail timestamps alone.

By default two consecutive hits trigger a warning. A suggestion requires the higher score and a 15-minute cooldown after the warning. After a suggestion the score must fall to the reset level before another warning. Handoff takes priority over compaction. See [configuration](config.md#context_rot) for tuning.

Stop mode prints a JSON `systemMessage` only when advice is due. Use `shit context-rot --health` with the same input to inspect status and available scores without advancing the session. Degraded checks write a fixed diagnostic to standard error. See [exit codes](exit-codes.md).

Session files store counters, stages, timestamps and recent event hashes under `$XDG_STATE_HOME/shit/context-rot` (default `~/.local/state/shit/context-rot`). Set `SHIT_CONTEXT_ROT_STATE_DIR` to select an absolute private directory owned by you with mode `0700`. Session filenames hash the session ID. Transcript text stays out of state and messages.
