# Text guard

`shit text-guard` is an optional tool-call hook for the Bash tool of an AI coding tool. It reads one JSON event from stdin (`tool_name`, `tool_input.command`, `cwd`, `transcript_path`). When the command runs `gh issue|pr create|comment|edit|review`, `gh release create`, `gh gist create` or a `gh api` write with a body longer than `max_chars`, it asks for one of two things:

1. A run of a local-model command (`local_commands`, default `ollama`) earlier in the same turn that did not fail, or
2. A line `local-llm: n/a - REASON` (the word is `marker`) whose reason contains one of `allowed_reasons`. The line must stand alone, optionally after a list marker or `#`, outside a fenced block. A quoted or in-sentence copy does not count. A `verbatim` reason also needs the text to appear in a human message in the transcript.

Enable it in `config.toml` with `[text_guard] enabled = true`; see [configuration](config.md). In `warn` mode (the default) it reports and allows. In `block` mode it denies, in the PreToolUse output format of Claude Code. Any internal error, unreadable input or unreadable transcript allows the call and exits 0, and a transcript that cannot be read is logged as `transcript-unreadable`.

## What counts as a turn

The turn is everything after the last human message in the transcript. Task notices, peer messages and meta events are also user events in the transcript, but a person did not write them, so they do not end the turn. A local-model run before the last human message is not evidence.

## How the body is measured

The length is always the real text, never the command string:

- `--body` and `-b` values, and `gh api` `body=` fields.
- A file named by `--body-file`, `-F` or `--input`, when it is a regular file of at most 256 KB.
- A file that the same command writes with a here-document is measured from the here-document text, because it does not exist yet when the hook runs.

A body that cannot be measured (built by the shell at run time from a variable or substitution, read from stdin, a file the command writes in a form the guard cannot read, `eval`, a wrapper it cannot parse, a command over 256 KB) is treated as long. It accepts a local-model run earlier in the turn. It does not accept an `n/a` line, because the text that would carry the line cannot be read.

Words that only read are not prose: `gh pr view`, `gh issue list` and other read-only verbs, and git commands that cannot run what they quote (`git commit -m "... gh pr create ..."`, `git log --grep`), are never measured. A git command with an alias, pager or exec option is not exempt.

## What a block says

The reason names the command, the length, the flag or file the length came from (or why the body could not be measured), the evidence that was missing and the allowlist. It never repeats the body.

## Decision log

`log_path` receives one line per decision about a long body: time, decision, mode, command kind, length and evidence label. It holds no text. The file has owner-only permissions and stops growing at `log_max_bytes`.

## Limits

The guard reads shell text statically. It catches accidents and shortcuts; it is not a boundary. It does not read scripts that a command runs, and it recognizes only the `gh` command. A model that edits the transcript or hides a command from a static reader defeats it. A local-model run counts when its tool result carries no error flag; the content is not judged.

Example hook entry for a tool that passes the event on stdin (adjust to your tool):

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "shit text-guard"}]}]}}
```
