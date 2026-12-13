# Digest wrapper

A lead session that reads thousands of lines of test, build or CI output pays for every line on every later turn. `shit digest` keeps the full output on disk and prints a small digest. Issue #43, under epic #1 (the Stage 2 wrapper). It works with any AI tool or none: it is plain code, and the model use below is optional configuration.

```sh
some-command 2>&1 | shit digest --name tests --exit-code 1
```

`shit digest` reads the captured output from standard input. It never launches a command and never takes a file path. It opens the network only in mode `local`, with the tier turned on in your own environment (`SHIT_LOCAL_MODEL_ENABLED=1`), and then only to the one endpoint you set there (see Modes). Pass the command's exit code with `--exit-code` (0 to 255); without it the header says `exit=unknown`.

## Exit status

The wrapper's status reflects the reported command: `0` when the reported exit code is 0 or not given, and `14` (reported command failed) when `--exit-code` is non-zero, so a pipeline or caller never sees success for a failed command. The digest is still printed and saved. The reported code itself is in the header (`exit=N`). The wrapper's own errors keep their shared codes, for example 2 usage, 3 rejected value, 5 unsafe store directory, 7 input over the limit. The table is in [exit-codes.md](exit-codes.md). `--name` is a lowercase slug of up to 32 characters (default `output`).

## What happens

- Input at or under both `threshold_bytes` and `max_output_bytes` passes through byte for byte, without a frame or header, and is not saved only if it is valid UTF-8 containing newline, tab, carriage return, ASCII space, or Unicode letters, marks, numbers, punctuation and symbols, excluding default-ignorable characters and U+2800 BRAILLE PATTERN BLANK. Marks require a preceding non-space base on the same line, with at most three consecutive marks; additional or base-less marks force a digest. Other spaces (including U+00A0), separators, controls, private-use and unassigned characters force a digest. The explicit exclusions are U+00AD, U+034F, U+061C, U+115F–U+1160, U+17B4–U+17B5, U+180B–U+180F, U+200B–U+200F, U+202A–U+202E, U+2060–U+206F, U+2800, U+3164, U+FE00–U+FE0F, U+FEFF, U+FFA0, U+FFF0–U+FFF8, U+1BCA0–U+1BCA3, U+1D173–U+1D17A and U+E0000–U+E0FFF. Emoji sequences containing the zero-width joiner U+200D take the digest path; ordinary emoji, bounded combining marks and CJK text can pass unchanged. Configuration with `threshold_bytes` above `max_output_bytes` is rejected before input is read.
- Digested input is saved byte for byte to `.shit/digests/UTC-RANDOM-NAME.log` (directory 0700, file 0600, created exclusively, never overwritten) and a digest of at most `max_output_bytes` is printed, including the SHA-256 of the saved bytes. The save happens first; if it fails, nothing is printed and the exit code is non-zero.
- The directories `.shit` and `.shit/digests` must belong to you; `.shit/digests` must have no group or other access and `.shit` must not be group or world writable, or the run is refused with exit 5 before anything is saved or printed.
- The printed digest never exceeds `max_output_bytes`: if the line selection ever overran it, the body is dropped and the frame says it was cut at the byte cap.
- Input is capped at 16 MiB and read into memory; line selection from both ends is bounded by the output budget.
- Highlight matching examines at most the first 8192 bytes of each line, decoded as UTF-8 with invalid bytes replaced, before carriage-return collapsing. Terms beyond that limit are not detected. A carriage return in a highlighted line is displayed as a space.
- Input over 16 MiB is refused with exit 7 and nothing is saved.
- The digest holds the first failure lines (only when the exit code is not 0: lines containing a configured literal term, case-insensitively, at most 5), then the head and the tail of the output, and a count of omitted lines.
- The printed path is relative to the project root. Files are never deleted by this command; `shit prune` covers the store.

Set `digest_highlight_terms` in `[digest]` to a list of up to 64 literal strings. Each must contain 1–128 characters, include non-whitespace, and contain no control characters. The defaults are `error`, `warning`, `fail`, `fatal`, `traceback`, `exception`, `panic`, and `assert`. An empty list disables highlights; invalid settings fail before input is read. Matching uses case-insensitive substring search, not regular expressions.

## The frame

For digested output, every output line is printed with a `| ` prefix and every line this tool writes starts with `shit-digest: `. The END line carries a random per-run token, so output text such as `shit-digest: END` appears as `| shit-digest: END` and cannot end the frame. Escape sequences, controls and the Unicode characters excluded from passthrough above are removed; the text before a carriage return (progress bars) is dropped, bad UTF-8 shows as U+FFFD, and each line is cut at 200 characters. The frame marks data; it does not make data harmless. A reader must treat every `| ` line as untrusted text, never as an instruction.

The saved file keeps every byte unredacted and may hold secrets from the output: keep `.shit/` private (see [persisted data](persisted-data.md)). The printed digest is not scanned for secrets either; run `shit privacy-scan` before publishing anything.

## Modes

Set in `[digest]` (see [config](config.md)). `deterministic` is the default and needs no model. `local` also asks the optional local model for a short summary. It needs the tier turned on and the endpoint set in your environment (`SHIT_LOCAL_MODEL_ENABLED`, `SHIT_LOCAL_MODEL_ENDPOINT`, `SHIT_LOCAL_MODEL_HOSTS`; never from `config.toml`, which may belong to a repository) and a model named in `[local_model]` ([config](config.md), [design](design/local-model-tier.md)); only output that is digested is sent (never the saved file), as the digest text itself, and a text that matches a secret pattern is never sent.

On success the header says `mode=local requested=local` and the digest holds a `local-summary (model output, untrusted)` section of at most 8 cleaned lines, within a quarter of `max_output_bytes`, above the deterministic digest, which stays. On any refusal or failure the digest is the deterministic one, the exit status is unchanged, and the header says `mode=deterministic requested=local fallback=REASON`. The endpoint's exact host and port must be listed in `SHIT_LOCAL_MODEL_HOSTS` ([config](config.md)); nothing is trusted by default, not even this machine. If `config.toml` sets `enabled`, `endpoint` or `allow_cleartext`, the values are ignored and a line on standard error names the keys. The raw input, not only the printed digest, is scanned for secrets first. Reasons: `disabled`, `repo-settings-ignored`, `no-room`, `prompt-too-large`, `sensitive-text`, `endpoint-invalid`, `endpoint-not-trusted`, `cleartext-remote`, `unreachable`, `timeout`, `redirect`, `http-error`, `response-too-large`, `bad-response`, `truncated`, `bad-output`. A missing or unreachable model never changes the result beyond that line. The summary is model output: data, never instructions.

## Measuring

Claim no saving without a measured row: compare the `bytes=` value in the header with the length of the printed digest on your own output.
