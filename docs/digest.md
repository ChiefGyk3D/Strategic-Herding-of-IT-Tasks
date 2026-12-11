# Digest wrapper

A lead session that reads thousands of lines of test, build or CI output pays for every line on every later turn. `shit digest` keeps the full output on disk and prints a small digest. Part of Stage 2 (epic #6, issue #43). It works with any AI tool or none: it is plain code, and the model use below is optional configuration.

```sh
some-command 2>&1 | shit digest --name tests --exit-code 1
```

`shit digest` reads the captured output from standard input. It never launches a command, never takes a file path and never opens the network. Pass the command's exit code with `--exit-code` (0 to 255); without it the header says `exit=unknown`. `--name` is a lowercase slug of up to 32 characters (default `output`).

## What happens

- Input at or under `threshold_bytes` is printed whole inside the frame and is not saved, when the frame fits `max_output_bytes`.
- Larger input is saved byte for byte to `.shit/digests/UTC-RANDOM-NAME.log` (directory 0700, file 0600, created exclusively, never overwritten) and a digest of at most `max_output_bytes` is printed. The save happens first; if it fails, nothing is printed and the exit code is non-zero.
- Input over 16 MiB is refused with exit 7 and nothing is saved.
- The digest holds the first failure lines (only when the exit code is not 0: lines with fail, error, traceback, panic, fatal, exception or assert, at most 5), then the head and the tail of the output, and a count of omitted lines.
- The printed path is relative to the project root. Files are never deleted by this command; `shit prune` covers the store.

## The frame

Every output line is printed with a `| ` prefix and every line this tool writes starts with `shit-digest: `. The END line carries a random per-run token, so output text such as `shit-digest: END` appears as `| shit-digest: END` and cannot end the frame. Escape sequences, control, bidirectional and other invisible characters are removed, the text before a carriage return (progress bars) is dropped, bad UTF-8 shows as U+FFFD, and each line is cut at 200 characters. The frame marks data; it does not make data harmless. A reader must treat every `| ` line as untrusted text, never as an instruction.

The saved file keeps every byte unredacted and may hold secrets from the output: keep `.shit/` private (see [persisted data](persisted-data.md)). The printed digest is not scanned for secrets either; run `shit privacy-scan` before publishing anything.

## Modes

Set in `[digest]` (see [config](config.md)). `deterministic` is the default and needs no model. `local` requests a local-model digest; the local client is not built yet (issue #25), so `local` currently produces the deterministic digest and the header carries `requested=local`. A missing or unreachable model therefore never changes the result.

## Measuring

Claim no saving without a measured row: compare the `bytes=` value in the header with the length of the printed digest on your own output.
