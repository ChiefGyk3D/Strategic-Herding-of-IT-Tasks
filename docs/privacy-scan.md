# shit privacy-scan

```text
shit privacy-scan [--repo REPO] [--deny-file DENY_FILE]
```

Walks the working tree (default: the current directory's repository) and looks for secret-shaped text, credential-like file names and, optionally, terms from a private deny list. It reports only a path and a line number, never the matched text. Exit 0 means a clean scan; exit 6 means at least one hit. Run it before you commit or publish.

A clean tree:

```text
$ shit privacy-scan
[exit 0]
```

A file holding a made-up key (the pattern is an example, not a real credential):

```text
$ shit privacy-scan
shit: privacy scan hit (exit 6)
settings.txt:1
settings.txt:1
[exit 6]
```

## Deny list

A deny list holds terms you never want to appear (internal names, hostnames, anything private). It is a UTF-8 file with one term per line; blank lines and lines starting with `#` are ignored. Matching ignores case, width and zero-width characters. The file must be outside the repository, a regular file you own with mode 0600, and its path comes from `--deny-file` or the `SHIT_DENY_FILE` environment variable. With neither, the deny check is off.

```text
$ shit privacy-scan --deny-file "$HOME/.config/shit-deny.txt"
shit: privacy scan hit (exit 6)
notes.md:1 deny-entry 1
[exit 6]
```

`deny-entry N` is the line-numbered term that matched, so you can find it without the scan printing it. The same scan runs with `SHIT_DENY_FILE="$HOME/.config/shit-deny.txt" shit privacy-scan`.

## Limits and refusals

An invalid or unsafe `.git` marker, or a repository root that changes during the scan setup, exits 5; a path with no repository marker exits 9. A symlink, hard link, FIFO, socket or device in the tree exits 5. A file over 4 MiB, more than 20,000 files, more than 32 levels, a directory over 5,000 entries, over 256 MiB in total or a scan longer than 120 seconds exits 7, so a scan never reports a clean tree it did not read. The `[privacy] scan` setting, live `[dispatch_check] privacy_scan` enforcement, and the planned unified 3-axis `[dlp]` policy (`#425`, `#111`) are described in [config.md](config.md). Exit codes are in [exit-codes.md](exit-codes.md).
