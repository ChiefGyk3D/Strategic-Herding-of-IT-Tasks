# Roadmap

## MVP

The MVP consists of:

- Stage 1 habits (epic #1). The measured target is zero to a first change with a written brief, a self-review report and a human approval in 60 minutes.
- Stage 2 wrapper (epic #6). The measured target is a first reviewed change in 30 minutes, with the check catching a planted secret and a missing report header in every case in a fixed fixture set, and zero network calls.
- Stage 3 delegation, routing and optional sync (epic #7), including the pilots (#15 and #22) and sync (#23).
- The TUI (epic #138).
- The git-bouncer pre-clone check (epic #123), pinned to the inspected build.
- The hardware-key approval gate (#214 and #220 through #223) is an MVP option, recommended by default. A person without a key confirms that and accepts the risks.
- The macOS test set (#278), after the gate hands-on (#221), at the end of the MVP stage.

## How the MVP percent is computed

Count closed issues over all issues under each epic, including the epic itself, plus the fixed gate issues #214 and #220 through #223. Membership uses the line-start expression `r"^\s*Epic:\s*#(\d+)\b"` with `re.MULTILINE`: an `Epic: #N` reference may have trailing text, but a reference in the middle of a line does not count. Count each issue once in the total. There is no weighting. This is an issue count, not a quality score.

Run `python tools/mvp_percent.py issues.json` on a local JSON export produced by `gh issue list --state all --limit 1000 --json number,state,body`. The script requires a complete export. If the export reaches the limit, the script refuses it because it may be truncated; increase both the export limit and the script's `--warning-limit` (default 1000) and export again. No component of the input or optional config path may be a symlink. The script produces the count and integer percentage for each epic, the extra issues, and the total. Optionally pass a second JSON file with `epics` and `extra_issues` arrays to select other issue numbers. Empty groups report zero percent; an empty issue export is rejected.
