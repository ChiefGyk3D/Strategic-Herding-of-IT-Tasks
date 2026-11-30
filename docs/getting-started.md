# Getting Started with Strategic Herding of IT Tasks

## What this is

Strategic Herding of IT Tasks, or SHIT, is a small kit for working more clearly and safely with Claude, Codex, Copilot, or a local model. It provides roles, which are working modes such as implementer or reviewer, and packs, which are short topic-specific reference documents the assistant can load. This is a pilot, so its expected benefits are predictions that should be tested and measured rather than treated as proven results.

## Install in five minutes

There are two parts: the `shit` command, and the role and pack files for your assistant. You need Python 3.11 or later and `git`. The command uses only the Python standard library.

### The `shit` command

From the Git URL, with `pipx` (keeps it out of your other Python packages):

```text
pipx install git+https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks
```

With `pip`, preferably inside a virtual environment:

```text
python3 -m venv ~/shit-venv
~/shit-venv/bin/pip install git+https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks
```

From a checkout (this also lets you edit and re-run it):

```text
git clone https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks
cd Strategic-Herding-of-IT-Tasks
pipx install .
```

Check it:

```text
shit --version
shit --help
```

Without installing, run it from a checkout with `python3 -m shit --help`. Exit codes are in [exit-codes.md](exit-codes.md). To start tracking work in a project, run `shit init` inside that project's Git repository, then `shit check`.

### Role and pack files

The files ship inside the installed package, so no checkout is needed. From the root of your project, copy the set for your assistant (it refuses to overwrite an existing file, so merge by hand if you already have one):

- Claude: `shit assets export claude .` (writes `.claude/`).
- Codex: `shit assets export codex .` (writes `.codex/` and `.agents/`).
- Copilot: `shit assets export copilot .` (writes `.github/agents/`).
- Local model: `shit assets export prompts .` (writes `prompts/`), then paste the file for a role (for example `prompts/implementer.md`) at the start of the session.
- Templates for briefs, decisions and configuration: `shit assets export templates .`.

`shit assets list` shows what is packaged. Do not edit the copies; change the source and regenerate (see the README).

The root `CLAUDE.md` and `AGENTS.md` in the SHIT checkout are that repository's own rules and are not packaged.

## Your first brief

Give the assistant a five-line task brief:

1. **Goal:** Say exactly what should change.
2. **Files:** Name the files it may inspect or edit.
3. **Done:** Describe the result and the checks that must pass.
4. **Do not touch:** Set clear boundaries.
5. **Report:** Say what evidence the assistant must return.

For example:

```text
Goal: Rename the variable `tmp` to `normalized_name` without changing behavior.
Files: src/names.py and tests/test_names.py.
Done: Every use is renamed, existing tests pass, and no public function names change.
Do not touch: Dependencies, formatting outside these files, or unrelated code.
Report: List changed files, the test command, its exit code, and anything not checked.
```

Keep the brief narrow enough that you can verify the result. If the task grows, stop and write a new brief instead of silently expanding the original one.

## Your first review

Ask for a second look before anything is merged. Give the reviewer the original brief, the changed files, and the test results.

A human peer is better than having the same assistant review its own work. If you only have one assistant, start a fresh session and ask it to review the completed change without editing it. That report must be labeled **SELF-REVIEW** so nobody mistakes it for an independent check.

A good review report contains:

- What was checked
- What was not checked
- Any problems found, with file locations
- Whether the work matches the original brief
- The exact verification command that was run
- The command’s exit code
- Any remaining risk or uncertainty

A review is evidence, not permission to stop thinking. Read the report and inspect important changes yourself.

## What the guards do and do not do

The kit’s rules are habits and written instructions. Some tools can enforce some rules automatically, while others can only remind the assistant to follow them.

These rules are guardrails, not a security boundary. An assistant may misunderstand an instruction, miss a problem, or claim success without checking the real result. Nothing in this kit replaces backups, careful review, or proper handling of secrets and company data.

Never paste passwords, access tokens, private keys, or company-confidential material into a tool your employer has not approved.

## When something goes wrong

Stop the task. Tell the human what happened, what changed, and what remains uncertain. Do not work around a blocked action, disabled safeguard, denied permission, or failed check.
