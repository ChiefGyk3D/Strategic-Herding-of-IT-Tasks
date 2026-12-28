# Getting Started with Strategic Herding of IT Tasks

## What this is

Strategic Herding of IT Tasks, or SHIT, is a portable, provider-neutral kit for working more clearly and safely with Antigravity, Codex, Copilot, or a local model (Ollama, `llama.cpp`, `llama-swap`, or LM Studio). It provides roles, which are working modes such as implementer or reviewer, and packs, which are short topic-specific reference documents the assistant can load. Claude Code support is maintained on a **secondary, best-effort** basis (if it works, it works; if not, operators are on their own, and it never blocks primary provider-neutral workflows). This is a pre-release project, so expected benefits should be measured rather than assumed.

For a structured coworker pilot, use the [team testing guide](team-testing.md). For live feature status and post-MVP roadmap items, see [roadmap.md](roadmap.md).

## Install in five minutes

There are two parts: the `shit` command, and the role and pack files for your assistant. Follow the [installation guide](install.md) for prerequisites, installation, updates and removal without administrator rights.

After installing, run `shit init` inside your project's Git repository, then `shit doctor` and `shit check`. All configuration keys and environment variables are documented in [config.md](config.md), and exit codes are in [exit-codes.md](exit-codes.md).

### Role and pack files

The files ship inside the installed package, so no checkout is needed. From the root of your project, copy the set for your assistant (it refuses to overwrite an existing file, so merge by hand if you already have one):

- Antigravity and Codex: `shit assets export codex .` (writes `.codex/` and `.agents/`, including shared `.agents/skills/` packs; see [adapters.md](adapters.md) for the `antigravity` and `codex` adapters).
- Copilot: `shit assets export copilot .` (writes `.github/agents/`).
- Local model: `shit assets export prompts .` (writes `prompts/`), then paste the file for a role (for example `prompts/implementer.md`) at the start of the session. See [local-models.md](local-models.md) for Ollama, `llama.cpp`, and `llama-swap` configuration.
- Claude (secondary, best-effort): `shit assets export claude .` (writes `.claude/`).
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
