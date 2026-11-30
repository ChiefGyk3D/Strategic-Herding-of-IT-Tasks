# shit assets

```text
shit assets list
shit assets export {claude,codex,copilot,prompts,templates} DESTINATION
```

The role, pack, prompt and template files ship inside the installed package. `shit assets` lists them and copies one group into a project, so no checkout is needed.

```text
$ shit assets list
claude: 10 files
codex: 10 files
copilot: 4 files
prompts: 4 files
templates: 6 files
[exit 0]
```

| Group | Writes |
|---|---|
| `claude` | `.claude/` |
| `codex` | `.codex/` and `.agents/` |
| `copilot` | `.github/agents/` |
| `prompts` | `prompts/`, one paste-in prompt per role |
| `templates` | `templates/`, briefs, decisions and configuration |

Export prints each file it writes:

```text
$ shit assets export templates .
templates/PROVENANCE.md
templates/brief.md
templates/config.toml
templates/decision.md
templates/evidence-header.md
templates/handoff.md
[exit 0]
```

It never overwrites. Exporting the same group again, or onto an existing file, exits 5 (`confinement violation`) and writes nothing more:

```text
$ shit assets export templates .
shit: confinement violation (exit 5)
[exit 5]
```

Merge by hand if you already have a copy. The copies are generated; do not edit them in the package, see the README. `shit assets --help` prints the usage line and exits 2, because the command takes a subcommand.
