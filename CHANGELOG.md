# Changelog

## Unreleased

- Ship the role, pack, prompt and template files inside the wheel (`shit/_data`, copied by `setup.py` at build time) and add `shit assets list` and `shit assets export GROUP DESTINATION`, which read them through package resources and never overwrite. Before this, an installed copy had no role or pack files and the install docs pointed at a checkout. Tests build the wheel, check its contents, and run the entry point from a clean virtual environment.
- Add the unified `shit` command (`shit/cli.py`, `python3 -m shit`) that dispatches to the existing command modules and passes their exit codes through unchanged, and a `pyproject.toml` (version 0.1.0, Python 3.11 or later, no dependencies, console script `shit`) so it installs with `pipx install` or `pip install`. The getting-started install section now has real steps.
- Security classes never fall back: they need a configured cyber model, every security row must be exactly that id, and the resolver refuses instead of returning a degraded result. Adapters route through the resolver at launch (`prepare(settings=, task_class=)`) and refuse a model it did not choose. See `docs/routing.md`.
- Port exact-match and effective-model checks for the cyber-tier model: the allow check is an exact, case-sensitive comparison with the configured id (folding is deny-side only, now covering punctuation and Unicode compatibility forms); every list of a security row is validated at load and filtered at resolve, so the model returned is the effective one. A security route with a configured cyber model must list that exact id only.
- Restrict the operator-named cyber-tier model to security work and its reports. One set, `SECURITY_CLASSES`, lists the allowed classes (security review, adversarial review, findings report, security handoff, remediation advice, the last three new). Config validation refuses the model elsewhere in any case or padding, and the resolver never returns it for another class, including degraded and pace paths, which report it as excluded. See `docs/routing.md`.
- Add a configurable shared validator for untrusted model output, with closed schemas and content-free rejection counters.
- Reject overflowing JSON numbers such as `1e1000000` in the model-output validator, so no non-finite float passes.
- Harden the model-output validator: bound nesting before parsing, refuse a top-level `Schema.any()`, require boolean `allow_links` and `allow_markup`, derive the rejection exit code from the reason, and reject unpaired surrogates instead of raising.
- Add configurable task-class model routing with per-row pace choices, operator-gated ask-first suggestions,
  security pinning, evidence notes, explicit degraded modes, and optional model outcome metadata on reports.
- Add the configurable idle policy: `shit ready` lists ready work from the queue or a JSON file, and `shit idle check` warns (default) or blocks while worker capacity is free, with an `[idle]` configuration table, debounce, a per-hour block cap, owner-message protection, fail-open degraded notices, and an optional hook example. See `docs/idle-policy.md`.
- Design configurable, tool-agnostic session suggestions for compaction and workstream splits, with safe handoff skeletons and content-free outcome measurement.
- Rewrite the SQLite store, queue, audit export, bounded-work, lifecycle, exit-code, and threat-model documentation to match the shipped database backend.
- Add a code-built registry and AST guard for paths that send untrusted text to a model.
- Add a practical local-model guide for Ollama and LM Studio, including measured hardware limits and the current integration status.
- Design provider-neutral reviewer assignments, two-provider adversarial quorum, optional cyber-program tier detection, and explicit degraded-mode reporting.
- Make SQLite the only store backend and the default.
- Refuse the removed `files` configuration and projects with leftover file-protocol state.
- Remove the file queue and multi-file commit implementation. Record bodies remain files by design.
