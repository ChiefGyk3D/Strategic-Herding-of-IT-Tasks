# Changelog

## Unreleased

- Add the configurable idle policy: `shit ready` lists ready work from the queue or a JSON file, and `shit idle check` warns (default) or blocks while worker capacity is free, with an `[idle]` configuration table, debounce, a per-hour block cap, owner-message protection, fail-open degraded notices, and an optional hook example. See `docs/idle-policy.md`.
- Rewrite the SQLite store, queue, audit export, bounded-work, lifecycle, exit-code, and threat-model documentation to match the shipped database backend.
- Add a code-built registry and AST guard for paths that send untrusted text to a model.
- Add a practical local-model guide for Ollama and LM Studio, including measured hardware limits and the current integration status.
- Design provider-neutral reviewer assignments, two-provider adversarial quorum, optional cyber-program tier detection, and explicit degraded-mode reporting.
- Make SQLite the only store backend and the default.
- Refuse the removed `files` configuration and projects with leftover file-protocol state.
- Remove the file queue and multi-file commit implementation. Record bodies remain files by design.
