# Contributing

Open an issue describing the change before sending a pull request, and link that issue from the pull request. Every change goes through a pull request, and the `CI green` check must pass before merge.

Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Design and security expectations

Every change follows the [design principles](docs/design-principles.md):

- Weigh confidentiality, integrity, and availability (CIA) in every issue, design note, review, and pull request, and state the chosen level of hardening.
- Keep SHIT portable and vendor-neutral. Never hardcode personal hostnames, accounts, hardware, or environment-specific paths; every deployment detail belongs in configuration.
- Add revert-proof tests for guards and security invariants, and run `ruff check .` and the unit test suite (`python3 -m unittest discover -s tests`) before opening a pull request.
- Do not edit generated starter files by hand; update `scripts/refresh.py`, run `make refresh`, and verify with `make check-refresh`.

## Modular code over monoliths

Keep new and modified code modular so each unit is straightforward to audit, test, and maintain:

- Prefer small, cohesive, single-responsibility modules, targeting around 400 to 500 lines per module or script where practical. For organizing multi-part features by responsibility, follow the `shit_ssh/` package layout (`config.py`, `keys.py`, `probes.py`, `runner.py`, `audit.py`, `cli.py`), which illustrates this separation pattern (even where individual modules sit slightly above the soft line target).
- Separate CLI parsing, config and schema validation, I/O or subprocess boundaries, and core domain logic. Strictly preserve the `shit/` package's zero-`subprocess` invariant; place any subprocess boundary in a dedicated external helper or standalone package.
- Do not bolt new subsystems onto an existing monolith (`> 800` lines). Extract a dedicated module or package and leave only thin wiring in the entry point.
- Existing monoliths are broken down incrementally under P2 decomposition tracking (`#479`, paired with SAFO `#1383`) while keeping SHIT fully enterprise-portable.
