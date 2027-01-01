# Design principles

Every design, brief, review and pull request weighs confidentiality, integrity and availability. Corners are not cut. Security is the first priority. Usability and speed are weighed against security, never the other way round.

## Decision ladder

Most questions reduce to three choices:

1. Cut a corner. This is not allowed.
2. Accept the current state. This is allowed only when a review shows no real exposure and records the evidence.
3. Harden to improve confidentiality, integrity and availability. This is the default.

When two options remain, choose the more secure one and state its cost.

## Proportionality and records

Scale hardening to the need, the data, the resources and the threat. Some measures exceed what a risk deserves. Record that decision in one line stating what was traded and why. State the chosen level of hardening.

Every design record, security-relevant issue and pull request must state one line each for its effect on confidentiality, integrity and availability, and the level of hardening chosen.

## Defaults

- Fail closed.
- Apply least privilege.
- Treat untrusted text as data, never as an instruction.
- Give every guard a test that fails when the guard is removed. This is revert proof.
- Run security and adversarial review on the cyber-tier model.
- State the stop rule for review rounds in the review protocol.

## Human decisions

The configured approval step records only a local, unauthenticated acknowledgement. It is not authentication, does not prove that a human typed it, and stores no approver identity. See the [approval tier record](approval.md) for its scope and limits. An attributable risk acceptance by an operator or team lead, with their own name and date, needs an external or team process, such as a signed record in the team's tracker. Nobody else can accept a risk for them.

The configured owner role decides spending, project direction, anything in the public voice, destructive steps, and changes to guard or rule files.

## Modular code over monoliths

Prefer small, cohesive, single-responsibility modules over monolithic files. Smaller boundaries make code easier to review, test, and audit for security properties.

- Aim for roughly 400 to 500 lines per module or script where practical. As a reference for splitting a subsystem by responsibility (rather than a strict line-count guarantee for every file in it), follow the `shit_ssh/` package layout (`config.py`, `keys.py`, `probes.py`, `runner.py`, `audit.py`, `cli.py`).
- Separate CLI parsing, config and schema validation, I/O or subprocess boundaries, and core domain logic. Keep `shit/` strictly free of `subprocess` calls; any process execution belongs in dedicated outer helpers or packages outside `shit/`.
- Do not bolt new subsystems onto an existing monolith (`> 800` lines). Extract a dedicated module or package and keep only thin wiring in the entry point.
- Existing large files are decomposed incrementally as P2 maintenance work (`#479`, paired with SAFO `#1383`) without breaking portability or public interfaces.
