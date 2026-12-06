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

An operator or team lead records a risk acceptance with their own name and date through the configured approval step. See the [approval tier record](approval.md) for its scope and limits. Nobody else can accept a risk for them.

The configured owner role decides spending, project direction, anything in the public voice, destructive steps, and changes to guard or rule files.
