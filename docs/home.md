# Strategic Herding of IT Tasks

SHIT is a portable, provider-neutral set of roles, packs and habits for working with AI assistants, with a small `shit` command that records the work and enforces the task lifecycle. These pages are generated from the `docs/` folder of the repository; edit the files there.

## Read in this order

- [Design principles](design-principles.md): weigh confidentiality, integrity and availability in every change.
- [Roadmap](roadmap.md): the MVP definition and measured targets.
- [How it works](how-it-works.md): follow a task from creation through review and closure.
- [Records](records.md): add evidence, reports, reviews and decisions, including review tool labels.
- [Getting started](getting-started.md): install the command and the role files.
- [Team testing](team-testing.md): run a small coworker pilot and report feedback.
- [Doctor](doctor.md): check local readiness without writing.
- [Command reference](commands.md): every `shit` command.
- [External launcher](launcher.md): run an exported plan.
- [Configuration](config.md): every setting, its default and its effect.
- [FAQ](faq.md): common questions and errors.
- [Task lifecycle](lifecycle.md): states and the legal moves between them.
- [Exit codes](exit-codes.md): what each code means.
- [Multi-framework review](multi-framework-review.md) explains which frameworks apply to a change and how to document coverage.
- [Threat model](threat-model.md): boundaries and residual risks.
- [Podman isolation](podman-isolation.md): Tier-2 rootless Podman worker isolation policy and standalone launcher.
- [Podman worker threat model](podman-threat-model.md): living OWASP Threat Dragon v2 threat model (`P01`-`P14`) with CIA, STRIDE, MITRE ATT&CK, and MITRE ATLAS traceability.
- [Podman Stage 2 architecture](podman-stage2-architecture.md): portable implementation specification for Phases 2B-2D (hardened OCI image, configurable host auth/egress proxy, opt-in launcher wiring, and rollback contract).
- [Pre-PR review gate](review-gate.md): enforce adversarial review evidence before PR creation.
- [Pre-clone guard](clone-guard.md) explains how to configure trusted hosts, repository owners and a scanner.

The optional [pace guard](pace-guard.md) provides advisory dispatch warnings.

[Multi-pool load balancing](pool-balance.md) uses weekly usage and five-hour headroom to recommend a worker pool.

- [Approval tier record](approval.md)
