# Strategic Herding of IT Tasks

SHIT is a portable, provider-neutral set of roles, packs and habits for working with AI assistants (Antigravity, Codex, Copilot, and optional local models, with Claude Code supported on a secondary, best-effort basis), with a small `shit` command that records the work and enforces the task lifecycle. These pages are generated from the `docs/` folder of the repository; edit the files there.

## Start here

- [Design principles](design-principles.md): weigh confidentiality, integrity and availability in every change.
- [Roadmap](roadmap.md): the MVP definition, measured targets, and live shipped, in-progress, and planned feature status.
- [How it works](how-it-works.md): follow a task from creation through review and closure.
- [Getting started](getting-started.md): install the command and export role, pack, and template files.
- [Team testing](team-testing.md): run a small coworker pilot and report feedback.
- [FAQ](faq.md): common questions and errors.

## Core workflow and configuration

- [Doctor](doctor.md): check local readiness without writing.
- [Command reference](commands.md): every `shit` command.
- [Configuration](config.md): every `config.toml` setting, environment variable, standalone gate, and planned extension (`[dlp]`, pace damping, telemetry).
- [Records](records.md): add evidence, reports, reviews and decisions, including review tool labels.
- [Task lifecycle](lifecycle.md): states and the legal moves between them.
- [Local memory](memory.md): trust-zone-isolated, hash-chained SQLite FTS5 evidence store (`shit mem`).
- [External launcher](launcher.md): run an exported adapter plan.
- [Exit codes](exit-codes.md): what each code means.

## Models, routing and multi-pool balance

- [Adapters](adapters.md): provider-neutral client adapters (`antigravity`, `codex`, `copilot`, `prompt`, plus best-effort `claude`) and control-capability declarations.
- [Local models](local-models.md): optional local-first helper tier for Ollama, `llama.cpp`, `llama-swap`, and LM Studio with multi-node ordered fallback.
- [Routing](routing.md): configurable task-class model routing, cyber-tier isolation, and `web-read` / `live-host` rules.
- [Task router](router.md) for model selection, shared reservations and outcome reports.
- [Pool guard](pool-guard.md) and [Multi-pool load balancing](pool-balance.md): weekly spread, pace-based primary/spillover routing, readiness checks, and five-hour headroom.
- [Pace guard](pace-guard.md): optional advisory dispatch pace warnings.
- [Optional overflow provider](overflow.md): prepaid, public-only chat completion overflow with strict TLS and ledger bounds.

## Security, review and isolation

- [Dispatch check](dispatch-check.md) and [Privacy scan](privacy-scan.md): fail-closed brief validation, secret scanning, and `SHIT_DENY_FILE` enforcement.
- [Multi-framework review](multi-framework-review.md): map changed paths to CIA, STRIDE, MITRE ATT&CK, MITRE ATLAS, and OWASP coverage.
- [Pre-PR review gate](review-gate.md): enforce adversarial review evidence before PR creation.
- [Revert proof](revert-proof.md): prove tests fail when production changes are reverted in a throwaway worktree (`shit revert-proof`).
- [Merge queue](merge-queue.md): verify and orchestrate sequential head-pinned pull request queues without bypassing human approval (`shit merge-queue`).
- [Threat model](threat-model.md): boundaries and residual risks.
- [Podman isolation](podman-isolation.md): Tier-2 rootless Podman worker isolation policy and standalone launcher.
- [Podman worker threat model](podman-threat-model.md): living OWASP Threat Dragon v2 threat model (`P01`-`P14`) with CIA, STRIDE, MITRE ATT&CK, and MITRE ATLAS traceability.
- [Podman Stage 2 architecture](podman-stage2-architecture.md): portable implementation specification for Phases 2B-2D (hardened OCI image, configurable host auth/egress proxy, opt-in launcher wiring, and rollback contract).
- [Pre-clone guard](clone-guard.md): configure trusted hosts, repository owners, and optional pinned `git-bouncer` checks.
- [System policy](system-policy.md): read-only `/etc/shit/` vs `~/.config/shit/` precedence checks.
- [Approval tier record](approval.md) and [Key approval UX](key-approval-ux.md): hardware-key approval tiers and Stage 1 signed receipt workflow.
