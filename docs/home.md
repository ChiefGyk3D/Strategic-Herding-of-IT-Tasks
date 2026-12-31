# Strategic Herding of IT Tasks

SHIT is a portable, provider-neutral CLI that records the brief, evidence, review and decision for each task. The CLI uses only the Python 3.13+ standard library and has zero third-party runtime dependencies. Work with any AI CLI or IDE, or [run the sample task with no AI](sample-task.md).

## Status

**Public Beta ready on `main`.** The P0 checklist is 100% complete. Interfaces may still change during the beta.

## Start here

- [Design principles](design-principles.md): weigh confidentiality, integrity and availability in every change.
- [Roadmap](roadmap.md): the MVP targets, shipped features and planned work.
- [How it works](how-it-works.md): follow a task from creation through review and closure.
- [Getting started](getting-started.md): install the command and export role, pack, and template files.
- [Team testing](team-testing.md): run a small coworker pilot and report feedback.
- [FAQ](faq.md): common questions and errors.

## Core workflow and configuration

- [Doctor](doctor.md) checks Git settings and hook binaries before launch. Use `shit doctor --hooks-e2e` for synthetic hook tests and the [fail-closed wrapper](failclosed.md) for safe diagnostic categories.
- The [worktree guide](worktree.md) covers `shit-worktree`, checkout modes `0700` (default) and `0750`, and Linux user private group (UPG) verification for `0775` ancestors.
- [Evaluation loop](eval-loop.md) covers offline scoring, guard replay, D6 red-team cases, diff-pack and handoffs. [Observability](observability.md) covers traces and benchmark comparisons.
- [Command reference](commands.md): every `shit` command.
- [Configure a project](configuration.md) and look up individual settings in the [configuration reference](config.md).
- [Records](records.md): add evidence, reports, reviews and decisions, including review tool labels.
- [Task lifecycle](lifecycle.md): states and the legal moves between them.
- [Local memory](memory.md): trust-zone-isolated, hash-chained SQLite FTS5 evidence store (`shit mem`).
- [External launcher](launcher.md): run an exported adapter plan.
- [Exit codes](exit-codes.md): what each code means.

## Models, routing and multi-pool balance

- [Adapters](adapters.md): provider-neutral client adapters (`antigravity`, `codex`, `copilot`, `prompt`, plus best-effort `claude`) and control-capability declarations.
- [Local models](local-models.md): optional local-first helper tier for Ollama, `llama.cpp`, `llama-swap`, and LM Studio with multi-node ordered fallback.
- [Routing](routing.md): configurable task-class model routing, cyber-tier isolation, and `web-read` / `live-host` rules.
- [Task router](router.md) covers deterministic model selection, weekly pool limits, lead advice and shared reservations.
- [Text guard](text-guard.md) starts a fresh evidence window for each session or delegated prompt, including a subagent’s first turn.
- [Pool guard](pool-guard.md) and [Multi-pool load balancing](pool-balance.md): weekly spread, pace-based primary/spillover routing, readiness checks, and five-hour headroom.
- [Pace guard](pace-guard.md): optional advisory dispatch pace warnings.
- [Brokered API overflow](overflow.md) sends one authorized public or internal prompt after reserving the maximum charge against a lease.

## Security, review and isolation

- [Dispatch check](dispatch-check.md) and [Privacy scan](privacy-scan.md): fail-closed brief validation, secret scanning, and `SHIT_DENY_FILE` enforcement.
- [Multi-framework review](multi-framework-review.md): map changed paths to CIA, STRIDE, MITRE ATT&CK, MITRE ATLAS, and OWASP coverage.
- [Stage 2 pre-PR review gate](review-gate.md) covers OWASP Agentic Top 10 checks, a denial circuit breaker and a separate approval broker.
- [Revert proof](revert-proof.md): prove tests fail when production changes are reverted in a throwaway worktree (`shit revert-proof`).
- [Merge queue](merge-queue.md): verify and orchestrate sequential head-pinned pull request queues without bypassing human approval (`shit merge-queue`).
- [Threat model](threat-model.md): boundaries and residual risks.
- [Podman isolation](podman-isolation.md): Tier-2 rootless Podman worker isolation policy and standalone launcher.
- [Podman worker threat model](podman-threat-model.md): living OWASP Threat Dragon v2 threat model (`P01`-`P14`) with CIA, STRIDE, MITRE ATT&CK, and MITRE ATLAS traceability.
- [Podman Stage 2 architecture](podman-stage2-architecture.md): portable implementation specification for Phases 2B-2D (hardened OCI image, configurable host auth/egress proxy, opt-in launcher wiring, and rollback contract).
- [Pre-clone guard](clone-guard.md): configure trusted hosts, repository owners, and optional pinned `git-bouncer` checks.
- [System policy](system-policy.md): read-only `/etc/shit/` vs `~/.config/shit/` precedence checks.
- The [approval guide](approval.md) explains how non-interactive mode immediately refuses the no-key acknowledgement and how [task-scoped leases](approval.md#task-scoped-leases) limit overnight work by issue, action, time, cost and call count. See [key approval UX](key-approval-ux.md) for signed receipts.

## P2 / v1.1+ roadmap

Planned work includes an Agent Client Protocol (ACP) adapter [#438](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/438), an optional Pi harness adapter or extension [#473](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/473) and Tier-3 microVM isolation [#441](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/441).

## Related projects

[SAFO (Scrum Around and Find Out)](https://github.com/ChiefGyk3D/scrum-around-and-find-out) is the maintainer's personal reference setup. Both projects share the same base design for tracking issues, reviewing changes, approving merges and measuring what saves time and tokens. SHIT keeps those features at parity in a portable, fully configurable enterprise edition with no hardcoded hosts or accounts and no vendor lock-in.
