# Roadmap

## MVP

The MVP consists of:

- Stage 1 habits (epic #1). The measured target is zero to a first change with a written brief, a self-review report and a human approval in 60 minutes.
- Stage 2 wrapper (epic #6). The measured target is a first reviewed change in 30 minutes, with the check catching a planted secret and a missing report header in every case in a fixed fixture set, and zero network calls.
- Stage 3 delegation, routing and optional sync (epic #7), including the pilots (#15 and #22) and sync (#23).
- The TUI (epic #138).
- The git-bouncer pre-clone check (epic #123), pinned to the inspected build.
- The hardware-key approval gate (#214 and #220 through #223) is an MVP option, recommended by default. A person without a key confirms that and accepts the risks.
- The macOS test set (#278), after the gate hands-on (#221), at the end of the MVP stage.

## How the MVP percent is computed

Count closed issues over all issues under each epic, including the epic itself, plus the fixed gate issues #214 and #220 through #223. Membership uses the line-start expression `r"^\s*Epic:\s*#(\d+)\b"` with `re.MULTILINE`: an `Epic: #N` reference may have trailing text, but a reference in the middle of a line does not count. Count each issue once in the total. There is no weighting. This is an issue count, not a quality score.

Run `python tools/mvp_percent.py issues.json` on a local JSON export produced by `gh issue list --state all --limit 1000 --json number,state,body`. The script requires a complete export. If the export reaches the limit, the script refuses it because it may be truncated; increase both the export limit and the script's `--warning-limit` (default 1000) and export again. No component of the input or optional config path may be a symlink. The script produces the count and integer percentage for each epic, the extra issues, and the total. Optionally pass a second JSON file with `epics` and `extra_issues` arrays to select other issue numbers. Empty groups report zero percent; an empty issue export is rejected.

## Living Feature Status (Updated 2026-12-28)

Beyond the MVP checklist above, SHIT tracks post-MVP capabilities across local-first workflows, multi-pool routing, worker isolation, DLP, observability, and portable enterprise governance. Every feature is designed to stay 100% configurable with zero hardcoded vendors, hosts, or accounts.

### Shipped (On `main`)

| Area | Capabilities | Issues | Reference |
|---|---|---|---|
| Local model backends | Pluggable `ollama`, `llama.cpp` (`llama-server`), and `llama-swap` backends with ordered multi-node fallback pools, shared probe deadlines, and lock-coordinated unload helper | `#413`, `#414` | [local-models.md](local-models.md), [config.md](config.md) |
| Tier-2 Podman isolation (Stages 1 and 2A) | Standalone rootless Podman launcher (`scripts/podman_run.py`) with `--network=none`, `--read-only`, `--cap-drop=ALL`, worktree boundary checks, living OWASP Threat Dragon v2 threat model (`P01`-`P14`), and Stage 2B-2D architecture spec | `#408`, `#414`, `#403` | [podman-isolation.md](podman-isolation.md), [podman-threat-model.md](podman-threat-model.md), [podman-stage2-architecture.md](podman-stage2-architecture.md) |
| Multi-pool balance and overflow | `shit pool-guard` PreToolUse gate, pace-based primary/spillover routing, readiness verification, 5-hour headroom weighting, monotonic high-water marks, and optional prepaid public-only overflow provider | `#351`, `#356`, `#365`, `#380`, `#381`, `#383` | [pool-guard.md](pool-guard.md), [pool-balance.md](pool-balance.md), [overflow.md](overflow.md) |
| Pre-PR review gate and frameworks | Fail-closed pre-PR adversarial review gate (`scripts/review_gate_run.py`), multi-framework path mapping (CIA floor + STRIDE, MITRE ATT&CK, MITRE ATLAS, OWASP), and fail-closed hook wrapper (`scripts/failclosed_run.py`) | `#343`, `#364`, `#369`, `#370`, `#404` | [review-gate.md](review-gate.md), [multi-framework-review.md](multi-framework-review.md), [failclosed.md](failclosed.md) |
| Dispatch check and pre-clone guard | Fail-closed `shit dispatch-check` brief validator (with optional `shit run` enforcement) and pre-clone guard with optional pinned `git-bouncer` integration | `#345`, `#373` | [dispatch-check.md](dispatch-check.md), [clone-guard.md](clone-guard.md) |
| Trust-zone memory and audit chain | Separate-database SQLite FTS5 local memory (`shit mem`) and append-only hash-chained audit ledger (`shit audit-chain`) with checkpoint verification | `#353`, `#363` | [memory.md](memory.md), [audit-chain.md](audit-chain.md) |
| Context rot and text guard | Advisory `shit context-rot` stop hook with configurable JSONL transcript schemas, and `shit text-guard` full-turn local-model evidence enforcement | `#295`, `#308`, `#379`, `#384` | [context-rot.md](context-rot.md), [text-guard.md](text-guard.md) |
| Provider-neutral adapters and CI | Antigravity adapter entry, strict adapter control-capability declarations, `live-host` routing class, and Python 3.13-3.14 CI matrix | `#339`, `#341`, `#371`, `#445` | [adapters.md](adapters.md), [routing.md](routing.md) |

### In Progress

| Area | Scope | Issues / PRs | Notes |
|---|---|---|---|
| Early-window pace damping | Configurable damping for `pace_guard` and `pool_guard` right after quota reset so early bursts do not trigger false pace alarms | `#417`, `PR #418` | Open PR under review |
| Docs, config sync, and wiki refresh | Living feature-status roadmap, full `docs/config.md` sync against live `shit/config.py` and `shit/pool_guard.py`, provider-neutral onboarding refresh, and wiki verification | `#423`, `#391` | Active documentation refresh |
| `v0.1.0` release preparation | Release workflow, packaging checks, and changelog readiness | `#416` | Pre-release stabilization |
| Tier-2 Podman isolation (Stages 2B-2D) | Hardened digest-pinned OCI worker image, configurable host auth/egress broker, and opt-in launcher wiring (`--backend podman`) | `#354` | Builds on shipped Stage 2A spec (`#408`) |
| Hardware-key approval UX and gate wiring | Stage 1 signed receipt workflow shipped ([key-approval-ux.md](key-approval-ux.md)); remaining CTAP 2.3 / `<5.8` fallback integration, multi-key firmware duality and rotation, CLI gate wiring, and macOS test set | `#355`, `#436`, `#334`, `#278` | Builds on [approval.md](approval.md) |
| Stable session repository bindings | Port stable session repository binding and startup context propagation across clients | `#426` | Prevents repository-context drift across hooks |

### Planned: Core Platform, Local Models, DLP and Telemetry

| Area | Scope | Issues |
|---|---|---|
| Large local model guide (30B-35B class) | Configurable benchmark recipe, VRAM/KV-cache sizing, prefix-caching concurrency matrix, and routing guide for 30B-35B models (for example Qwen4 35B over `llama.cpp` / `llama-swap`) | `#424` |
| Unified 3-axis `[dlp]` policy | Decoupled data-class provider allowlist matrix, per-class DLP strictness (`block`, `warn`, `off`) with tunable custom/allow patterns, sub-repo path overrides, and `shit doctor` public-repo `data_class` drift check | `#425`, `#111` |
| Multi-node local LLM scheduling | Priority queue, model affinity, busy-skip for public helper text, workstation GPU pause/yield toggle, `text_guard` saturation policy, and local-first vs frontier-quality routing policy | `#393`, `#392`, `#382` |
| Adapter telemetry and project budgets | Configurable token, cache, reasoning, and tool-burn telemetry for `shit yardstick` and `shit context-rot`, plus per-project token budgets, outcome-per-token scorecards, and multi-week trend export | `#420`, `#421`, `#390` |
| Guard friction and multi-client parity | Configurable guard friction fixes, work-dir allowlist sync, read-only inspection exemptions, binary/image asset local-model exemptions, temp-dir exemption scoping, `pool-guard` heredoc parsing, `hooks.json` detection, pre-clone hook wiring, and multi-client transcript schemas | `#422`, `#427`, `#428`, `#429`, `#395`, `#396`, `#397`, `#378`, `#385`-`#389` |
| Multi-layer sandbox handbook | Configurable multi-layer sandbox matrix, workflow verification, and security hardening handbook | `#398` |
| Zero-trust / VPN failover resilience | Configurable failover behavior for local LLM probes, CI watchers, and remote test offload across segmented or VPN-backed networks | `#394` |
| Confined MCP and system policy enforcement | Confined MCP server launcher with per-server read/write tool registry, enforced read-only system policy directory, and portable memory/contract evaluation | `#362`, `#361`, `#338` |
| Runtime safety nets and config scaling | Configurable denial circuit breaker, root-owned approval broker for gated models, owner-signed guard exemptions, and `config.toml` size limit / template split | `#320`, `#294`, `#335`, `#319` |

### Planned: Ecosystem Security, Observability and Autonomous Harness Waves

Cross-repo ecosystem epics track observability, closed-loop evaluations, and automated red-teaming (`#430`) alongside MCP protocol security and declarative policy-as-code (`#431`).

Every model-backed capability across Waves 1-3 follows a **hardware-agnostic, outage-resilient design constraint**:

- **Zero laptop-GPU assumption:** A Tier-0 deterministic code baseline (regex, AST, schema, DLP, hash-chain, SQLite FTS5, static SAST, and policy evaluation) always works offline with no GPU required.
- **Configurable multi-node capability chains:** Optional model-backed capabilities bind to operator-configured ordered endpoint chains (zero hardcoded hosts, vendors, or models, supporting multi-node local servers, single workstation GPUs, or zero-local/cloud setups).
- **Explicit 6-state availability and `on_unavailable` policy:** Every capability reports one of `disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, or `unknown`, and applies an explicit configured degradation policy (`degrade_to_deterministic` with a visible audit note, opt-in `fail_closed`, or `prompt_owner`). Private or sensitive data is never silently routed to an external cloud provider.

#### Wave 1: Security Foundations, Swarm Resilience and Core Observability (Zero New Infrastructure)

| Area | Scope | Issues |
|---|---|---|
| Live installed-hook E2E smoke check | Synthetic throwaway-directory E2E verification (`--hooks-e2e` mode for `shit doctor`) exercising installed hooks against public, private, and hostile payloads | `#442` |
| Tool pins, 7-day post-cooldown advisory, and registry verify | Configurable approved-tool manifest, out-of-band release cache (default 7-day cooldown), offline non-blocking launch/`shit doctor` advisories, post-upgrade CLI flag verification, API/model registry freshness checks, and skill/hook/MCP digest verification | `#435` |
| OWASP Agentic Top 10 and safety-net wiring | Add `OWASP_AGENTIC` (`ASI01`-`ASI10`) to `shit/frameworks.py`, wire multi-framework checks into the pre-PR review gate, and connect configurable denial circuit breakers (`#320`) and approval brokers (`#294`) | `#432`, `#320`, `#294` |
| 3-axis decoupled DLP | Provider allowlist matrix, per-class rule strictness (`block`, `warn`, `off`), sub-repo path overrides, and public-repo `data_class` drift detection in `shit doctor` | `#425`, `#111` |
| Local trace trees, SQLite analytics, and experiment diffs | Hierarchical multi-agent trace trees, local read-only SQLite ledger queries, windowed hook status, deterministic anomaly digests, side-by-side local model experiment diffs (supporting `#424`), and uniform `--json` CLI output | `#439`, `#430` |
| Revert proofs and multi-PR merge queue | Automated revert-proof verification (confirming new tests fail without production hunks) and sequential owner-approved multi-PR rebase/merge queue orchestration | `#433` |
| Budgets, stdout DLP redaction, and shared read index | Configurable per-task and per-swarm `[budgets]` circuit breakers, real-time worker stdout/artifact DLP redaction, and per-swarm read-only shared context bundles | `#434` |

#### Wave 2: Closed-Loop Evals, MCP Protocol Hardening and Prompt-Injection Defense

| Area | Scope | Issues |
|---|---|---|
| Closed-loop evals, red-teaming, and review automation | Multi-step trajectory scoring, CI smoke eval and anonymized guard-capture replay gates, production failure-to-fixture promotion, interactive calibration review queue, automated adversarial red-teaming corpus, semantic diff compression, cross-round finding deduplication, and typed handoff envelopes | `#440`, `#430` |
| MCP JSON-RPC hardening and prompt-injection rails | Inline MCP tool-schema hash pinning and response quarantine (`#362`), structural taint / least-agency isolation ([untrusted-model-paths.md](untrusted-model-paths.md)), fast local prompt-injection classifier, inline pre-review SAST, retrieval rails with reversible pseudonymization, invisible-Unicode and browser DOM/ARIA quarantine, and per-role file-glob write confinement | `#437`, `#431`, `#362` |

#### Wave 3: Declarative Policy Engine, Durable Execution and Optional Self-Hosted Control Plane

| Area | Scope | Issues |
|---|---|---|
| Declarative policy-as-code, workload identity, and open protocols | Unified pure-Python policy evaluator (with optional Cedar/OPA PDP sidecar), per-run short-lived workload credentials, typed capability manifests (Agent Cards), A2A-style `AUTH_REQUIRED` / `INPUT_REQUIRED` pause-and-resume states, and ACP client adapter | `#438`, `#431`, `#338` |
| Durable execution, bi-temporal memory, and optional self-hosted control plane | Durable SQLite workflow checkpointing, bi-temporal governed memory with OKF portability and optional offline `sqlite-vec` hybrid recall, grammar-constrained local decoding and multi-agent prefix-cache benchmarking, Tier-3 `libkrun` OCI microVMs with copy-on-write workspace snapshots, and opt-in redacted OpenTelemetry `gen_ai.*` / SIEM export | `#441`, `#430`, `#354` |
| Hardware key firmware duality and multi-key lifecycle | Configurable primary-plus-backup hardware security key rotation supporting mixed firmware generations (5.8 and pre-5.8 fallback) without locking out cold backups | `#436`, `#355` |
