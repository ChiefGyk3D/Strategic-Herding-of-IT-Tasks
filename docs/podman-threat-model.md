# Tier-2 Podman worker isolation threat model

> **Status: Phase 2A living baseline (issue #408, Part of #354, Epic #95).**
> This document is the human-readable companion to the machine-readable OWASP Threat Dragon v2 model in
> [docs/threat-models/podman-worker-isolation.json](threat-models/podman-worker-isolation.json)
> and the Phase 2B-2D engineering specification in [Tier-2 Podman Stage 2 architecture](podman-stage2-architecture.md).
> Every control below is marked **V** (verified in code/tests on `main` today), **P** (planned for Phases 2B-2D with named verification gates), or **I** (inferred or external to this repository).
> This threat model is a ranked analysis of abuse cases and verification gates, not a complete security audit.

## Scope, method, and limits

**In scope:** Stage 1 rootless Podman policy and standalone launcher (`shit/podman.py`, `scripts/podman_run.py`, `docs/podman-isolation.md`), configurable root-owned system policy resolution (`shit/system_policy.py`), append-only audit chaining (`shit/audit_chain.py`), external host launcher patterns (`tools/shit-launch.py`, `shit/run.py`), and the Stage 2 design for the hardened worker OCI image (Phase 2B), configurable host-side auth and egress proxy (Phase 2C), and opt-in `--backend podman` external launcher wiring (Phase 2D). The `shit` Python package remains strictly pure-stdlib with zero subprocess imports and zero network imports outside the single registered `http.client` allowance in `shit/local_model.py` (`tests/test_hostile.py` `NetworkDenial`), keeping all Stage 2 policy modules strictly subprocess-free and network-free.

**Out of scope:** Linux kernel zero-day isolation (containers share the host kernel), remote model provider internal security, hardware-key signing ceremony internals, and core SQLite task-store controls (modeled separately in [Threat model](threat-model.md) and [Threat model diagrams](threat-model-diagram.md)).

**Method and limits:**
- Ranked by impact and exploit prerequisites (a high-impact risk requiring a heavy prerequisite ranks below a reachable risk with fewer prerequisites).
- Untrusted data (issues, pull request diffs, repository files, logs, model output) is treated strictly as evidence, never as instruction.
- No active probing or penetration testing was performed; all verified claims rest on static code inspection and repository unit tests.
- No secrets, private hostnames, private IP addresses, machine serials, employer identifiers, or live credentials appear in this model or its artifacts.
- Approval to execute live tests is never inferred from silence, CI success, or another agent's verdict.

## Architecture and trust boundaries

```mermaid
flowchart LR
    subgraph EXT["Untrusted External Inputs and Remote Services"]
        UNTRUSTED["Untrusted Repo and Issue Content"]
        REMOTE["Configured Model APIs and Remote Services"]
    end

    subgraph SYS["Root-Owned System Policy (/etc/shit default)"]
        POLICY["Configurable System Policy Store"]
    end

    subgraph HOST["Host Workstation (Unprivileged User Account)"]
        WORKTREE["Bind-Mounted Git Worktree"]
        LAUNCHER["External Host Worker Launcher"]
        PROXY["Host Auth and Egress Proxy"]
        AUDIT["Audit Chain Append-Only Ledger"]
    end

    subgraph CTR["Rootless Podman Worker Container (--network=none)"]
        WORKER["Rootless Podman Worker Container"]
    end

    UNTRUSTED -->|"Untrusted repo/PR text"| WORKTREE
    POLICY -->|"Worker policy"| LAUNCHER
    POLICY -->|"Egress allowlist"| PROXY
    WORKTREE -->|"/work RW + RO .git boundary"| WORKER
    LAUNCHER -->|"Lifecycle and bounded stdio"| WORKER
    WORKER -->|"UDS 0600 (no secrets)"| PROXY
    PROXY -->|"Allowlisted HTTPS + host auth"| REMOTE
    LAUNCHER -->|"Lifecycle audit"| AUDIT
    PROXY -->|"Egress audit"| AUDIT
```

## Assets

| Id | Asset | Data class | Why it matters |
| --- | --- | --- | --- |
| A1 | Host credentials (model provider API keys, forge tokens, SSH/GPG/cloud configs) | Secret | Direct unauthorized spend, repository takeover, or identity compromise |
| A2 | Host workstation filesystem outside `/work` and main repository `.git` metadata | Integrity-critical, Confidential | Escape from the worktree exposes private files or poisons git hooks/config |
| A3 | Configurable system policy store (`/etc/shit` default) | Integrity-critical | Governs mandatory Tier-2 isolation floor and proxy egress allowlists |
| A4 | Audit chain append-only ledger and checkpoints (`shit/audit_chain.py`) | Integrity-critical | Tamper-evident record of container launches, policy denials, and egress calls |
| A5 | Mounted git worktree source code (`/work`) | Integrity-critical, Public or Private by repo | Unreviewed or poisoned edits could land in commits or run on the host |
| A6 | Worker OCI image and embedded toolchain | Integrity-critical | Compromised image executes across every Tier-2 worker run |
| A7 | Host workstation compute and model quota headroom | Availability, Cost | Fork bombs, stdout floods, or proxy saturation stall work or burn quota |

## Actors

| Actor | Capabilities and constraints |
| --- | --- |
| Outside contributor (attacker-controlled text) | Submits issues, PR diffs, comments, or repository files read by AI workers; holds no host access or credentials |
| Prompt-injected or runaway AI worker inside container | Executes arbitrary commands inside the rootless container namespace with RW access to `/work` and access to one mounted proxy UDS |
| Same-user host process | Runs as the operator's unprivileged UID on the host; can race user-owned paths and modify private user config, but cannot modify root-owned system policy |
| Compromised upstream dependency or OCI image publisher | Controls bytes inside a base image, package, or moving tag unless pinned and verified |
| Compromised or malfunctioning remote API endpoint | Controls HTTP status codes, redirects, headers, and response body streams returned to the host proxy |
| Other local unprivileged user | Shares the host OS without ownership of the operator's `0700`/`0600` files or sockets |
| Operator (reviewer and administrator) | Controls root-owned system policy via admin privileges, reviews diffs, and holds sole human merge authority |

## Trust boundaries

| Boundary ID | Boundary | What crosses it |
| --- | --- | --- |
| `tb-external` | External untrusted inputs and remote services | Untrusted repository/issue text enters worktrees; allowlisted HTTPS requests and untrusted API responses cross to/from configured remote endpoints |
| `tb-system-policy` | Root-owned system policy (`/etc/shit` default) to unprivileged host processes | Root-owned policy descriptors (`O_NOFOLLOW`, single-link, non-group/world-writable) dictate worker backend and proxy allowlists |
| `tb-host` | Host workstation external launcher and proxy to worker container | One RW `/work` bind mount, one `0600` per-run proxy Unix socket, allowlisted non-secret env vars, and bounded stdout/stderr |
| `tb-container` | Rootless Podman container boundary (`--network=none`) | Containerized processes isolated by user/mount/PID/network namespaces, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, and cgroup limits |

## Ranked risk register and traceability matrix

Ranked 1 (highest priority) through 14 by impact and exploit prerequisites. All IDs match `docs/threat-models/podman-worker-isolation.json` (`t-p01` through `t-p14`).

| Rank | Id | Abuse case summary | Impact | CIA | STRIDE | MITRE ATT&CK | MITRE ATLAS | Status | Target phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | P01 | Indirect prompt injection triggers unauthorized tool abuse inside the worker container | High | C/I/A | Elevation of privilege | T1059 | AML.T0051.001, AML.T0053 | Open | 2A-2C |
| 2 | P02 | Credential exfiltration or secret leakage across the container-to-proxy boundary | Critical | C | Information disclosure | T1552 | AML.T0025, AML.T0057 | Open | 2C |
| 3 | P03 | Unauthorized network egress or data leakage through the host auth and egress proxy | High | C | Information disclosure | T1041 | AML.T0024, AML.T0057 | Open | 2C |
| 4 | P04 | Worktree mount escape via symlinks, hardlinks, special files, or shared `.git` object tampering | High | C/I | Tampering | T1611 | AML.T0025 | Open | 2D |
| 5 | P05 | Supply chain compromise of the worker OCI image or embedded toolchain | High | I/A | Tampering | T1195 | AML.T0010 | Open | 2B |
| 6 | P06 | Container escape to host via kernel flaw, UID 0 mapping, or retained capabilities | Critical | C/I/A | Elevation of privilege | T1611, T1548 | AML.T0025 | Open | 2D |
| 7 | P07 | Host policy bypass or silent downgrade from Tier-2 Podman to host execution | High | I | Tampering | T1562 | AML.T0053 | Open | 2D |
| 8 | P08 | Poisoned worktree artifacts execute on the host after container exit | High | I | Tampering | T1059 | AML.T0051.001 | Open | 2D |
| 9 | P09 | Resource exhaustion via fork bombs, memory/CPU abuse, stdout floods, or orphaned containers | Medium | A | Denial of service | T1496 | AML.T0029 | Open | 2A-2D |
| 10 | P10 | Host egress proxy saturation, slow-client deadlock, or API quota exhaustion | Medium | A | Denial of service | T1496 | AML.T0029 | Open | 2C |
| 11 | P11 | Unauthorized local process connects to the proxy socket or spoofs a worker class | Medium | C/I | Spoofing | T1552 | AML.T0040 | Open | 2C |
| 12 | P12 | Audit trail tampering, truncation, or silent omission of container and egress events | Medium | I | Repudiation | T1070 | AML.T0025 | Open | 2C-2D |
| 13 | P13 | Hostile, oversized, or redirect-poisoned upstream API responses corrupt proxy or host state | Medium | I | Tampering | T1059 | AML.T0051, AML.T0054 | Open | 2C |
| 14 | P14 | Untrusted Podman binary, ambient environment, or default mounts expand container surface | Low | C/I | Spoofing | T1552 | AML.T0040 | Open | 2D |

## Risks in detail

### P01: Indirect prompt injection triggers unauthorized tool abuse inside the worker container

- **Rank:** 1. **Impact:** High. **Status:** Open. **CIA:** C/I/A. **STRIDE:** Elevation of privilege. **ATT&CK:** `T1059`. **ATLAS:** `AML.T0051.001`, `AML.T0053`.
- **Abuse case:** An outside contributor embeds instructions inside a repository file, pull request diff, or issue that cause an AI worker to invoke tools to alter unrelated files, probe container mounts, or attempt unauthorized outbound API calls.
- **Prerequisites:** Any contributor able to author text in a repository or issue processed by the worker.
- **Mitigation:**
  - **V.** Stage 1 Tier-2 container flags (`--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--network=none`, `--env-host=false`, secret-shaped env-key rejection, and one configured `/work` bind mount) restrict the container namespace without direct network access (`shit/podman.py`). Stage 1 does not yet suppress default container mounts or inspect caller-supplied non-blocked `--env` values.
  - **V.** Separate host workflow gates exist and are tested independently for brief validation (`shit dispatch-check` / `shit/dispatch_check.py`), model output validation (`shit/modelout.py`), human-only approval lifecycle, and pre-PR review verification (`shit/review_gate.py`). Stage 1 `scripts/podman_run.py` runs standalone and does not invoke those workflow gates automatically.
  - **P.** Phase 2C host auth and egress proxy enforces strict per-class API allowlists outside the container; Phase 2D wires mandatory pre-launch `shit dispatch-check`, `--default-mounts-file=/dev/null`, policy-allowlisted env keys with value scanning, and pre-start `podman inspect` exact mount verification into the integrated external launcher path.
- **Verification:** `tests/test_podman.py`, `tests/test_dispatch_check.py`, `tests/test_modelout.py`, `tests/test_review_gate.py`, and planned Phase 2C/2D proxy allowlist and integrated launcher tests.
- **Residual risk:** No container control can stop a model from acting on injected instructions within `/work`. Accepted by operator; mitigated downstream by independent review and configured cyber-tier adversarial review before human-approved merge. Reopen on any unauthorized mutation escaping `/work`.

### P02: Credential exfiltration or secret leakage across the container-to-proxy boundary

- **Rank:** 2. **Impact:** Critical. **Status:** Open. **CIA:** C. **STRIDE:** Information disclosure. **ATT&CK:** `T1552`. **ATLAS:** `AML.T0025`, `AML.T0057`.
- **Abuse case:** A compromised or prompt-injected worker attempts to read host credentials from environment variables, mounted home directories, echoed request headers, or proxy error replies to exfiltrate API keys or forge tokens.
- **Prerequisites:** Code execution inside the worker container.
- **Mitigation:**
  - **V.** `shit/podman.py` rejects secret-shaped env keys (`AWS_*`, `DOPPLER_*`, `SSH_AUTH_SOCK`, `*_TOKEN`, `*_API_KEY`, `*_PASSWORD`, `*_SECRET`, `*_PRIVATE_KEY`), enforces `--env-host=false`, and refuses sensitive home subdirectories (`.ssh`, `.gnupg`, `.aws`, `.config`, `.kube`, `.docker`, `.gemini`, `.claude`, `.codex`). Stage 1 still accepts caller-supplied non-blocked `--env KEY=VAL` pairs and does not suppress default container mounts.
  - **V.** `shit/audit_chain.py` rejects secret-shaped keys in detail objects, and `shit/privacy.py` scans repositories without echoing matched secret text.
  - **P.** Phase 2C host egress proxy holds all credentials outside the container, scrubs inbound auth headers before injecting host credentials on the outbound TLS hop only, and emits closed coded error responses without raw upstream error bodies; Phase 2D adds `--default-mounts-file=/dev/null`, strict policy-allowlisted env keys with secret-value scanning, and pre-start `podman inspect` exact mount allowlist verification.
- **Verification:** `tests/test_podman.py` (`test_environment_policy`, `test_worktree_path`, `test_invalid_options_stop_before_launch`), `tests/test_audit_chain.py`, `tests/test_privacy.py`, and planned Phase 2C/2D proxy credential-isolation and mount-inspect tests.
- **Residual risk:** Memory-safety flaws in the host proxy process or same-user host compromise sit outside container isolation. Reopen immediately on any credential string appearing in container env, logs, or proxy replies.

### P03: Unauthorized network egress or data leakage through the host auth and egress proxy

- **Rank:** 3. **Impact:** High. **Status:** Open. **CIA:** C. **STRIDE:** Information disclosure. **ATT&CK:** `T1041`. **ATLAS:** `AML.T0024`, `AML.T0057`.
- **Abuse case:** A worker running with `--network=none` attempts to smuggle worktree secrets or contact arbitrary external hosts by sending non-allowlisted hosts, methods, paths, HTTP redirects, or oversized payloads over the mounted Unix-domain socket.
- **Prerequisites:** Execution inside a Tier-2 worker container with access to the mounted proxy Unix-domain socket.
- **Mitigation:**
  - **V.** `shit/podman.py` defaults to `--network=none` and rejects `host`, `bridge`, and `container:*` networking modes.
  - **P.** Phase 2C host egress proxy enforces strict per-class HTTPS host/method/path allowlists, unconditionally blocks link-local, cloud-metadata, unspecified, and multicast targets on every endpoint, pins resolved DNS answers to public-only destination IPs (rejecting private LAN, loopback, and CGNAT ranges) on all non-local HTTPS profiles while restricting private/loopback addresses solely to explicitly opted-in local-model profiles, refuses all HTTP 3xx redirects (zero credential carry), caps request/response payload sizes, and appends every allow/deny event to `shit/audit_chain.py`.
- **Verification:** `tests/test_podman.py` (`test_command_preserves_argument_boundaries`, `test_network_requires_consent_and_supported_mode`) and planned Phase 2C proxy allowlist, DNS-pinning, redirect-refusal, and payload-cap tests.
- **Residual risk:** Sensitive repository data embedded inside a legitimate prompt to an allowlisted model endpoint cannot be blocked by network policy alone; brief validation and privacy scanning remain the compensating controls.

### P04: Worktree mount escape via symlinks, hardlinks, special files, or shared .git object tampering

- **Rank:** 4. **Impact:** High. **Status:** Open. **CIA:** C/I. **STRIDE:** Tampering. **ATT&CK:** `T1611`. **ATLAS:** `AML.T0025`.
- **Abuse case:** An untrusted repository or same-user filesystem race plants symlinks, hardlinks, FIFOs, sockets, or device nodes in `/work` or abuses a writable `.git` pointer to read or modify host files outside `/work` or corrupt the main repository object store.
- **Prerequisites:** Untrusted checkout content inside the worktree or a same-user filesystem race before launch.
- **Mitigation:**
  - **V.** `shit/podman.py` walks every ancestor directory with `O_NOFOLLOW`, refuses `/`, `HOME`, and sensitive home subdirectories, enforces private caller-owned leaf permissions, rejects shared writable ancestors, and re-checks the worktree inside `build_command()` immediately before launch.
  - **P.** Phase 2D adds a bounded worktree tree scan (capped at 250,000 entries and depth 128) that rejects hardlinks (including under `.git/objects`), out-of-tree symlinks, FIFOs, sockets, character/block devices, and setuid/setgid files, verifies exact container mounts via `podman inspect`, and enforces a detached or read-only `.git` common object boundary with pre/post-run identity snapshots.
- **Verification:** `tests/test_podman.py` (`test_worktree_path`, `test_leaf_and_intermediate_directory_checks`, `test_writable_ancestors`, `test_worktree_checked_again_when_building_command`), `tests/test_privacy.py`, and planned Phase 2D worktree tree-scan and `.git` isolation tests.
- **Residual risk:** Podman receives a pathname resolved by the kernel at mount time, leaving a narrow same-user TOCTOU window between host verification and container mount. Operator accepts this residual while worktrees stay in private user-owned directories; reopen on any observed mount escape.

### P05: Supply chain compromise of the worker OCI image or embedded toolchain

- **Rank:** 5. **Impact:** High. **Status:** Open. **CIA:** I/A. **STRIDE:** Tampering. **ATT&CK:** `T1195`. **ATLAS:** `AML.T0010`.
- **Abuse case:** A compromised upstream base image, mutable container tag, or poisoned dependency package inside the worker OCI image runs malicious code across every Tier-2 worker invocation and tampers with `/work`.
- **Prerequisites:** Compromise of an upstream base image, registry tag, or package prior to build or pull.
- **Mitigation:**
  - **V.** `PodmanConfig(require_digest=True)` enforces immutable `@sha256:` image references and rejects `latest` unless explicitly opted in (`shit/podman.py`).
  - **P.** Phase 2B `Containerfile` pins its base image by SHA-256 digest, installs only a minimal hash-locked toolchain under a 7-day dependency cooldown, strips setuid/setgid bits, runs as a non-root UID, and builds/publishes through an operator-pinned OCI release pipeline (hadolint, native multi-arch build with no untrusted Actions cache on publish, non-root and `--read-only` probes, Trivy vulnerability SARIF scan, keyless Sigstore Cosign signing, SPDX SBOM attestation, and SLSA provenance).
- **Verification:** `tests/test_podman.py` (`test_image_policy`) and planned Phase 2B OCI container release and Cosign verification gates.
- **Residual risk:** A backdoor introduced into an upstream base image that survives the 7-day cooldown and vulnerability scans remains possible; reopen on any High/Critical advisory or digest mismatch.

### P06: Container escape to host via kernel flaw, UID 0 mapping, or retained capabilities

- **Rank:** 6. **Impact:** Critical. **Status:** Open. **CIA:** C/I/A. **STRIDE:** Elevation of privilege. **ATT&CK:** `T1611`, `T1548`. **ATLAS:** `AML.T0025`.
- **Abuse case:** A compromised worker exploits retained Linux capabilities, setuid binaries, rootful Podman misconfiguration, or a host Linux kernel vulnerability to escape the container namespace onto the host workstation.
- **Prerequisites:** Arbitrary code execution inside the container plus either runtime misconfiguration or an unpatched host kernel vulnerability.
- **Mitigation:**
  - **V.** `scripts/podman_run.py` refuses real or effective UID 0, and `shit/podman.py` `parse_info_json` requires an explicit boolean `host.security.rootless == true`.
  - **V.** `shit/podman.py` `build_command` enforces `--userns=keep-id`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, `--tmpfs=/tmp:rw,noexec,nosuid,nodev`, `--init`, and default Seccomp filtering, with zero host fallback on error.
  - **P.** Phase 2D adds runtime `--user=<euid>:<egid>` aligned with `--userns=keep-id`, root-owned system `podman` binary verification, and live rootless E2E verification.
- **Verification:** `tests/test_podman.py` (`test_info_requires_boolean_rootless`, `test_rootful_refusal`, `test_root_or_missing_engine`, `test_command_preserves_argument_boundaries`, `test_run_stops_on_preflight_failure`) and planned Phase 2D live rootless E2E verification.
- **Residual risk:** Rootless Podman shares the host kernel. Kernel zero-days are outside container isolation; host OS patching and optional VM/microVM isolation (future Tier 3) are the boundary backstops.

### P07: Host policy bypass or silent downgrade from Tier-2 Podman to host execution

- **Rank:** 7. **Impact:** High. **Status:** Open. **CIA:** I. **STRIDE:** Tampering. **ATT&CK:** `T1562`. **ATLAS:** `AML.T0053`.
- **Abuse case:** A same-user process or prompt-injected agent edits private user policy files, drops a symlink into the system policy directory, or triggers a Podman error attempting to force silent fallback to Tier-1 host execution with ambient host access.
- **Prerequisites:** Same-user write access on the host workstation or ability to induce a Podman preflight or launch error.
- **Mitigation:**
  - **V.** `shit/system_policy.py` gives the root-owned system policy directory (`/etc/shit` default, configurable via `system_dir`) strict precedence over private user configuration, walks every ancestor descriptor with `O_NOFOLLOW`, enforces root ownership, single hard link, non-group/world-writable modes, a 65,536-byte cap, and bounded JSON parsing, provides `audit_system_dir()` to verify every entry in the directory, and audits siblings before falling back to user configuration when a requested system file is absent.
  - **V.** `scripts/podman_run.py` exits `2` on preflight or validation failure and never retries on the host.
  - **P.** Phase 2D requires external launchers and the egress proxy to call `audit_system_dir(system_dir)` before `read_policy_json()` (refusing launch if any sibling entry in `system_dir` is unsafe even when `worker-policy.json` exists) and enforces `worker-policy.json` floor precedence across external worker launchers (`scripts/podman_run.py`, `tools/shit-launch.py`) so CLI flags can only tighten, never downgrade, a mandatory Podman backend.
- **Verification:** `tests/test_system_policy.py`, `tests/test_podman.py` (`test_run_stops_on_preflight_failure`, `test_invalid_options_stop_before_launch`), and planned Phase 2D launcher policy-precedence and sibling-audit tests.
- **Residual risk:** Root can edit the system policy directory. Accepted by operator; reopen on any observed fallback to host execution when Tier 2 is mandated.

### P08: Poisoned worktree artifacts execute on the host after container exit

- **Rank:** 8. **Impact:** High. **Status:** Open. **CIA:** I. **STRIDE:** Tampering. **ATT&CK:** `T1059`. **ATLAS:** `AML.T0051.001`.
- **Abuse case:** A compromised worker plants malicious git hooks, git config keys, helper scripts, or test fixtures inside `/work` that persist after container teardown and execute unsandboxed when the host lead or operator inspects, commits, or tests the worktree.
- **Prerequisites:** Write access inside `/work` during a worker run, followed by host-side git or test invocation.
- **Mitigation:**
  - **V.** `shit/clone_guard.py` and `shit/review_gate.py` restrict git command surfaces and enforce review evidence before PR creation, while the core `shit` package never executes repository code or spawns subprocesses.
  - **P.** Phase 2D masks `/work/.git` read-only with `/dev/null` in both `detached` and `ro-objects` modes, executes host-side git exclusively with hardened flags (hooks path `/dev/null`, fsmonitor disabled, external protocols disabled), and verifies a pre/post-run worktree boundary and `.git` pointer hash/inode snapshot before host handoff; optional remote test offload keeps heavy untrusted test suites off the workstation.
- **Verification:** `tests/test_clone_guard.py`, `tests/test_review_gate.py`, `tests/test_hostile.py`, and planned Phase 2D post-run worktree tests.
- **Residual risk:** Malicious logic written into ordinary source files that passes automated tests relies on independent review and configured cyber-tier adversarial review before human-approved merge.

### P09: Resource exhaustion via fork bombs, memory/CPU abuse, stdout floods, or orphaned containers

- **Rank:** 9. **Impact:** Medium. **Status:** Open. **CIA:** A. **STRIDE:** Denial of service. **ATT&CK:** `T1496`. **ATLAS:** `AML.T0029`.
- **Abuse case:** A runaway or hostile worker spawns unbounded processes, exhausts RAM or tmpfs, floods stdout/stderr, or hangs past its deadline to starve the host workstation or leave orphaned containers running.
- **Prerequisites:** Code execution inside the worker container.
- **Mitigation:**
  - **V.** `shit/podman.py` enforces `--pids-limit` (default 256, range 16..4096), `--cpus` (default 2.0, range 0.25..16), `--memory` (default 2048m, range 128..65536), bounded `/tmp` tmpfs (`size=256m`, range 16..4096), and hard `timeout_s` (default 900s, range 5..7200).
  - **V.** `scripts/podman_run.py` runs commands in a new session, kills the client process group on timeout, and bounds `podman info` reads to 1 MiB.
  - **P.** Phase 2D adds independent container stdout/stderr byte caps (1 MiB default, max 64 MiB), runs `podman kill` and `podman rm -f` on timeout or abnormal exit, and confirms container removal via `podman container exists` (failing closed if cleanup cannot be verified).
- **Verification:** `tests/test_podman.py` (`test_limits`, `test_info_timeout`, `test_info_oversized_refusal`, `test_run_timeout_and_options`), `tests/test_launcher.py`, and planned Phase 2D output-cap and verified-teardown tests.
- **Residual risk:** Tmpfs limits do not cap disk writes into the host-mounted `/work` directory. Accepted by operator; reopen if a runaway worker fills the host partition.

### P10: Host egress proxy saturation, slow-client deadlock, or API quota exhaustion

- **Rank:** 10. **Impact:** Medium. **Status:** Open. **CIA:** A. **STRIDE:** Denial of service. **ATT&CK:** `T1496`. **ATLAS:** `AML.T0029`.
- **Abuse case:** A compromised or looping worker opens repeated concurrent connections, stalls reads/writes, or floods model inference calls through the Unix-domain socket to starve other workers or exhaust model subscription quotas.
- **Prerequisites:** Access to the worker's mounted proxy Unix-domain socket.
- **Mitigation:**
  - **V.** `shit/pool_guard.py` (`shit pool-guard`) provides configurable fail-closed pool-balance and quota gating without network calls, and `shit/records.py` enforces bounded JSON byte and depth caps.
  - **P.** Phase 2C egress proxy enforces per-run connection caps, strict read/write/upstream deadlines, request/response byte limits, per-run request budgets integrated with `shit pool-guard`, and zero retry loops on HTTP 429.
- **Verification:** `tests/test_pool_guard.py`, `tests/test_records.py`, and planned Phase 2C proxy concurrency, slow-client, and rate-cap unit tests.
- **Residual risk:** One misbehaving worker can exhaust its own per-run budget until the cap trips; other workers and host stability remain protected.

### P11: Unauthorized local process connects to the proxy socket or spoofs a worker class

- **Rank:** 11. **Impact:** Medium. **Status:** Open. **CIA:** C/I. **STRIDE:** Spoofing. **ATT&CK:** `T1552`. **ATLAS:** `AML.T0040`.
- **Abuse case:** Another local user or a lower-privilege worker container connects to a higher-privilege proxy socket or sends forged worker-class headers to reach disallowed external API endpoints.
- **Prerequisites:** Local filesystem access to the socket path or shared socket reuse across worker classes.
- **Mitigation:**
  - **V.** `shit/podman.py` restricts container mounts explicitly to validated paths generated by `build_command()`.
  - **P.** Phase 2C proxy creates a per-run `0700` directory and `0600` owner-only socket under a configurable runtime path, checks `SO_PEERCRED` peer UID on every `accept()`, bind-mounts only that single socket file (never a shared directory), binds worker class and run ID server-side to the listener, and unlinks the socket on teardown; Phase 2D verifies exact mounts via `podman inspect` before `podman start`.
- **Verification:** `tests/test_podman.py` (`test_command_and_mount_validation`) and planned Phase 2C/2D `SO_PEERCRED`, socket-permission, per-run socket isolation, server-bound class, and mount-inspect tests.
- **Residual risk:** Another host process running under the exact same UID can access the host socket during the run's lifetime. Accepted by operator; same-user host compromise is outside unprivileged container isolation.

### P12: Audit trail tampering, truncation, or silent omission of container and egress events

- **Rank:** 12. **Impact:** Medium. **Status:** Open. **CIA:** I. **STRIDE:** Repudiation. **ATT&CK:** `T1070`. **ATLAS:** `AML.T0025`.
- **Abuse case:** A same-user host process truncates, edits, or rolls back the local audit ledger to hide an unauthorized egress attempt or policy violation, or a crash during teardown omits closing records.
- **Prerequisites:** Same-user write access to the host audit directory or an unhandled crash or storage fault during logging.
- **Mitigation:**
  - **V.** `shit/audit_chain.py` (`shit audit-chain`) locks the `0700` ledger directory, enforces `0600` single-link regular files with `O_NOFOLLOW`, verifies the entire SHA-256 hash chain before every append, publishes an atomic synced sibling checkpoint, enforces 16 KiB line and 64 MiB ledger caps, and supports external anchor verification (`--anchor-seq` / `--anchor-hash`) plus paginated export.
  - **P.** Phase 2C/2D wire proxy egress decisions (write-ahead `egress_attempt`, closing `egress_result`, and `egress_deny`) and container lifecycle events (`podman_run_start`, `podman_mount_refused`, `podman_run_finish`) directly into `shit/audit_chain.py` with fail-closed abort on pre-action audit error.
- **Verification:** `tests/test_audit_chain.py`, `tests/test_audit_export.py`, and planned Phase 2C/2D proxy and launcher audit integration tests.
- **Residual risk:** A same-user host process can replace both the local ledger and its sibling checkpoint together unless checkpoints are exported or anchored off-host.

### P13: Hostile, oversized, or redirect-poisoned upstream API responses corrupt proxy or host state

- **Rank:** 13. **Impact:** Medium. **Status:** Open. **CIA:** I. **STRIDE:** Tampering. **ATT&CK:** `T1059`. **ATLAS:** `AML.T0051`, `AML.T0054`.
- **Abuse case:** A compromised or misbehaving remote API endpoint or TLS-intercepting intermediary returns HTTP 3xx redirects, deeply nested JSON, control characters, or multi-gigabyte response streams to redirect credentials, exhaust host memory, or corrupt host logs.
- **Prerequisites:** Compromise or malfunction of an allowlisted upstream endpoint or CA trust store.
- **Mitigation:**
  - **V.** `shit/records.py` and `shit/modelout.py` enforce byte and nesting depth caps, duplicate-key rejection, finite-number checks, and control/bidi character filtering.
  - **P.** Phase 2C proxy enforces system-store TLS verification with ambient proxy variables disabled, unconditionally blocks link-local, cloud-metadata, unspecified, and multicast targets, pins resolved DNS answers to public-only destination IPs on non-local HTTPS profiles (restricting private LAN, loopback, and CGNAT targets solely to explicitly opted-in local-model profiles), refuses all HTTP 3xx redirects, caps streamed response bytes and deadlines, and parses control metadata through strict bounded loaders.
- **Verification:** `tests/test_records.py`, `tests/test_modelout.py`, `tests/test_hostile.py`, and planned Phase 2C hostile-upstream proxy tests.
- **Residual risk:** Compromise of a trusted system CA or legitimate upstream model vendor sits outside local proxy enforcement.

### P14: Untrusted Podman binary, ambient environment, or default mounts expand container surface

- **Rank:** 14. **Impact:** Low. **Status:** Open. **CIA:** C/I. **STRIDE:** Spoofing. **ATT&CK:** `T1552`. **ATLAS:** `AML.T0040`.
- **Abuse case:** A poisoned user `PATH` directory, ambient host environment variable, or default container mounts file silently injects host directories or secrets into a Tier-2 worker container.
- **Prerequisites:** Local write access to a user `PATH` directory or user container configuration file on the host workstation.
- **Mitigation:**
  - **V.** `shit/podman.py` passes `--env-host=false` and `client_env()` supplies only `PATH`, `HOME`, and `XDG_RUNTIME_DIR`; `scripts/podman_run.py` requires an absolute executable path, refuses UID/EUID 0, and executes with `shell=False` and `DEVNULL` stdin while `shit/` itself launches zero processes.
  - **P.** Phase 2D restricts `podman` resolution to root-owned non-writable system executable directories (`/usr/local/bin`, `/usr/bin`, `/bin`) with zero setuid/setgid bits, adds `--default-mounts-file=/dev/null`, and enforces two-phase `podman create` -> `podman inspect` exact mode-aware mount allowlist verification -> `podman start --attach`.
- **Verification:** `tests/test_podman.py` (`test_client_environment_is_explicit`, `test_root_or_missing_engine`, `test_command_preserves_argument_boundaries`), `tests/test_hostile.py`, and planned Phase 2D system-binary and inspect-allowlist tests.
- **Residual risk:** Compromise of root-owned system binaries is outside the unprivileged threat model; status moves to `Mitigated` once Phase 2D live rootless E2E verification confirms behavior against the installed engine.

## Residual risks and what was not covered

**Accepted architectural residuals (operator-owned):**
- **Shared host Linux kernel:** Rootless Podman isolates namespaces and capabilities, not kernel zero-days. A kernel escape would require VM-level isolation (future Tier 3).
- **Same-user host TOCTOU and socket access:** Another process running as the operator's UID on the host can still race user-owned paths or reach a user-owned host socket during a run.
- **In-worktree prompt injection:** A prompt-injected worker can still write subtle bugs inside `/work`; independent review, configured cyber-tier adversarial review, and human-only merge approval remain mandatory gates.
- **Legitimate API content leakage:** Network allowlists cannot inspect semantic confidentiality inside valid model prompts; brief validation and privacy scanning remain required.

**What was not covered in Phase 2A:**
- No live container build, live UDS proxy execution, or live rootless Podman E2E test was run for Phases 2B-2D (those artifacts do not exist yet; only Stage 1 code and tests on `main` were verified).
- No third-party container registry or vendor API infrastructure was audited or actively probed.

## Phase evolution log

This threat model is a **living document** updated as each Stage 2 phase lands:

| Phase | Tracking | Scope | Model update gate |
| --- | --- | --- | --- |
| Phase 1 (Shipped) | `#354` | Standalone `shit/podman.py`, `scripts/podman_run.py`, Stage 1 docs and unit tests | Captured as `[V]` verified baseline controls in Phase 2A |
| Phase 2A (Current) | `#408` (Part of `#354`, Epic `#95`) | OWASP Threat Dragon v2 model, threat analysis, Stage 2B-2D portable engineering spec, automated pure-stdlib schema test | Establishes `P01`-`P14` baseline and verification contracts |
| Phase 2B (Planned) | Part of `#354` | Digest-pinned worker `Containerfile` and signed OCI container release pipeline (Cosign, SPDX SBOM, Trivy, 7-day cooldown) | Update `P05` controls from `[P]` to `[V]` with live signature and Trivy verification evidence |
| Phase 2C (Planned) | Part of `#354` | Configurable host auth and API-egress Unix-domain socket proxy (`scripts/egress_proxy.py`) with per-class allowlists and `shit/audit_chain.py` logging | Update `P02`, `P03`, `P10`, `P11`, `P12`, `P13` with concrete test names and adversarial review evidence |
| Phase 2D (Planned) | Part of `#354` | Opt-in `--backend podman` in external launchers, configurable system policy precedence (`shit/system_policy.py`), worktree tree scan and RO `.git` isolation, live E2E + rollback | Update `P04`, `P06`, `P07`, `P08`, `P09`, `P14` to `[V]` and record live E2E evidence |
