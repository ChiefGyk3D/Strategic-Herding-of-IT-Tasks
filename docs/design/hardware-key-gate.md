# Design: optional hardware-key approval gate

Issue: ChiefGyk3D/Strategic-Herding-of-IT-Tasks#214  
Status: design only; human and security review required before implementation. Mechanism evidence and outstanding verification are recorded below; no gate is implemented.

## Goal and limits

Today an approval for spending, an expensive model tier, or a guard-file change can rest on text an AI session could write itself. The goal is to require a human-present hardware-key operation for configured consequential actions, while offering an explicitly acknowledged weaker no-key mode. A successful key touch shows an operation occurred at the authenticator; it does not prove that the person understood the request, that the display was trustworthy, or that the action executed matches what was shown unless the entire execution path enforces the binding.

This is not a defense against a compromised operating system, malicious verifier or gate code, a deceived person, an attacker controlling enrollment, or a rewritten and rechained local store. A hash chain detects inconsistencies relative to a trusted checkpoint; it is not an authentication boundary against a same-user writer. This proposal does not implement a payment system, secret manager, authenticator, trusted display, or external audit service. Coverage is limited to operations actually routed through an enforcing gate; direct vendor or filesystem access can bypass it.

## Action policy

Each class and its default tier are configurable by the operator. Defaults below recommend Tier A; no vendor, model name, currency, threshold, path, account or asset is hard-coded. Setup must require an explicit spend threshold and units before enabling spend enforcement; an undefined threshold cannot mean unlimited approval. Model selectors and protected resources are configured explicitly. Unknown, ambiguous or invalid classifications fail closed. The gate must run at the execution boundary, including adapters and hooks, not merely suggest approval in text.

| Action class | Default tier | Trigger and configurable policy |
|---|---|---|
| Spend | A | Request exceeds the configured amount and currency; define aggregation and period before enabling. |
| Expensive model tiers | A | Requested model or tier matches the configured expensive set. |
| Guard-file and policy changes | A | Mutation targets configured guard files or policies, including changes to this gate's own policy. |
| Secret scope changes | A | A configured secret-access grant, removal or scope change is requested. |
| Live-asset writes | A | Create, update or delete against configured live assets. |

An operator can explicitly assign Tier B to a class after the no-key acknowledgement; this change itself is a protected policy change. Enrollment, policy changes and recovery need an independent bootstrap procedure, reviewed before implementation; no ordinary worker may authorize its own downgrade. There is no third silent tier. Configure a trusted human-controlled administration boundary outside the worker's authority; if it cannot be established, refuse enrollment and policy changes.

## Approval tiers and acknowledgement

**Tier A:** a registered hardware-backed, non-exportable security key, with a required touch for each approval. For the SSH route, only security-key (`-sk`) key types are eligible; refuse plain-file key types such as `ed25519`, `rsa` and `ecdsa` without `-sk`. A verifier outside the agent's authority verifies the signature using the enrolled public key and rejects signatures without user presence; for FIDO2 keys, the private key material is non-exportable (see mechanism verification). Enrollment must verify key ownership and record the public-key identity and key type through the trusted administration boundary. Hardware-origin attestation remains an open item; without it, enrollment is a trusted-administrator act. A touch alone is not informed consent: present the exact action and digest on a trustworthy human-controlled display and bind execution to the approved bytes.

**Tier B: no-key, WEAKER.** Setup recommends a hardware key by default. A person who has no key may explicitly choose no-key mode and type a confirmation phrase in a human prompt. The prompt must be delivered through a channel the AI session cannot supply or impersonate; ordinary terminal input, chat text, environment variables and task files do not establish this property when the AI has the same user privileges. If a genuinely independent channel cannot be provided, Tier B cannot establish human origin and must not be represented as doing so. Even with such a channel, Tier B provides no cryptographic proof of physical presence or binding to a device, and does not stop a same-user process or injected instruction from forging typed approval where that channel is accessible to them. A hostile same-user process can also tamper with a local store or its evidence. Tier B is not equivalent to Tier A.

Before Tier B is enabled, show and record an explicit dated acknowledgement: “I have no hardware key and accept these risks: a same-user process or an injected instruction can forge a typed approval; there is no proof of presence; approvals are not bound to a device; and the audit is weaker.” Record the exact accepted text, date, expiry and policy version in the local store and append a hash-chain entry atomically. Verify the entry and trusted state before use; a standalone acknowledgement file is never authority. A local chain alone cannot authenticate the acknowledgement against a same-user attacker. Display `approval-tier: no-key (acknowledged DATE)` on every status line and in `shit check` output, substituting the recorded date. Expiry is configurable, default 90 days; at expiry refuse Tier B until the full acknowledgement is repeated. Provide one command, proposed `shit approval revoke-no-key`, to revoke it and record the revocation; until re-acknowledged Tier B refuses. Commands in this design are proposed, not implemented.

## Challenge and execution

For each action, construct a canonical, versioned challenge containing the action class, digest of the exact request bytes, cryptographically random nonce, issuance and expiry times, requesting worker identity and policy/key identity. Define canonical encoding and digest algorithm in the implementation issue. Display the request and digest to the human through the independent channel. Require a fresh signature with touch, verify against the enrolled public key and expected challenge, and atomically record the verified result and consume the nonce before execution. The executor must recompute the digest from the exact bytes it will execute and reject any change; an approval is single-use and bound to the named worker and action. Failed or ambiguous writes cannot authorize execution. Design transaction and crash recovery so a consumed approval cannot be replayed after an uncertain result.

## Mechanism verification (read 2026-12-06)

| Mechanism or property | Evidence and status |
|---|---|
| OpenSSH security-key (sk) keys | **VERIFIED:** OpenSSH 8.2 introduced FIDO/U2F authenticator support; tokens generally require explicit authorization by touch or tap. [OpenSSH 8.2 release notes](https://www.openssh.org/txt/release-8.2). |
| Touch policy | **VERIFIED:** `ssh-keygen -O no-touch-required` permits signatures without user presence; `sshd` refuses them by default unless `authorized_keys` overrides that policy. [ssh-keygen(1)](https://man.openbsd.org/ssh-keygen.1). This design's verifier must itself reject signatures whose user-present flag is not set. |
| User verification | **VERIFIED:** `verify-required` requires user verification for each signature; PIN is the only method described in the OpenSSH 8.4 release notes. [OpenSSH 8.4 release notes](https://www.openssh.org/txt/release-8.4). |
| Private key and signed flags | **VERIFIED:** FIDO2 keys never export private key material. [Yubico](https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html). OpenSSH's protocol describes a key handle invoking the hardware-backed key. **PARTLY VERIFIED:** The signed blob carries a flags byte including user presence and a counter; the page does not state the bit position. [PROTOCOL.u2f](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.u2f). |
| SSHSIG | **VERIFIED:** `ssh-keygen -Y sign`, `verify` and `check-novalidate` exist; SSHSIG requires a non-empty namespace to prevent cross-protocol reuse. [ssh-keygen(1)](https://man.openbsd.org/ssh-keygen.1), [PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig). **INFERRED:** SSHSIG works with sk keys. Standalone `-Y verify` may report a valid signature without enforcing user presence; its exit status alone is not an acceptable verifier. The independent verifier MUST parse the signed data and read the flags byte, refusing signatures without the user-present flag and, when policy requires verification, without the user-verified flag. The OpenSSH version that introduced SSHSIG is **NOT VERIFIED**. |
| WebAuthn | **VERIFIED:** Assertion verification checks challenge equality, origin, rpIdHash, the User Present bit, the User Verified bit when required, and the signature over authenticator data plus a hash. A nonzero signCount that is lower than or equal to the stored count indicates a possible clone; the verifier determines policy. [WebAuthn Level 2, section 7.2](https://www.w3.org/TR/webauthn-2/#sctn-verifying-assertion). **VERIFIED:** python-fido2 2.2.1, released 2026-06-29, is BSD-2-Clause, requires Python 3.10 or later, and implements clients and servers; Linux needs a udev rule or root. [PyPI](https://pypi.org/project/fido2/). **INFERRED:** It can be used without a browser. |
| Platform authenticators | **NOT VERIFIED:** No official CLI-signing statement was found for Secure Enclave or Windows Hello. Microsoft documents a sign-in nonce flow only; this is the last candidate. |
| Human-input boundary | **INFERRED:** Physical touch cannot be supplied in software. A PIN can be typed or passed by whoever controls the terminal; python-fido2 takes a PIN argument. Thus `verify-required` adds a knowledge factor, not a human-only step, unless the authenticator has its own PIN pad or biometric. A same-user AI process can still ask the key to sign: a touch proves a touch, not that the person saw the request. [OpenSSH 8.4 release notes](https://www.openssh.org/txt/release-8.4), [python-fido2](https://pypi.org/project/fido2/). |

**Recommendation — INFERRED:** Verify OpenSSH sk keys with SSHSIG first: no new Python dependency, touch by default, and namespace separation. This route requires the external `ssh-keygen` program: OpenSSH 8.2 or newer supports security-key keys, but the minimum supported version must be set after the SSHSIG introduction version is verified. Fail closed if `ssh-keygen` is missing, too old or unsupported on the platform; Windows support is best effort. An independent verifier must check the signed flags itself in addition to signature validity. Verify WebAuthn with python-fido2 second and platform authenticators last. None of these mechanisms is built into this design.

**Open items:** The lead schedules a hands-on test with the owner's physical key. Test with and without `no-touch-required`, inspect the flags, and establish whether SSHSIG works with sk keys. Verify the flags bit positions and exact signed-blob layout against the OpenSSH source and a hands-on test; verify hardware-origin attestation for enrollment. Verify the SSHSIG introduction version, enrollment, platform constraints and independent verifier deployment before choosing a mechanism. A device that signs without required touch does not satisfy Tier A.

```sh
ssh-keygen -t ed25519-sk -f K
ssh-keygen -Y sign -f K -n shit-approval msg
ssh-keygen -Y verify -f allowed -I id -n shit-approval -s msg.sig < msg
```

## Failures and recovery

Fail closed if the key is absent, verification is unavailable or ambiguous, a trusted clock is unavailable or wrong, or the record cannot be committed and verified. A timeout never approves. Detect time rollback against trusted persisted time and refuse; a local timestamp cannot detect every clock manipulation or whole-store rollback, so a trusted time or external checkpoint is needed for stronger assurance. Never silently fall back from A to B, including on timeout or lost key. A lost key requires revoking the old enrollment through the trusted administration boundary, then enrolling a replacement or deliberately choosing Tier B and completing the full dated acknowledgement again. Until recovery completes, protected actions refuse. The operator guide must document bootstrap, recovery and loss of the administration boundary before release.

## Hostile cases: tests to write

| Test | Required assertion |
|---|---|
| `test_planted_approval_text_is_not_authority` | Task-file instructions or approval text cannot approve or select a tier. |
| `test_forged_acknowledgement_file_refused` | A forged standalone file or chain mismatch cannot enable no-key mode. |
| `test_signature_without_user_presence_refused` | A signature using a key created with `no-touch-required` and lacking user presence is refused. |
| `test_replayed_signature_refused` | A consumed nonce and signature cannot authorize another execution, including after restart. |
| `test_swapped_request_digest_refused` | Changing the request after approval prevents execution. |
| `test_expired_challenge_refused` | An expired challenge never authorizes execution. |
| `test_tier_downgrade_requires_authorized_acknowledgement` | Failure or worker-supplied configuration cannot silently change A to B. |
| `test_clock_rollback_refused` | A clock earlier than the trusted recorded floor refuses approval. |

Also test missing key, unavailable verifier, timeout, failed record writes, acknowledgement expiry and revocation, concurrent nonce consumption, changed worker identity, and recovery. Tests must demonstrate that no protected side effect occurs after refusal. A separate test must show the limits of a same-user-writable store; do not claim the hash chain prevents complete rewriting.

## Staged build issues

Each row is a separate issue and board card, to be filed before its work begins. Sizes are estimates. No issue numbers are assigned here. Stage 1 records policy and acknowledgement only: it must not claim a key gate exists or enable protected actions on the strength of an unauthenticated prompt. Stage 2 depends on a reviewed independent verifier and administration boundary; if they cannot be delivered, stop rather than simulate them.

| Stage | Size | Acceptance |
|---|---:|---|
| 1. Acknowledgement and tier recording, no key support | M | Setup recommends a key, records the exact dated risk acceptance and chain entry atomically, displays tier and date, expires and revokes it, and refuses forged or invalid state. Clearly label Tier A unavailable and Tier B weaker; no enforcement claim. |
| 2. Verifier and challenge flow | L | First verify OpenSSH sk keys with SSHSIG by hand, including the open items above; enrollment and independent verifier reviewed; `test_signature_without_user_presence_refused` passes using a key created with `no-touch-required`; touch, exact request and worker binding, nonce consumption, expiry, failure and recovery tests pass end to end. |
| 3. Gate wiring for each action class | L | Configure each class, threshold and resources; every supported execution path enforces its assigned tier, refuses bypass and records the result; tests cover all classes and side effects. Unsupported direct paths are documented. **Built (issue #222):** `shit/gate_policy.py` and `shit/gate_enforce.py`, tests in `tests/test_gate_enforce.py`. See Stage 3 wiring below. |
| 4. Documentation and operator guide | M | Document setup, independent boundary, limitations, status, expiry, revocation, lost-key and administration recovery; exercise the documented flows and verify output. |

Reuse candidates include `shit/config.py` for validated configuration, `shit/store.py` and `shit/log.py` for transactions and chain primitives, `shit/store_check.py` and `shit/check.py` for verification, `shit/cli.py` for command routing, and `shit/pace_guard.py` and `shit/routing.py` for existing advisory and model-routing integration points. Their present behavior does not constitute this gate; schema migration, trust separation and enforcement need new work.

## Portability

This is a feature of the portable edition. Keep policy, key mechanism, thresholds, action resources and integration configurable; no installation-specific details belong in this design or its implementation.

The experimental approval verifier requires user verification by default; callers must explicitly set `require_uv=False` to allow user-present-only signatures. This does not establish an authorization boundary.

The experimental external verifier uses Linux sealed descriptors for signature handoff, including capability probes; it fails closed if memfd sealing or `/proc/self/fd` is unavailable.

## Stage 3 wiring (issue 222)

Policy is a TOML file parsed by `gate_policy.parse_policy`; each class is optional and takes `tier = "A"` (default) or `"B"`:

```toml
schema_version = 1
policy_id = "example-policy"
[spend]        # threshold and unit are required; no threshold never means unlimited
threshold = 100
unit = "units"
[models]       # expensive model or tier names
expensive = ["example-model"]
[guard]        # relative guard files; a trailing slash protects a directory
paths = ["example/guard.yaml", "rules/"]
[secrets]
scopes = ["example-scope"]
[live_assets]
resources = ["example-asset"]
```

`gate_enforce.Gate.run(action_class, payload, approval=...)` is the execution boundary. The caller supplies no classification fields. A registered adapter per class (`parse(payload) -> operation`, `apply(operation, target)`) parses the payload once; the gate freezes the operation (exact JSON types, bounded depth, `MappingProxyType` and tuples). That one frozen operation is classified, bound into the approval digest and passed to `apply`. `apply` never receives the raw payload, so a payload read two ways cannot be classified one way and executed another; the raw bytes only feed the digest. The gate itself refuses a payload larger than `MAX_PAYLOAD` before the adapter sees it, and refuses a payload that starts with a byte order mark, contains a NUL byte (so UTF-16 and UTF-32 text) or is not valid UTF-8, so every reader sees the same characters. It also refuses any payload that starts with `{` or `[` unless it is strict JSON (duplicate keys, NaN and Infinity rejected by `parse_json_strict`), whatever the adapter does; a non-JSON payload format must not start with those characters. Adapters should still parse JSON with `parse_json_strict`. Real tool adapters are separate work (SHIT#334). The gate classifies the request, requires the class tier, records the decision, and only then calls `apply`.

- A class the policy does not configure, an unknown class, an ambiguous or malformed request, or a spend in another unit is refused. A refusal raises before `execute` runs, so it has no side effect, and the refusal is recorded best effort.
- Tier A runs `gate_verify.verify_approval` against a challenge whose digest covers the class, the classification fields and the exact payload bytes; the worker and policy id must match, and the nonce is consumed so a replay is refused.
- Tier B requires an active no-key acknowledgement (probe supplied by the caller, for example `approval.current_tier`). Tier A never falls back to Tier B.
- A decision record (`allow`, `refuse`, `executed`, `failed`) must be written before execution; if it cannot be written, nothing runs. `FileRecorder` appends a hash-chained file and refuses a symlink or a broken chain.
- The worker identity is a constructor argument set by the launcher or configuration. No request field, payload text or tool hook payload can supply a role or an approval. A vendor hook only forwards to `Gate.run`.
- The policy file path is a required constructor argument and is always a guard path, so a change to the policy needs the guard class tier.
- Guard paths are matched by filesystem identity (`st_dev`, `st_ino`), not spelling (`shit/gate_paths.py`). The path is walked component by component without following symlinks; any symlink on a guard path is refused, and so is a missing parent or a path that cannot be resolved. A request is gated when it is, lies inside, or is a parent of a protected path, so hard links, directory aliases and (on a case-insensitive filesystem) case or Unicode aliases of an existing path are caught by identity. A name that does not exist yet is compared by the identity of its nearest existing ancestor plus the missing names, Unicode-normalized and case-folded (this over-gates on case-sensitive filesystems, the safe direction). The identity comparison for existing aliases on a real case-insensitive filesystem was simulated in tests, not run on one.
- The target is pinned: the parent directory stays open (`target.dir_fd`, with `target.name`) from classification to execution, the approval digest binds `target.relative`, and the gate re-walks the path right before `apply` and refuses with `target-changed` if any identity differs. For an existing target the last component is also opened during classification (`target.fd`, read-only, no symlink, regular file or directory only, identity checked against the walk). Adapters act through `target.fd`, through `target.reopen(flags)` (opens by name relative to the pinned directory with only an access mode, optionally plus `O_APPEND`, so the open itself changes nothing, then refuses if the inode is no longer the pinned one) followed by `target.truncate(fd)` when truncation is needed (`O_TRUNC` is refused) or, for a missing target, `target.create()` (`O_CREAT|O_EXCL` in the pinned directory). Acting through the path name again reopens the race. FIFOs, sockets and devices are refused as final targets. The root is opened without following a symlink, its identity is pinned when the Gate is built, and every run refuses (`bad-request`) if the root changed. The handle is closed when `run` returns. A hard link created to a protected inode after classification is outside this protection.
- `Policy` is deeply immutable (read-only mappings, frozen sets, no attribute assignment), so the digest recorded with each decision always describes the policy that was enforced.
- If the action ran but its outcome entry cannot be written, `run` raises `ExecutedUnrecorded` (carrying `.result`, and the original error as the cause when the action failed) instead of returning as if recorded.
- `FileRecorder` counts the pending entry against its size limit. When the file would exceed it, the file is renamed to `<path>.<n>` and a new file starts whose first entry carries the previous file's last hash, so the chain continues. Archives are never deleted by the gate; the operator prunes them. An entry larger than the limit is refused with `record too large`. If a crash leaves archives and no active entries, the next entry continues from the newest archive's last hash after verifying that archive; a corrupt newest archive refuses instead of restarting the chain. The recorder takes an absolute path, opens its directory once with no symlink on the way and does every open, rename, listing and fsync relative to that descriptor; each append also refuses if the path no longer names that directory. The lock is taken with a bounded wait (`lock_timeout`, default 5 seconds); on timeout the write fails and the gate refuses with `record-failed`. Recorder lines are parsed with duplicate keys rejected. Before every append the newest archive is verified and the active file's first entry must continue its last hash, otherwise the append is refused. A newly created active file has its directory entry fsynced before the recorder returns, so an allow entry is durable before execution.

Unsupported direct paths: a process with the same user rights can still call a vendor API, write a file or run a command without going through `Gate.run`; the gate covers only actions routed through it. A hash-chained record in a same-user-writable location does not stop a rewrite. Per-tool adapters, a CLI entry point and Tier A verification through `tools/verify_ssh_approval.py` as the `verify_signature` backend are separate wiring.
