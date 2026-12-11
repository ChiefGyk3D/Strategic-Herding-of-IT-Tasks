# Hardware-key gate: stage 2 build plan

This is a proposed build, not an implemented gate. Stage 2 cannot be accepted until the physical-key experiment, enrollment and independent verifier are reviewed. Refuse protected actions until the independent administration and execution boundaries exist; a same-user store or helper is not that boundary.

## Decisions made by the lead

The verifier belongs in `tools/verify_ssh_approval.py`; package code is pure data only. Challenge v1 uses canonical UTF-8 JSON with sorted keys, no whitespace, duplicate keys or floats, a fixed field set with `v: 1`, integer UTC seconds and a 32-character lowercase hexadecimal nonce. The local clock is injectable; skew defaults to 30 seconds (range 0–120), lifetime to 300 seconds (range 30–3600). Expiry plus skew is a hard limit. Per enrolled key, the first signature counter is accepted and later counters must strictly increase; regressions are recorded and refused. The namespace is `shit-approval`. Do not gate on an OpenSSH version or use `ssh -V` as a gate. Before verification, the future helper must test the exact `ssh-keygen` executable with a bundled known-good ordinary ed25519 SSHSIG and a one-bit-flipped signature, requiring acceptance and refusal respectively. Missing or failing capability returns `ssh-keygen-capability`. Any `ssh -V` output is informational only. Verification of sk-ssh-ed25519 and sk-ecdsa signatures remains on the owner physical-key checklist. Unspecified non-security behavior fails closed.

The external verifier checks a bundled software-key fixture and its one-bit mutation with the same executable and sealed descriptor handoff as the requested signature. It uses `ssh-keygen -Y check-novalidate -n NAMESPACE -s SIGFILE`, supplying the message on standard input, and compares the embedded public key with the enrolled key. It is not ready for authorization: independent boundary review, physical-key checks and the hands-on script remain outstanding. Needs the owner's key for the hands-on step.

The preliminary challenge encoder and parser in `shit/gate_challenge.py` only handle data; nonce consumption, recovery and verification are not implemented.

The pure parser in `shit/gate_signature.py` accepts LF armor only, refuses unknown flag bits and requires user presence, including for no-touch-required signatures. It reports user verification separately. It does not verify signatures, enrollment, counters, device behavior or authorization. A key's no-touch enrollment option is not represented in its public key blob; enrollment must refuse that policy separately. Wire layout and hardware behavior remain subject to the physical-key experiment and review.

## Acceptance tests

The design names these tests; stage 2 needs the applicable ones and the side-effect assertions:

- `test_planted_approval_text_is_not_authority`: task instructions or approval text cannot approve or select a tier.
- `test_forged_acknowledgement_file_refused`: a standalone forgery or chain mismatch cannot enable no-key mode.
- `test_signature_without_user_presence_refused`: a no-touch-required key's signature lacking presence is refused, with a real device for acceptance.
- `test_replayed_signature_refused`: a consumed nonce and signature cannot authorize again, even after restart.
- `test_swapped_request_digest_refused`: changing request bytes after approval prevents execution.
- `test_expired_challenge_refused`: expiry prevents execution.
- `test_tier_downgrade_requires_authorized_acknowledgement`: failure or worker configuration cannot silently downgrade A to B.
- `test_clock_rollback_refused`: a clock earlier than the trusted recorded floor refuses approval.

Also exercise touch, exact request and worker binding, concurrent nonce consumption, missing key, unavailable verifier, timeout, failed writes, acknowledgement expiry and revocation, and recovery. Every refusal must prevent the protected side effect. Show separately that a same-user writer can rewrite the entire local chain.

## Formats and unresolved specification

The design says: “SSHSIG requires a non-empty namespace to prevent cross-protocol reuse.” Its example uses `shit-approval`; the exact mandated namespace is **design silent**. The design says: “the signed blob carries a flags byte including user presence and a counter; the page does not state the bit position.” It also says: “Verify the flags bit positions and exact signed-blob layout against the OpenSSH source and a hands-on test”. The proposed UP `0x01` and UV `0x04` bit positions are **design silent** and must be checked against the protocol and device before acceptance. The counter's encoding and policy are **design silent**.

For key types, the design says: “only security-key (`-sk`) key types are eligible”; exact wire names `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` are **design silent**, requiring protocol verification. The SSHSIG envelope's exact field ordering and lengths are **design silent**; verify against the protocol before implementing bounded, exact-consumption parsing. Reject unsupported key and signature algorithms, malformed lengths, trailing data, mismatched embedded and enrolled keys, and wrong namespace.

The design requires “a canonical, versioned challenge containing the action class, digest of the exact request bytes, cryptographically random nonce, issuance and expiry times, requesting worker identity and policy/key identity” and says “Define canonical encoding and digest algorithm in the implementation issue.” Exact canonical challenge text is **design silent**. Proposed v1: UTF-8 ASCII JSON, sorted keys, no whitespace, no duplicate or extra fields, with `version`, `action`, `request_sha256`, `nonce`, `issued_at`, `expires_at`, `worker`, `policy_id`, and `key_id`; timestamps are UTC integer seconds, digest and 32-byte nonce lowercase hex. Restrict identifiers to a bounded safe alphabet. Sign those exact bytes; reject alternate encodings. Review this proposal and set bounded lifetime and clock skew before use.

## Boundary and proposed interfaces

The design requires an external `ssh-keygen` and an independent verifier that checks flags itself. H-29d and H-29f forbid process launching anywhere under `shit/`; put the verifier in `tools/`, invoked by a trusted operator-controlled executor, not by the package. Use an argv array, no shell, bounded inputs, deadline and output, discard tool output, and fail closed on missing, unsupported, timed-out or nonzero verification. `ssh-keygen -Y verify` with a trusted enrolled allowed-signers file and fixed namespace is preferred; `check-novalidate` does not establish enrollment, so requires a separate exact key match. Independently parse the same immutable envelope and require UP and policy-required UV; verification exit status alone is insufficient. Ensure the bytes checked by both paths are identical, with protected file descriptors or private immutable copies; no race or worker-controlled success response may grant authority. Review deployment and ownership before wiring any execution.

Pure Python Ed25519 and P-256 verification would require hundreds to thousands of lines including strict point, scalar and encoding validation, substantial cryptographic review and maintenance; this rough estimate is unmeasured. It contradicts the design's chosen external OpenSSH route and is not recommended.

Proposed files and signatures, subject to boundary review:

- `shit/gate_challenge.py`: `canonical_challenge(action: str, request: bytes, nonce: bytes, issued_at: int, expires_at: int, worker: str, policy_id: str, key_id: str) -> bytes`.
- `shit/gate_store.py`: `issue(conn, challenge: bytes, now: int) -> None`, `consume(conn, challenge: bytes, now: int) -> None`, and `recover(conn, now: int) -> None`; caller must operate inside the trusted boundary. Recompute request digest immediately before execution; consumption commits before effect, and uncertain execution is never automatically repeated.
- `tools/verify_ssh_approval.py`: `parse_signature(blob: bytes) -> ParsedSignature` and `verify_approval(challenge: bytes, signature: bytes, enrolled_key: bytes, namespace: str, require_uv: bool) -> VerificationResult`. The tool owns both verification and the atomic consume/execution boundary; an untrusted caller cannot forge its result.
- Fixed literal reasons raised by the helper and package verifier, store and signature parser are listed below. Other store results can propagate from the store. Never echo keys, signatures, requests, paths, subprocess output or exception text. Map malformed input to existing exit 3, tool unavailable to 11, and ambiguous verification/store failure to 8; document the final CLI contract.

<!-- gate-reasons -->
`bad-input-file`, `ssh-keygen-capability`, `no-sealed-input`, `ssh-keygen-timeout`, `ssh-keygen-failed`, `inspection failed`, `user-verification-required`, `invalid challenge`, `worker-mismatch`, `policy-mismatch`, `key-mismatch`, `challenge mismatch`, `namespace mismatch`, `key mismatch`, `no-signature-backend`, `signature invalid`, `bad-challenge`, `not-yet-valid`, `invalid signature`, `unsupported key`, `presence required`.
<!-- /gate-reasons -->

Add `approval_challenges` in the existing SQLite store: unique nonce digest, challenge digest, issued/expiry timestamps, key/policy/worker identities and state; add a trusted clock-floor record. Persist no request, signature or key bytes. Unique constraints and an immediate transaction atomically validate state, expiry and clock floor, then mark consumed before any effect. A crash after consumption requires explicit recovery, never replay; failed or uncertain commits fail closed. The trusted boundary must protect the store and floor from the worker; a local floor cannot detect whole-store rollback. Bound record count, expiry retention and lock waits, and do not delete consumed nonce evidence while replay remains possible.

Propose `migrate_v2_to_v3` in `shit/store_migrate.py`, with backup, v2 pinned fingerprint precheck, transactional DDL, integrity, foreign-key, snapshot and chain checks, rollback and post-commit verification matching existing conventions. Preserve v2 fingerprint as `PINNED_FINGERPRINT_V2`, pin the reviewed v3 fingerprint and update `FingerprintTests.test_the_pinned_fingerprint_equals_what_the_ddl_generates`, migration and refusal tests. Review how older versions migrate through v2 and how backups recover interrupted migrations.

Recovery bookkeeping uses schema v4: a consumed challenge may be reissued once only when execution has not been recorded. Reissue and its record commit together; the old challenge remains consumed. Reissue returns canonical challenge bytes and a new nonce, preserving the original worker, policy, key, action and request digest; the new bytes determine the stored challenge digest. An uncertain external effect still requires human assessment before reissue.

## Offline tests and revert proofs

Build parser fixtures offline with `struct`: lengths, envelope, key and signature fields, flags and counter. These synthetic blobs prove bounded parsing and flag policy only, never cryptographic validity or authentic hardware. An ordinary throwaway software Ed25519 key can produce a real SSHSIG with `ssh-keygen -Y sign`; combining its bytes with a hand-built sk envelope exercises parsing and rejection, not a valid sk signature or touch. A software-key SSHSIG also tests cryptographic verification and rejection of non-sk enrollment separately. `ssh-keygen -t ed25519-sk` cannot make a real sk signature without a device.

Test truncation at each field, oversized lengths, trailing bytes, flags 0, UP, UV only, UP+UV and unknown bits, wrong namespace and key type, tampered challenge, swapped request, replay across restart and concurrent consumers, expiry boundaries, future issuance, skew and clock rollback, unavailable verifier, timeout, bad signature, failed or ambiguous commit and crash recovery. Assert no effect after any refusal. Verify exact signature binding and independent boundary with integration tests; fixtures alone cannot establish either device behavior or the trust boundary.

For each guard, write a failing test first, implement, then temporarily remove that guard and demonstrate its test fails before restoring it: at least presence, required UV, namespace, enrolled key, request and worker binding, nonce uniqueness, expiry, clock floor, durable consumption and failure-before-effect. Record commands and outcomes; do not weaken existing tests.

## NEEDS THE OWNER'S PHYSICAL KEY

Run only after independent review approves the diagnostic `inspect` interface. From the repository root, `sh tools/approval-hands-on.sh` creates two throwaway keys, signs a fixed non-secret message with each, inspects both signatures and removes the temporary directory. It requires a compatible physical key and possibly touch or PIN. A notice states that output is not physical-key evidence unless the key type starts with `sk-`. The final line reports only the key type, whether the signature indicates touch, flags byte, counter presence and verification result. The script refuses root. The script requires its own file and directory to be protected from group and world writes, uses fixed system tools, and clears loader and Python injection variables. Tests substitute tools only in a temporary copy of the script. Do not paste keys, signatures or paths into an issue. This diagnostic is not an authorization boundary.

Stop on any failure; remove only these throwaway files securely according to the operator's local policy. Confirm whether the device actually produces absent UP with no-touch-required; if it still requires touch, a suitable key or configuration is needed for the acceptance test. Repeat for supported sk ECDSA if the device supports it, check UV when policy requires it, and independently confirm signed layout and flags against OpenSSH source. Test a genuine no-UP signature is rejected by the verifier and no effect occurs, and verify genuine touch, signing and restart/recovery end to end. Hardware-origin attestation, enrollment and the independent administration boundary require review.

## Risks and open questions

SSHSIG verification with sk keys remains unverified in the design; capability is tested directly rather than gated by version. Resolve exact protocol layout, namespace, canonical encoding, clock source/skew and counter policy before implementation. Device support for no-touch-required and UV varies. A malicious OS, worker-controlled verifier or mutable trust store can defeat the boundary; neither a touch nor a local hash chain proves informed consent. Establish trusted display, enrollment, immutable input handling, revocation, limits, cleanup and recovery before claiming enforcement. Failure of any prerequisite leaves Tier A unavailable; never silently downgrade.

The experimental helper checks the fixture and its one-bit mutation before each verification, using the same resolved executable and sealed descriptor handoff. It invokes `ssh-keygen -Y check-novalidate -n NAMESPACE -s SIGFILE` with the message on standard input, and matches the signature public-key blob to the enrolled blob. This is not an authorization boundary.

The verifier passes the exact canonical challenge bytes to the signature backend. The backend recomputes the SSHSIG signed input, so a signature over different text fails; the verifier also checks the expected action and request digest before consumption. The package has no default cryptographic backend and fails closed.

The structural checks also import each package module in a fresh interpreter;
the command entry point is excluded because importing it executes the CLI.

Before acceptance, the owner still needs to perform the physical-key checks
above. Four independent review rounds have run. The physical-key experiment has not
been completed by these tests.

The verification seam is `verify_signature(public_key_blob: bytes, namespace: str, message: bytes, signature_blob: bytes) -> bool`. The namespace is ASCII; the signature blob is the complete armored SSHSIG.

The experimental verifier selects only fixed system candidates and requires root ownership and no group or world write permission on the resolved executable and every ancestor, including sticky directories. It opens and hashes the executable and runs the capability checks and verification through its descriptor. Descriptor execution currently requires Linux `/proc/self/fd`; absence fails with `no-sealed-input`. The seam returns exactly `True` or `False`; operational failures raise a fixed-reason error. The separate `verify_signature_detailed` function returns the outcome and the executed descriptor’s real path, device, inode, owner, mode, and SHA-256 digest. Inspection uses the detailed function and prints the digest and inode. Audit callers must retain the detailed result; the verifier does not persist it. This does not establish an independent authorization boundary.

## Review-fix inventory

Rounds run: four independent review rounds. Round 1: four High and five Medium; round 2: one Medium; round 3: one High; round 4: three Low. The physical-key hands-on step has not been done.

| ID | Severity | Fix | Proving test |
| --- | --- | --- | --- |
| HWG-01 | High | Bind consumption to the digest of the exact issued challenge. | `ConsumeTests.test_presented_digest_must_match_issued_challenge` |
| HWG-02 | High | Bind worker, policy and key identity before backend or store access. | `VerifyTests.test_identity_binding_before_backend_and_store` |
| HWG-03 | High | Enforce a typed verifier seam with strict fakes and a real helper. | `VerifyTests.test_truthy_non_bool_backends_refused`, `VerifierTests.test_real_seam_fixture_and_flipped_signature` |
| HWG-04 | High | Require trusted root-owned executable paths and descriptor execution without caller-selected executables. | `ExecutableTrustTests.test_same_user_owner_refused`, `ExecutableTrustTests.test_execution_uses_open_descriptor_after_swap` |
| HWG-05 | Medium | Persist a clock floor and refuse rollback and not-yet-valid challenges. | `ConsumeTests.test_clock_floor_and_not_yet_valid`, `ConsumeTests.test_floor_persists_and_failed_consume_does_not_advance` |
| HWG-06 | Medium | Require user verification by default before backend or store access. | `VerifyTests.test_required_uv_refuses_before_backend_and_store` |
| HWG-07 | Medium | Enforce gate table constraints and verify gate state integrity. | `GateConstraintTests.test_invalid_rows_are_rejected`, `GateIntegrityTests.test_gate_corruption_is_reported` |
| HWG-08 | Medium | Verify a backup before migration and verify each migration step. | `CommandTests.test_v2_chain_and_backup_refusal`, `CommandTests.test_v2_chain_crash_between_steps_keeps_verified_v3` |
| HWG-09 | Medium | Pin the diagnostic environment and run the verifier by absolute path. | `HandsOnTests.test_poisoned_path_and_environment` |
| HWG-10 | Medium | Return a boolean at the verification seam | `VerifyTests.test_real_helper_accepts_and_consumes_once` |
| HWG-11 | High | Bind verifier input to sealed descriptors | `HandoffTests.test_sealed_signature_resists_swap`, `HandoffTests.test_real_child_reads_original_after_path_swap` |
| HWG-12 | Low | Remove diagnostic tool overrides | `HandsOnTests.test_real_script_has_no_tool_overrides` |
| HWG-13 | Low | Reject execution before challenge consumption | `ExecutionChronologyTests.test_verify_execution_before_consumption` |
| HWG-14 | Low | Assert explicit parser mutation outcomes | `SignatureTests.test_mutation_sweep_rejects_accept_all_parser` |

Owner physical-key work remains: genuine touch and no-UP rejection, UV where
required, supported key types, signed layout and flags, and end-to-end signing
and recovery. Enrollment, attestation and the independent boundary also need
review.

The store's gate integrity reads use literal SQL and remain subject to the
static read-only guard (`test_gate_verifier_accepts_only_literal_reads`).

Approval verification requires the expected worker and policy and matches the challenge key ID to the presented OpenSSH SHA256 fingerprint before invoking the signature backend or accessing the store.

Approval verification requires user verification by default. A caller may explicitly set `require_uv=False` to accept a user-present signature without user verification; required verification is checked before the backend and store.

The helper requires Linux memfd sealing and `/proc/self/fd`: each signature, including capability probes, is sealed and read back before its descriptor is passed to the verifier. Missing support fails closed with `no-sealed-input`; there is no pathname fallback.

Execution records refuse timestamps before consumption or earlier than the gate clock floor beyond the allowed skew. Store verification reports an execution recorded before its consumption with only a nonce prefix.

The inspection helper reads caller-selected inputs only from regular files without following final symlinks. It checks file size before reading and caps reads, including when a file grows during the read.

## Verification status (stage 2, issue 221)

Verified offline, without hardware (unit tests, no physical key):

- The parser refuses a signature whose user-present flag is missing, for both `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` envelopes (`test_signature_without_user_presence_refused`, `test_sk_ecdsa_flags_and_presence`). The fixtures are synthetic and prove parsing and flag policy only.
- Canonical challenge, one-use nonce consumption, expiry, clock floor, counters and crash recovery in the store.
- The store functions `issue_challenge`, `consume_challenge` and `mark_executed` accept an optional `clock` callable that is read after the write lock is taken, so the time that decides expiry is read under the lock (`LockedClockTests`). A caller-supplied `now` is used only when no `clock` is given.

NOT verified, needs the owner's physical key (hands-on checklist, unchanged):

1. A real `sk-ssh-ed25519` and `sk-ecdsa` signature through the verifier.
2. A genuine touch; whether a no-touch-required key really yields a signature with the user-present bit clear.
3. User verification (PIN) where policy requires it.
4. The exact flag bit positions and signed layout against the OpenSSH source and the device.
5. End-to-end signing, restart and recovery with the device.
