"""Bind an approval challenge to a verified security-key signature."""

import base64
import hashlib
from dataclasses import dataclass

from . import gate_challenge, gate_signature, gate_store


class GateVerifyError(Exception):
    """A content-free approval refusal."""


@dataclass(frozen=True)
class VerifiedApproval:
    verified: bool
    key_fingerprint: str
    user_present: bool
    user_verified: bool
    action_class: str
    request_digest: str


def verify_approval(
    conn,
    *,
    challenge_bytes,
    signature_bytes,
    public_key_blob,
    expected_worker,
    expected_policy_id,
    expected_action_class,
    expected_request_digest,
    now,
    config,
    verify_signature=None,
    require_uv: bool = True,
):
    """Verify the signed challenge before atomically consuming its nonce."""
    if (
        any(
            type(value) is not bytes or not 1 <= len(value) <= limit
            for value, limit in (
                (challenge_bytes, gate_challenge.MAX_CHALLENGE_BYTES),
                (signature_bytes, gate_signature.MAX_SIGNATURE_BYTES),
                (public_key_blob, gate_signature.MAX_SIGNATURE_BYTES),
            )
        )
        or any(
            type(value) is not str
            for value in (
                expected_worker,
                expected_policy_id,
                expected_action_class,
                expected_request_digest,
            )
        )
        or type(now) is not int
        or type(require_uv) is not bool
        or type(config) is not dict
        or (verify_signature is not None and not callable(verify_signature))
    ):
        raise GateVerifyError("bad-input")
    try:
        signature = gate_signature.parse_signature(signature_bytes)
    except gate_signature.SignatureError as exc:
        raise GateVerifyError(str(exc)) from None
    if require_uv and not signature.user_verified:
        raise GateVerifyError("user-verification-required")
    try:
        challenge = gate_challenge.parse_challenge(challenge_bytes)
    except gate_challenge.ChallengeError:
        raise GateVerifyError("invalid challenge") from None
    if challenge["worker"] != expected_worker:
        raise GateVerifyError("worker-mismatch")
    if challenge["policy_id"] != expected_policy_id:
        raise GateVerifyError("policy-mismatch")
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(public_key_blob).digest()
    ).rstrip(b"=").decode("ascii")
    if challenge["key_id"] != fingerprint:
        raise GateVerifyError("key-mismatch")
    if (
        challenge["action"] != expected_action_class
        or challenge["request_sha256"] != expected_request_digest
    ):
        raise GateVerifyError("challenge mismatch")
    if signature.namespace != b"shit-approval":
        raise GateVerifyError("namespace mismatch")
    if public_key_blob != signature.public_key_blob:
        raise GateVerifyError("key mismatch")
    if verify_signature is None:
        raise GateVerifyError("no-signature-backend")
    try:
        # Seam: verify_signature(bytes, ASCII str, bytes, armored SSHSIG bytes) -> bool.
        valid = verify_signature(
            public_key_blob,
            signature.namespace.decode("ascii"),
            challenge_bytes,
            signature_bytes,
        )
    except Exception:  # noqa: BLE001 - backend errors must not expose sensitive data
        raise GateVerifyError("signature invalid") from None
    if valid is not True:
        raise GateVerifyError("signature invalid")
    try:
        result = gate_store.consume_challenge(
            conn,
            challenge["nonce"],
            fingerprint,
            signature.counter,
            now,
            config.get("skew", 0),
            challenge_digest=hashlib.sha256(challenge_bytes).hexdigest(),
            expected_action_class=expected_action_class,
            expected_request_digest=expected_request_digest,
        )
    except gate_store.GateStoreError as exc:
        raise GateVerifyError(str(exc)) from None
    return VerifiedApproval(
        True,
        fingerprint,
        bool(signature.flags & 1),
        signature.user_verified,
        result["action_class"],
        result["request_digest"],
    )
