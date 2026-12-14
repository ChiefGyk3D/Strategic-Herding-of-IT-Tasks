"""Execution boundary for the approval gate: classify, require the tier, record, then run.

This is the only route that runs a protected action. A refusal raises before the executor is
called, so it has no side effect. The worker identity comes from the launcher or configuration
passed to Gate, never from the request or any tool's hook payload. A vendor hook only forwards a
request to Gate.run.
"""

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import stat
from dataclasses import dataclass

from . import gate_policy, gate_verify
from .log import GENESIS

MAX_PAYLOAD = 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
MAX_RECORD_LINE = 4096


class GateError(Exception):
    """The gate was constructed or called with unusable input."""


class GateRefused(Exception):
    """A protected action was refused. The reason is a fixed, content-free code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Approval:
    """The signed material for one tier A action."""

    challenge_bytes: bytes
    signature_bytes: bytes
    public_key_blob: bytes


def request_bytes(action_class, fields, payload):
    """Canonical bytes an approval binds: class, classification fields and the exact payload."""
    if (
        type(payload) is not bytes
        or len(payload) > MAX_PAYLOAD
        or type(fields) is not dict
    ):
        raise GateError("bad-request")
    try:
        return json.dumps(
            {
                "class": action_class,
                "fields": fields,
                "payload": base64.b64encode(payload).decode("ascii"),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError):
        raise GateError("bad-request") from None


class Gate:
    def __init__(
        self,
        policy,
        *,
        worker,
        conn,
        clock,
        recorder,
        verify_signature,
        no_key_active,
        policy_path=None,
    ):
        if (
            type(policy) is not gate_policy.Policy
            or type(worker) is not str
            or not gate_policy.IDENT.fullmatch(worker)
            or not all(
                callable(item)
                for item in (clock, recorder, verify_signature, no_key_active)
            )
        ):
            raise GateError("bad-config")
        self._policy, self._worker, self._conn = policy, worker, conn
        self._clock, self._record = clock, recorder
        self._verify, self._no_key = verify_signature, no_key_active
        self._policy_path = policy_path

    def _log(self, decision, action_class, tier, reason, digest):
        entry = {
            "ts": self._clock(),
            "decision": decision,
            "class": action_class
            if type(action_class) is str and action_class in gate_policy.CLASSES
            else "unknown",
            "tier": tier or "none",
            "reason": reason,
            "worker": self._worker,
            "policy_sha256": self._policy.digest,
            "request_sha256": digest,
        }
        self._record(entry)

    def _refuse(self, reason, action_class, tier, digest):
        """Record the refusal best-effort and raise. A refusal never depends on the record write."""
        # The refusal stands whether or not it could be recorded.
        with contextlib.suppress(Exception):
            self._log("refuse", action_class, tier, reason, digest)
        raise GateRefused(reason) from None

    def run(self, action_class, fields, payload, execute, *, approval=None):
        """Run execute(payload) only if the policy allows it. Returns its result."""
        digest = "-"
        tier = None
        try:
            if not callable(execute):
                raise GateRefused("bad-request")
            body = request_bytes(action_class, fields, payload)
            digest = hashlib.sha256(body).hexdigest()
            gated, tier = self._policy.classify(
                action_class, fields, policy_path=self._policy_path
            )
        except gate_policy.PolicyError as exc:
            self._refuse(_code(exc), action_class, tier, digest)
        except GateRefused as exc:
            self._refuse(exc.reason, action_class, tier, digest)
        except Exception:  # noqa: BLE001 - anything unclassifiable is refused.
            self._refuse("bad-request", action_class, tier, digest)
        reason = "not-gated"
        if gated:
            reason = self._authorize(action_class, tier, approval, digest)
        try:
            self._log("allow", action_class, tier, reason, digest)
        except Exception:  # noqa: BLE001 - no record, no execution.
            raise GateRefused("record-failed") from None
        try:
            result = execute(payload)
        except BaseException:
            self._after("failed", action_class, tier, digest)
            raise
        self._after("executed", action_class, tier, digest)
        return result

    def _after(self, decision, action_class, tier, digest):
        # The side effect happened; the allow entry stands if this write fails.
        with contextlib.suppress(Exception):
            self._log(decision, action_class, tier, "-", digest)

    def _authorize(self, action_class, tier, approval, digest):
        if tier == "B":
            try:
                active = self._no_key()
            except Exception:  # noqa: BLE001
                active = False
            if active is not True:
                self._refuse("no-key-not-acknowledged", action_class, tier, digest)
            return "tier-b-acknowledged"
        if type(approval) is not Approval:
            self._refuse("approval-required", action_class, tier, digest)
        try:
            gate_verify.verify_approval(
                self._conn,
                challenge_bytes=approval.challenge_bytes,
                signature_bytes=approval.signature_bytes,
                public_key_blob=approval.public_key_blob,
                expected_worker=self._worker,
                expected_policy_id=self._policy.policy_id,
                expected_action_class=action_class,
                expected_request_digest=digest,
                now=self._clock(),
                config={},
                verify_signature=self._verify,
            )
        except Exception:  # noqa: BLE001 - every verification failure is the same refusal.
            self._refuse("approval-invalid", action_class, tier, digest)
        return "tier-a-verified"


def _code(exc):
    text = str(exc)
    return (
        text
        if text
        in {"unknown-class", "class-unconfigured", "unit-mismatch", "bad-request"}
        else "bad-request"
    )


class FileRecorder:
    """Append decisions to a hash-chained file; refuse a symlink, a non-regular file or a broken chain."""

    def __init__(self, path):
        self._path = os.fspath(path)

    def __call__(self, entry):
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | os.O_APPEND
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
            | os.O_NONBLOCK
        )
        fd = os.open(self._path, flags, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RECORD_BYTES:
                raise OSError("unsafe record file")
            raw = os.pread(fd, info.st_size, 0)
            prev = GENESIS
            for line in raw.splitlines():
                data = json.loads(line)
                if data.get("prev") != prev:
                    raise OSError("record chain broken")
                prev = hashlib.sha256(line).hexdigest()
            if raw and not raw.endswith(b"\n"):
                raise OSError("record chain broken")
            out = (
                json.dumps(
                    {**entry, "prev": prev},
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).encode("ascii")
                + b"\n"
            )
            if len(out) > MAX_RECORD_LINE:
                raise OSError("record too large")
            if os.write(fd, out) != len(out):
                raise OSError("short write")
            os.fsync(fd)
        finally:
            os.close(fd)
