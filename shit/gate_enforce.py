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
import re
import stat
from dataclasses import dataclass

from . import gate_policy, gate_verify
from .log import GENESIS

MAX_PAYLOAD = 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
MAX_RECORD_LINE = 4096
_HASH = re.compile(r"[0-9a-f]{64}\Z")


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


def request_bytes(action_class, fields, payload, target=None):
    """Canonical bytes an approval binds: class, fields, resolved target and the exact payload."""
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
                "target": target,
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
        policy_path,
        root,
        adapters,
    ):
        try:
            gate_policy.normalize_path(policy_path)
            adapters_ok = (
                type(adapters) is dict
                and set(adapters) <= set(gate_policy.CLASSES)
                and all(
                    callable(getattr(item, "parse", None))
                    and callable(getattr(item, "apply", None))
                    for item in adapters.values()
                )
            )
            root_ok = os.path.isdir(os.fspath(root))
        except (gate_policy.PolicyError, TypeError):
            raise GateError("bad-config") from None
        if (
            not adapters_ok
            or not root_ok
            or (
                type(policy) is not gate_policy.Policy
                or type(worker) is not str
                or not gate_policy.IDENT.fullmatch(worker)
                or not all(
                    callable(item)
                    for item in (clock, recorder, verify_signature, no_key_active)
                )
            )
        ):
            raise GateError("bad-config")
        self._policy, self._worker, self._conn = policy, worker, conn
        self._clock, self._record = clock, recorder
        self._verify, self._no_key = verify_signature, no_key_active
        self._policy_path, self._root = policy_path, os.fspath(root)
        self._adapters = dict(adapters)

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

    def run(self, action_class, payload, *, approval=None):
        """Run the registered adapter for action_class on payload only if the policy allows it.

        The adapter parses the payload once; the classification fields, the digest an approval
        binds and the fields the executor receives all come from that one parse.
        """
        digest = "-"
        tier = None
        try:
            if type(action_class) is not str or type(payload) is not bytes:
                raise GateRefused("bad-request")
            adapter = self._adapters.get(action_class)
            if adapter is None:
                raise GateRefused("bad-request")
            fields = adapter.parse(payload)
            gated, tier, target = self._policy.classify(
                action_class, fields, root=self._root, policy_path=self._policy_path
            )
            body = request_bytes(action_class, fields, payload, target)
            digest = hashlib.sha256(body).hexdigest()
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
            result = adapter.apply(fields, payload, target)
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
    """Append decisions to a hash-chained file, rotating before it would exceed max_bytes.

    Refuses a symlink, a non-regular file or a broken chain. When the pending entry would not fit,
    the full file is renamed to `<path>.<n>` and a new file starts whose first entry carries the
    previous file's last hash, so the chain continues across files. Archives are never deleted
    here; the operator prunes them. The anchor of an active file is trusted, not proven.
    """

    def __init__(self, path, max_bytes=MAX_RECORD_BYTES):
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_RECORD_BYTES:
            raise GateError("bad-config")
        self._path, self._max = os.fspath(path), max_bytes

    def _open(self, path):
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | os.O_APPEND
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
            | os.O_NONBLOCK
        )
        return os.open(path, flags, 0o600)

    def _chain(self, fd):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > self._max:
            raise OSError("unsafe record file")
        raw = os.pread(fd, info.st_size, 0)
        if raw and not raw.endswith(b"\n"):
            raise OSError("record chain broken")
        prev = None
        for line in raw.splitlines():
            data = json.loads(line)
            stored = data.get("prev") if type(data) is dict else None
            if (
                type(stored) is not str
                or not _HASH.fullmatch(stored)
                or (prev is not None and stored != prev)
            ):
                raise OSError("record chain broken")
            prev = hashlib.sha256(line).hexdigest()
        return len(raw), prev

    def _archive(self):
        directory, name = os.path.split(self._path)
        numbers = [
            int(entry[len(name) + 1 :])
            for entry in os.listdir(directory or ".")
            if entry.startswith(name + ".") and entry[len(name) + 1 :].isdecimal()
        ]
        number = max(numbers, default=0) + 1
        if number > 10**9:
            raise OSError("too many record archives")
        target = f"{self._path}.{number}"
        if os.path.lexists(target):
            raise OSError("record archive exists")
        return target

    def __call__(self, entry):
        lock = os.open(
            self._path + ".lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            fd = self._open(self._path)
            try:
                size, last = self._chain(fd)
                out = (
                    json.dumps(
                        {**entry, "prev": last or GENESIS},
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False,
                    ).encode("ascii")
                    + b"\n"
                )
                if len(out) > min(self._max, MAX_RECORD_LINE):
                    raise OSError("record too large")
                if size + len(out) > self._max:
                    os.close(fd)
                    fd = -1
                    os.rename(self._path, self._archive())
                    dirfd = os.open(
                        os.path.dirname(self._path) or ".", os.O_RDONLY | os.O_DIRECTORY
                    )
                    try:
                        os.fsync(dirfd)
                    finally:
                        os.close(dirfd)
                    fd = self._open(self._path)
                    self._chain(fd)
                if os.write(fd, out) != len(out):
                    raise OSError("short write")
                os.fsync(fd)
            finally:
                if fd >= 0:
                    os.close(fd)
        finally:
            os.close(lock)
