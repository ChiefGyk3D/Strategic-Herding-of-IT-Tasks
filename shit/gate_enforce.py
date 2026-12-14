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

from . import gate_paths, gate_policy, gate_verify
from .gate_policy import FrozenMap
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


class ExecutedUnrecorded(GateError):
    """The action ran but its outcome could not be recorded. `result` holds what it returned."""

    def __init__(self, result=None):
        super().__init__("executed-unrecorded")
        self.result = result


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def parse_json_strict(payload):
    """Parse JSON bytes, rejecting duplicate keys, NaN and Infinity. For adapters and the recorder."""

    def constant(_):
        raise ValueError("invalid constant")

    try:
        return json.loads(
            payload, object_pairs_hook=_no_duplicates, parse_constant=constant
        )
    except (ValueError, RecursionError, UnicodeError):
        raise GateError("bad-json") from None


_BOMS = (
    bytes.fromhex("efbbbf"),  # UTF-8
    bytes.fromhex("fffe"),  # UTF-16 LE, and the start of UTF-32 LE
    bytes.fromhex("feff"),  # UTF-16 BE
)
_NUL = bytes(1)


def _check_payload(payload):
    """Refuse encodings json.loads(bytes) would decode behind our back, then require strict JSON.

    A BOM, a NUL byte (UTF-16 and UTF-32 text) or invalid UTF-8 is refused outright, so the
    bytes the sniff sees are the characters any JSON reader will see. A payload that then looks
    like JSON (starts with an object or array) must be strict JSON.
    """
    if payload.startswith(_BOMS) or _NUL in payload:
        raise GateRefused("bad-request")
    try:
        payload.decode("utf-8")
    except UnicodeDecodeError:
        raise GateRefused("bad-request") from None
    if payload.lstrip()[:1] in (b"{", b"["):
        parse_json_strict(payload)


def _freeze(value, depth=0):
    """Deep-copy parsed data into immutable values; exact types only, bounded depth."""
    if depth > 8:
        raise GateError("bad-request")
    kind = type(value)
    if kind in (str, int, bool) or value is None:
        return value
    if kind in (list, tuple):
        return tuple(_freeze(item, depth + 1) for item in value)
    if kind in (dict, FrozenMap):
        if any(type(key) is not str for key in value):
            raise GateError("bad-request")
        return FrozenMap.of(
            {key: _freeze(item, depth + 1) for key, item in value.items()}
        )
    raise GateError("bad-request")


def _plain(value):
    if type(value) is FrozenMap:
        return {key: _plain(item) for key, item in value.items()}
    if type(value) is tuple:
        return [_plain(item) for item in value]
    return value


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
        or type(fields) not in (dict, FrozenMap)
    ):
        raise GateError("bad-request")
    try:
        return json.dumps(
            {
                "class": action_class,
                "fields": _plain(fields),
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
            root_ok = stat.S_ISDIR(os.stat(os.fspath(root)).st_mode)
        except (gate_policy.PolicyError, TypeError, OSError):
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

        The adapter parses the payload once into an operation; the gate freezes it. The
        classification, the digest an approval binds and what the executor receives all come from
        that one frozen operation. The executor never sees the raw payload. A guard-change target
        is pinned (parent directory held open, identities recorded) and revalidated right before
        execution; the executor must act through the pinned handle.
        """
        digest, tier, target = "-", None, None
        try:
            try:
                if (
                    type(action_class) is not str
                    or type(payload) is not bytes
                    or len(payload) > MAX_PAYLOAD
                ):
                    raise GateRefused("bad-request")
                _check_payload(payload)
                adapter = self._adapters.get(action_class)
                if adapter is None:
                    raise GateRefused("bad-request")
                operation = _freeze(adapter.parse(payload))
                gated, tier, target = self._policy.classify(
                    action_class,
                    operation,
                    root=self._root,
                    policy_path=self._policy_path,
                )
                relative = None if target is None else target.relative
                body = request_bytes(action_class, operation, payload, relative)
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
            if target is not None:
                self._revalidate(target, action_class, tier, digest)
            try:
                result = adapter.apply(operation, target)
            except BaseException as exc:
                self._after("failed", action_class, tier, digest, None, exc)
                raise
            self._after("executed", action_class, tier, digest, result, None)
            return result
        finally:
            if target is not None:
                target.close()

    def _revalidate(self, target, action_class, tier, digest):
        """Refuse when the path no longer has the identities pinned at classification."""
        try:
            parts = gate_paths.parts_of(target.relative)
            current = gate_paths.walk(self._root, parts, pin=False)
        except Exception:  # noqa: BLE001
            self._refuse("target-changed", action_class, tier, digest)
        if not current.same_as(target):
            self._refuse("target-changed", action_class, tier, digest)

    def _after(self, decision, action_class, tier, digest, result, original):
        try:
            self._log(decision, action_class, tier, "-", digest)
        except Exception as exc:  # noqa: BLE001 - any recorder failure after execution is surfaced
            # The side effect happened; say so instead of returning as if all were recorded.
            raise ExecutedUnrecorded(result) from (original or exc)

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
        return self._verify(os.pread(fd, info.st_size, 0))

    def _verify(self, raw):
        if raw and not raw.endswith(b"\n"):
            raise OSError("record chain broken")
        prev = first = None
        for line in raw.splitlines():
            try:
                data = parse_json_strict(line)
            except GateError:
                raise OSError("record chain broken") from None
            stored = data.get("prev") if type(data) is dict else None
            if (
                type(stored) is not str
                or not _HASH.fullmatch(stored)
                or (prev is not None and stored != prev)
            ):
                raise OSError("record chain broken")
            first = stored if first is None else first
            prev = hashlib.sha256(line).hexdigest()
        return len(raw), prev, first

    def _numbers(self):
        directory, name = os.path.split(self._path)
        return [
            int(entry[len(name) + 1 :])
            for entry in os.listdir(directory or ".")
            if entry.startswith(name + ".") and entry[len(name) + 1 :].isdecimal()
        ]

    def _anchor(self):
        """Last hash of the newest archive: where a new, empty active file must continue the chain.

        A crash between the rename and the creation of the new file leaves archives and no
        active entries; GENESIS is only right when there is no archive at all.
        """
        numbers = self._numbers()
        if not numbers:
            return None
        fd = os.open(
            f"{self._path}.{max(numbers)}",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
        )
        try:
            _, last, _ = self._chain(fd)
        finally:
            os.close(fd)
        if last is None:
            raise OSError("record archive empty")
        return last

    def _sync_directory(self):
        dirfd = os.open(
            os.path.dirname(self._path) or ".", os.O_RDONLY | os.O_DIRECTORY
        )
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)

    def _archive(self):
        number = max(self._numbers(), default=0) + 1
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
                size, last, first = self._chain(fd)
                # Verify the newest archive on every append, and that the active file continues it.
                anchor = self._anchor()
                if last is None:
                    last = anchor
                elif anchor is not None and first != anchor:
                    raise OSError("record chain broken")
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
                    self._sync_directory()
                    fd = self._open(self._path)
                    self._chain(fd)
                    size = 0
                if os.write(fd, out) != len(out):
                    raise OSError("short write")
                os.fsync(fd)
                if size == 0:
                    # A new active file: make its directory entry durable before the caller acts.
                    self._sync_directory()
            finally:
                if fd >= 0:
                    os.close(fd)
        finally:
            os.close(lock)
