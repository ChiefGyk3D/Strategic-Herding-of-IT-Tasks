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
import time
from dataclasses import dataclass

from . import gate_paths, gate_policy, gate_preflight, gate_verify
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
        # This boundary accepts existing approvals only. It has no prompt handler.
        self.handoff = (
            gate_preflight.handoff("no-handler")
            if reason in ("approval-required", "no-key-not-acknowledged")
            else None
        )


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
            root_id = gate_paths.root_identity(root)
        except (gate_policy.PolicyError, gate_paths.PathError, TypeError):
            raise GateError("bad-config") from None
        if not adapters_ok or (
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
        self._policy_path, self._root = policy_path, os.fspath(root)
        self._root_id = root_id  # pinned at construction; every run re-checks it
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
                    root_id=self._root_id,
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
            # The recorder has released its lock and any target check has completed.
            if isinstance(self._record, FileRecorder):
                try:
                    self._record._check_directory()
                except OSError:
                    raise GateRefused("record-failed") from None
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
            current = gate_paths.walk(
                self._root, parts, pin=False, root_id=self._root_id
            )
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

    The record directory is opened once, component by component with no symlink on the way (an
    absolute path is required), and every open, rename, listing and fsync is relative to that
    descriptor. Each call also re-walks the path and refuses if it no longer names the pinned
    private verifier-owned directory outside Git checkouts. Checks sample identity before
    and after writing. A same-UID writer can still replace a name after the last check.
    Refuses a symlink, a non-regular file or a broken chain. When the pending entry
    would not fit, the full file is renamed to `<name>.<n>` and a new file starts whose first
    entry carries the previous file's last hash, so the chain continues across files. Archives
    are never deleted here; the operator prunes them. The anchor of an active file is trusted,
    not proven. Taking the lock is bounded by lock_timeout seconds; on timeout the write fails.
    """

    def __init__(self, path, max_bytes=MAX_RECORD_BYTES, lock_timeout=5.0):
        if (
            type(max_bytes) is not int
            or not 1 <= max_bytes <= MAX_RECORD_BYTES
            or type(lock_timeout) not in (int, float)
            or not 0 <= lock_timeout <= 60
        ):
            raise GateError("bad-config")
        try:
            full = os.fspath(path)
        except TypeError:
            raise GateError("bad-config") from None
        self._directory, _, self._name = full.rpartition("/")
        self._directory = self._directory or "/"
        if not full.startswith("/") or not self._name or self._name in (".", ".."):
            raise GateError("bad-config")
        self._max, self._timeout = max_bytes, float(lock_timeout)
        self._dir_fd = None
        try:
            self._dir_fd = gate_paths.open_directory(
                self._directory, outside_checkout=True
            )
            info = self._directory_info()
        except (gate_paths.PathError, OSError):
            self.close()
            raise GateError("bad-config") from None
        self._dir_id = (info.st_dev, info.st_ino)

    def close(self):
        fd, self._dir_fd = self._dir_fd, None
        if fd is not None:
            os.close(fd)

    def __del__(self):
        with contextlib.suppress(Exception):
            self.close()

    def _directory_info(self):
        info = os.fstat(self._dir_fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise OSError("unsafe record directory")
        return info

    def _check_directory(self, record_fd=None):
        """Re-walk the configured path and check the pinned directory and optional record."""
        if self._dir_fd is None:
            raise OSError("record directory closed")
        if record_fd is not None:
            written = os.fstat(record_fd)
            named = os.stat(self._name, dir_fd=self._dir_fd, follow_symlinks=False)
            if (
                written.st_nlink != 1
                or written.st_uid != os.geteuid()
                or not stat.S_ISREG(written.st_mode)
                or (named.st_dev, named.st_ino) != (written.st_dev, written.st_ino)
            ):
                raise OSError("record file changed")

        # Re-walk last, for identity comparison only. Never use this fresh
        # descriptor for record I/O, even if it names the same directory.
        try:
            fd = gate_paths.open_directory(self._directory, outside_checkout=True)
        except gate_paths.PathError:
            raise OSError("record directory changed") from None
        try:
            pinned = self._directory_info()
            current = os.fstat(fd)
            if (pinned.st_dev, pinned.st_ino) != self._dir_id or (
                current.st_dev,
                current.st_ino,
            ) != self._dir_id:
                raise OSError("record directory changed")
        finally:
            os.close(fd)

    def _open(self, name, *, new=False):
        flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if not new:
            try:
                return os.open(name, flags, dir_fd=self._dir_fd)
            except FileNotFoundError:
                pass
        return os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._dir_fd)

    def _lock(self):
        fd = os.open(
            self._name + ".lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=self._dir_fd,
        )
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise OSError("record lock timeout") from None
                time.sleep(0.01)
            except BaseException:
                os.close(fd)
                raise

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
        prefix = self._name + "."
        # Start a fresh listing after rotation, even on filesystems that cache
        # directory entries for the lifetime of an open directory description.
        listing = os.open(
            ".",
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=self._dir_fd,
        )
        try:
            entries = os.listdir(listing)
        finally:
            os.close(listing)
        return [
            int(entry[len(prefix) :])
            for entry in entries
            if entry.startswith(prefix) and entry[len(prefix) :].isdecimal()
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
            f"{self._name}.{max(numbers)}",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=self._dir_fd,
        )
        try:
            _, last, _ = self._chain(fd)
        finally:
            os.close(fd)
        if last is None:
            raise OSError("record archive empty")
        return last

    def _archive(self):
        number = max(self._numbers(), default=0) + 1
        if number > 10**9:
            raise OSError("too many record archives")
        target = f"{self._name}.{number}"
        try:
            os.stat(target, dir_fd=self._dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return target
        raise OSError("record archive exists")

    def __call__(self, entry):
        self._check_directory()
        lock = self._lock()
        try:
            fd = self._open(self._name)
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
                self._check_directory(fd)
                if size + len(out) > self._max:
                    os.close(fd)
                    fd = -1
                    os.rename(
                        self._name,
                        self._archive(),
                        src_dir_fd=self._dir_fd,
                        dst_dir_fd=self._dir_fd,
                    )
                    os.fsync(self._dir_fd)
                    fd = self._open(self._name, new=True)
                    self._check_directory(fd)
                    size = 0
                if os.write(fd, out) != len(out):
                    raise OSError("short write")
                os.fsync(fd)
                if size == 0:
                    # A new active file: make its directory entry durable before the caller acts.
                    os.fsync(self._dir_fd)
                self._check_directory(fd)
            finally:
                if fd >= 0:
                    os.close(fd)
        finally:
            os.close(lock)
