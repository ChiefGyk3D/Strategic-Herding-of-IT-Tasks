"""Record and replay the no-key acknowledgement in a dedicated hash chain."""

import contextlib
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
import stat
import uuid
from dataclasses import dataclass

from .errors import ShitError
from .log import GENESIS, EventLog, chain_hash

ACK_TEXT = "I have no hardware key and accept these risks: a same-user process or an injected instruction can forge a typed approval; there is no proof of presence; approvals are not bound to a device; and the audit is weaker."
POLICY_VERSION = 1
MAX_BYTES = 1024 * 1024
MAX_LINE = 4096
MAX_ENTRIES = 200


class ApprovalError(Exception):
    """Approval storage or request was refused."""


@dataclass(frozen=True)
class TierResult:
    tier: str
    reason: str
    acknowledged_date: str | None
    expires_date: str | None
    problems: tuple


def _timestamp(value):
    if not isinstance(value, dt.datetime) or value.tzinfo is None:
        raise ApprovalError("invalid clock")
    return value.astimezone(dt.UTC)


@contextlib.contextmanager
def _directory(directory, identity=None, hook=None):
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or (identity is not None and
                    (info.st_dev, info.st_ino) != identity)):
                raise ApprovalError("unsafe directory")
            if hook:
                hook()
            named = os.stat(directory, follow_symlinks=False)
            if not stat.S_ISDIR(named.st_mode) or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
                raise ApprovalError("unsafe directory")
            yield fd
        finally:
            os.close(fd)
    except OSError as exc:
        raise ApprovalError("storage error") from exc


def _open_file(directory, name, flags, mode=0o600):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, mode, dir_fd=directory)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ApprovalError("unsafe file")
    return fd


def _read(directory):
    result = []
    for name in ("approval.log", "approval.chain"):
        try:
            fd = _open_file(directory, name, os.O_RDONLY)
        except FileNotFoundError:
            result.append(b"")
            continue
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            return directory, None, None, ["oversized log"]
        result.append(data)
    return directory, *result, []


def _load(line):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def constant(value):
        raise ValueError("invalid constant")

    return json.loads(line, object_pairs_hook=pairs, parse_constant=constant)


def _replay(directory, now):
    directory, raw, chain, problems = _read(directory)
    if problems:
        return directory, [], [], problems
    if any(len(part) + 1 > MAX_LINE for part in raw.splitlines()):
        return directory, [], [], ["oversized line or entry count"]
    # Only the final interrupted append can be discarded; verify the entire prefix.
    lines = raw[:raw.rfind(b"\n") + 1].splitlines()
    hashes = chain[:chain.rfind(b"\n") + 1].splitlines()
    if len(lines) == len(hashes) + 1:
        lines.pop()
    elif len(lines) != len(hashes) or (chain and not chain.endswith(b"\n") and len(lines) != len(hashes) + 1):
        return directory, [], [], ["chain length mismatch"]
    if len(lines) > MAX_ENTRIES or any(len(line) + 1 > MAX_LINE for line in lines):
        return directory, [], [], ["oversized line or entry count"]
    if len(lines) != len(hashes):
        return directory, [], [], ["chain length mismatch"]
    try:
        verified = EventLog.verify_lines(lines, hashes, load=_load, lifecycle=lambda events: None)
    except (ShitError, ValueError, TypeError, KeyError, UnicodeError, AttributeError):
        return directory, [], [], ["chain mismatch or duplicate id or invalid entry"]
    entries, seen, last, active_until = [], set(), None, None
    for entry in verified:
        try:
            if not isinstance(entry, dict):
                raise TypeError
            stamp = _timestamp(dt.datetime.fromisoformat(entry["ts"]))
            ident = entry["id"]
            if not isinstance(ident, str) or not ident or any(ord(c) < 32 or ord(c) == 127 for c in ident):
                raise ValueError
            if ident in seen:
                return directory, [], [], ["duplicate id"]
            if last is not None and stamp < last:
                return directory, [], [], ["timestamp backwards"]
            if stamp > now + dt.timedelta(minutes=5):
                return directory, [], [], ["future timestamp"]
            if entry.get("schema") != 1 or entry.get("policy_version") != POLICY_VERSION:
                return directory, [], [], ["wrong policy version or schema"]
            kind = entry["kind"]
            if kind == "acknowledge-no-key":
                if set(entry) != {"schema", "id", "ts", "kind", "policy_version", "text", "text_sha256", "expires_ts"}:
                    raise ValueError
                text = entry["text"]
                if text != ACK_TEXT or entry["text_sha256"] != hashlib.sha256(text.encode("utf-8")).hexdigest():
                    return directory, [], [], ["wrong text digest or text"]
                expiry = _timestamp(dt.datetime.fromisoformat(entry["expires_ts"]))
                if expiry <= stamp or expiry > stamp + dt.timedelta(days=365):
                    raise ValueError
                active_until = expiry
            elif kind == "revoke-no-key":
                if set(entry) != {"schema", "id", "ts", "kind", "policy_version"}:
                    raise ValueError
                if active_until is None or stamp >= active_until:
                    return directory, [], [], ["transition"]
                active_until = None
            elif kind != "revoke-no-key":
                return directory, [], [], ["unknown kind"]
            seen.add(ident)
            last = stamp
            entries.append(entry)
        except (ValueError, TypeError, KeyError, UnicodeError, ApprovalError):
            return directory, [], [], ["invalid entry"]
    return directory, entries, hashes, []


def current_tier(directory, now, *, identity=None, hook=None):
    now = _timestamp(now)
    with _directory(directory, identity, hook) as fd:
        _, entries, _, problems = _replay(fd, now)
    if problems:
        return TierResult("unset", "unverified", None, None, tuple(problems))
    if not entries:
        return TierResult("unset", "absent", None, None, ())
    entry = entries[-1]
    if entry["kind"] == "revoke-no-key":
        return TierResult("unset", "revoked", None, None, ())
    acknowledged = _timestamp(dt.datetime.fromisoformat(entry["ts"]))
    expiry = _timestamp(dt.datetime.fromisoformat(entry["expires_ts"]))
    if now >= expiry:
        return TierResult("unset", "expired", acknowledged.date().isoformat(), expiry.date().isoformat(), ())
    return TierResult("no-key", "none", acknowledged.date().isoformat(), expiry.date().isoformat(), ())


def _append(directory, now, kind, *, identity=None, hook=None, **fields):
    now = _timestamp(now)
    with _directory(directory, identity, hook) as dfd:
        lock = _open_file(dfd, "approval.lock", os.O_RDWR | os.O_CREAT)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _, entries, hashes, problems = _replay(dfd, now)
            if problems:
                raise ApprovalError("unverified log")
            if entries and now < _timestamp(dt.datetime.fromisoformat(entries[-1]["ts"])):
                raise ApprovalError("backward clock")
            if kind == "revoke-no-key" and (not entries or entries[-1]["kind"] != "acknowledge-no-key"
                    or now >= _timestamp(dt.datetime.fromisoformat(entries[-1]["expires_ts"]))):
                raise ApprovalError("no active acknowledgement")
            entry = {"schema": 1, "id": uuid.uuid4().hex, "ts": now.isoformat(), "kind": kind,
                     "policy_version": POLICY_VERSION, **fields}
            line = json.dumps(entry, ensure_ascii=True, separators=(",", ":")).encode("ascii")
            if len(line) + 1 > MAX_LINE or len(entries) >= MAX_ENTRIES:
                raise ApprovalError("storage limit")
            digest = chain_hash(hashes[-1].decode("ascii") if hashes else GENESIS, line).encode("ascii")
            # Preserve exactly the verified prefix, removing only an interrupted final append.
            _, raw, chain, _ = _read(dfd)
            prefix = b"".join(part + b"\n" for part in raw.splitlines()[:len(hashes)])
            chain_prefix = b"".join(part + b"\n" for part in hashes)
            if len(prefix) + len(line) + 1 > MAX_BYTES:
                raise ApprovalError("storage limit")
            os.fsync(dfd)
            for name, original, verified, data in (("approval.log", raw, prefix, line),
                                                   ("approval.chain", chain, chain_prefix, digest)):
                fd = _open_file(dfd, name, os.O_WRONLY | os.O_CREAT)
                with os.fdopen(fd, "r+b", buffering=0) as stream:
                    if original != verified:
                        stream.truncate(len(verified))
                    stream.seek(0, io.SEEK_END)
                    stream.write(data + b"\n")
                    os.fsync(stream.fileno())
                os.fsync(dfd)
        finally:
            os.close(lock)


def record_acknowledgement(directory, text, now, days, *, identity=None, hook=None):
    if text != ACK_TEXT:
        raise ApprovalError("incorrect acknowledgement")
    if type(days) is not int or not 1 <= days <= 365:
        raise ApprovalError("invalid duration")
    now = _timestamp(now)
    _append(directory, now, "acknowledge-no-key", identity=identity, hook=hook, text_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            text=text, expires_ts=(now + dt.timedelta(days=days)).isoformat())


def record_revocation(directory, now, *, identity=None, hook=None):
    _append(directory, now, "revoke-no-key", identity=identity, hook=hook)


def status_line(result):
    if result.reason == "expired":
        return f"approval-tier: no-key (expired {result.expires_date})"
    if result.tier == "no-key":
        return f"approval-tier: no-key (acknowledged {result.acknowledged_date})"
    return "approval-tier: unset"
