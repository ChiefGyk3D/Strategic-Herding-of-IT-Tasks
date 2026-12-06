"""Record and replay the no-key acknowledgement in a dedicated hash chain."""

import datetime as dt
import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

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


def _read(directory):
    try:
        directory = Path(directory)
        info = directory.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ApprovalError("unsafe directory")
        result = []
        for name in ("approval.log", "approval.chain"):
            path = directory / name
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                result.append(b"")
                continue
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ApprovalError("unsafe file")
                data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                return directory, None, None, ["oversized log"]
            result.append(data)
        return directory, *result, []
    except OSError as exc:
        raise ApprovalError("storage error") from exc


def _replay(directory, now):
    directory, raw, chain, problems = _read(directory)
    if problems:
        return directory, [], [], problems
    if (raw and not raw.endswith(b"\n")) or (chain and not chain.endswith(b"\n")):
        return directory, [], [], ["incomplete line"]
    lines, hashes = raw.splitlines(), chain.splitlines()
    if len(lines) > MAX_ENTRIES or any(len(line) + 1 > MAX_LINE for line in lines):
        return directory, [], [], ["oversized line or entry count"]
    if len(lines) != len(hashes):
        return directory, [], [], ["chain length mismatch"]
    try:
        verified = EventLog.verify_lines(lines, hashes, load=json.loads, lifecycle=lambda events: None)
    except (ShitError, ValueError, TypeError, KeyError, UnicodeError, AttributeError):
        return directory, [], [], ["chain mismatch or duplicate id or invalid entry"]
    entries, seen, last = [], set(), None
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
                text = entry["text"]
                if text != ACK_TEXT or entry["text_sha256"] != hashlib.sha256(text.encode("utf-8")).hexdigest():
                    return directory, [], [], ["wrong text digest or text"]
                expiry = _timestamp(dt.datetime.fromisoformat(entry["expires_ts"]))
                if expiry <= stamp or expiry > stamp + dt.timedelta(days=365):
                    raise ValueError
            elif kind != "revoke-no-key":
                return directory, [], [], ["unknown kind"]
            seen.add(ident)
            last = stamp
            entries.append(entry)
        except (ValueError, TypeError, KeyError, UnicodeError, ApprovalError):
            return directory, [], [], ["invalid entry"]
    return directory, entries, hashes, []


def current_tier(directory, now):
    now = _timestamp(now)
    _, entries, _, problems = _replay(directory, now)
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


def _append(directory, now, kind, **fields):
    now = _timestamp(now)
    directory, entries, hashes, problems = _replay(directory, now)
    if problems:
        raise ApprovalError("unverified log")
    if entries and now < _timestamp(dt.datetime.fromisoformat(entries[-1]["ts"])):
        raise ApprovalError("backward clock")
    if kind == "revoke-no-key" and current_tier(directory, now).tier != "no-key":
        raise ApprovalError("no active acknowledgement")
    entry = {"schema": 1, "id": uuid.uuid4().hex, "ts": now.isoformat(), "kind": kind,
             "policy_version": POLICY_VERSION, **fields}
    line = json.dumps(entry, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(line) + 1 > MAX_LINE or len(entries) >= MAX_ENTRIES:
        raise ApprovalError("storage limit")
    digest = chain_hash(hashes[-1].decode("ascii") if hashes else GENESIS, line).encode("ascii")
    try:
        if sum(len(json.dumps(e, ensure_ascii=True, separators=(",", ":")).encode("ascii")) + 1 for e in entries) + len(line) + 1 > MAX_BYTES:
            raise ApprovalError("storage limit")
        for name, data in (("approval.log", line), ("approval.chain", digest)):
            fd = os.open(directory / name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "ab") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ApprovalError("unsafe file")
                stream.write(data + b"\n")
    except OSError as exc:
        raise ApprovalError("storage error") from exc


def record_acknowledgement(directory, text, now, days):
    if text != ACK_TEXT:
        raise ApprovalError("incorrect acknowledgement")
    if type(days) is not int or not 1 <= days <= 365:
        raise ApprovalError("invalid duration")
    now = _timestamp(now)
    _append(directory, now, "acknowledge-no-key", text_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            text=text, expires_ts=(now + dt.timedelta(days=days)).isoformat())


def record_revocation(directory, now):
    _append(directory, now, "revoke-no-key")


def status_line(result):
    if result.reason == "expired":
        return f"approval-tier: no-key (expired {result.expires_date})"
    if result.tier == "no-key":
        return f"approval-tier: no-key (acknowledged {result.acknowledged_date})"
    return "approval-tier: unset"
