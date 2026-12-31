"""Local append-only JSON lines with a sibling SHA-256 checkpoint and optional external anchor verification."""

import hashlib
import heapq
import json
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from .highwater import _locked_parent

_LIMIT = 16 * 1024
_SEGMENT_BATCH = 256
MAX_LEDGER_BYTES = 64 * 1024 * 1024
MAX_EXPORT_BYTES = 2 * 1024 * 1024
_MAX_DEPTH = 32
_MAX_KEYS = 1024
_ZERO = "0" * 64
_KEYS = {"seq", "ts", "event", "actor", "detail", "prev_hash", "entry_hash"}
_SECRET = ("token", "secret", "password", "privatekey", "apikey")
_CREATE = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


class AuditChainError(Exception):
    """A fixed, single-line reason with no input or operating system text."""


@contextmanager
def _errors():
    try:
        yield
    except OSError:
        raise AuditChainError("audit file unavailable or unsafe") from None
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise AuditChainError("invalid audit path or data") from None


def _encode(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise AuditChainError("duplicate JSON key")
    return obj


def _check_value(value):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str or "\0" in key:
                raise AuditChainError("invalid detail key")
            normalized = "".join(c for c in key.casefold() if c.isalnum())
            if any(word in normalized for word in _SECRET):
                raise AuditChainError("secret-shaped detail key")
            _check_value(item)
    elif type(value) is list:
        for item in value:
            _check_value(item)
    elif type(value) is str:
        if "\0" in value:
            raise AuditChainError("NUL in audit data")
    elif value is not None and type(value) not in (int, float, bool):
        raise AuditChainError("invalid JSON value")


def _snapshot(detail):
    """Bound the expanded tree while copying, including repeated references."""
    remaining = _LIMIT
    keys = 0

    def charge(size):
        nonlocal remaining
        remaining -= size
        if remaining < 0:
            raise AuditChainError("oversized audit input")

    def copy_value(value, depth):
        nonlocal keys
        charge(1)
        if type(value) in (dict, list):
            if depth >= _MAX_DEPTH or len(value) > remaining:
                raise AuditChainError("audit container limit exceeded")
            if type(value) is list:
                return [copy_value(item, depth + 1) for item in value]
            result = {}
            for key, item in value.items():
                keys += 1
                if keys > _MAX_KEYS or type(key) is not str:
                    raise AuditChainError("invalid or excessive detail keys")
                copy_value(key, depth + 1)
                result[key] = copy_value(item, depth + 1)
            return result
        if type(value) is str:
            if len(value) > remaining:
                raise AuditChainError("oversized audit input")
            charge(len(value.encode("utf-8")))
        elif type(value) is int:
            charge(value.bit_length() // 4)
        elif value is not None and type(value) not in (float, bool):
            raise AuditChainError("invalid JSON value")
        return value

    try:
        return copy_value(detail, 0)
    except RuntimeError:
        raise AuditChainError("unstable audit input") from None


def parse_detail(text):
    """Parse CLI detail with the same duplicate and numeric rules as records."""
    with _errors():
        if type(text) is not str or len(text) > _LIMIT or len(text.encode()) > _LIMIT:
            raise AuditChainError("invalid detail size")
        detail = json.loads(text, object_pairs_hook=_unique)
        if type(detail) is not dict:
            raise AuditChainError("detail must be an object")
        detail = _snapshot(detail)
        _check_value(detail)
        _encode(detail)  # Reject nonfinite numbers and unpaired surrogates.
        return detail


def _digest(record):
    body = {k: v for k, v in record.items() if k != "entry_hash"}
    return hashlib.sha256(_encode(body)).hexdigest()


def _validate_fields(record):
    for field in ("event", "actor"):
        value = record[field]
        if (
            type(value) is not str
            or len(value) > _LIMIT
            or not value.strip()
            or "\0" in value
        ):
            raise AuditChainError("invalid event or actor")
    if type(record["detail"]) is not dict:
        raise AuditChainError("detail must be an object")
    _check_value(record["detail"])


def _open(directory, name, flags):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise AuditChainError("unsafe audit file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _seal_name(name, seq, digest):
    return f"{name}.sealed.{seq:020d}.{digest}"


def _sealed_names(directory, name):
    """Rescan the locked directory per batch to bound memory across rotations."""
    prefix = name + ".sealed."
    after = ""
    while True:
        with os.scandir(directory) as entries:
            names = (
                entry.name
                for entry in entries
                if entry.name.startswith(prefix) and entry.name > after
            )
            batch = heapq.nsmallest(_SEGMENT_BATCH, names)
        yield from batch
        if len(batch) < _SEGMENT_BATCH:
            return
        after = batch[-1]


def _scan(
    directory,
    name,
    stream,
    after_seq,
    limit,
    anchor_seq,
    anchor_hash,
    visit,
    counted_event,
):
    if (anchor_seq is not None or anchor_hash is not None) and (
        type(anchor_seq) is not int
        or anchor_seq < 1
        or type(anchor_hash) is not str
        or not re.fullmatch("[0-9a-f]{64}", anchor_hash)
    ):
        raise AuditChainError("invalid audit anchor")
    seq, previous = 0, _ZERO
    records = []
    exported = 0

    def scan_segment(stream):
        nonlocal seq, previous, exported
        scanned = counted = 0
        while line := stream.readline(min(_LIMIT, MAX_LEDGER_BYTES - scanned) + 1):
            scanned += len(line)
            if scanned > MAX_LEDGER_BYTES:
                raise AuditChainError("audit ledger byte limit exceeded")
            if len(line) > _LIMIT or not line.endswith(b"\n"):
                raise AuditChainError("oversized or truncated audit line")
            row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
            seq += 1
            if (
                type(row) is not dict
                or row.keys() != _KEYS
                or type(row["seq"]) is not int
                or row["seq"] != seq
                or type(row["ts"]) is not int
                or row["prev_hash"] != previous
                or line != _encode(row) + b"\n"
                or row["entry_hash"] != _digest(row)
            ):
                raise AuditChainError("invalid audit chain")
            _validate_fields(row)
            previous = row["entry_hash"]
            if seq == anchor_seq and previous != anchor_hash:
                raise AuditChainError("audit anchor mismatch")
            if after_seq is not None and seq > after_seq and len(records) < limit:
                exported += len(line)
                if exported > MAX_EXPORT_BYTES:
                    raise AuditChainError("audit export byte limit exceeded")
                records.append(row)
            if row["event"] == counted_event:
                counted += len(line)
            if visit is not None:
                visit(row)
        return scanned, counted

    # Every segment continues the global sequence and hash chain. The name
    # records the exact verified tip at which the broker sealed that segment.
    for sealed in _sealed_names(directory, name):
        with os.fdopen(_open(directory, sealed, os.O_RDONLY), "rb") as archive:
            size, _ = scan_segment(archive)
        if not size or sealed != _seal_name(name, seq, previous):
            raise AuditChainError("invalid sealed audit segment")
    scanned, counted = scan_segment(stream)
    if anchor_seq is not None and anchor_seq > seq:
        raise AuditChainError("audit anchor ahead of ledger tip")
    if after_seq is not None and after_seq > seq:
        raise AuditChainError("export cursor ahead of ledger tip")
    return {"seq": seq, "entry_hash": previous}, records, scanned, counted


class _Ledger(NamedTuple):
    directory: int
    name: str
    fd: int
    tip: dict
    records: list
    scanned: int
    counted: int


@contextmanager
def _verified(
    ledger_path,
    *,
    writing=False,
    after_seq=None,
    limit=0,
    anchor_seq=None,
    anchor_hash=None,
    visit=None,
    counted_event=None,
):
    """Hold the parent lock through verification, append and tip publication."""
    with _errors():
        path = Path(ledger_path)
        name = path.name
        anchor = name + ".checkpoint.json"
        with _locked_parent(path, create=False, timeout=10) as directory:
            fd = _open(
                directory, name, os.O_RDWR | os.O_APPEND if writing else os.O_RDONLY
            )
            with os.fdopen(fd, "rb") as stream:
                tip, records, scanned, counted = _scan(
                    directory,
                    name,
                    stream,
                    after_seq,
                    limit,
                    anchor_seq,
                    anchor_hash,
                    visit,
                    counted_event,
                )
                with os.fdopen(_open(directory, anchor, os.O_RDONLY), "rb") as check:
                    if check.read(_LIMIT + 1) != _encode(tip) + b"\n":
                        raise AuditChainError("audit checkpoint mismatch")
                yield _Ledger(directory, name, fd, tip, records, scanned, counted)


def _sync_write(fd, data):
    view = memoryview(data)
    written = 0
    while written < len(view):
        chunk = os.write(fd, view[written:])
        if chunk <= 0:
            raise AuditChainError("incomplete audit write")
        written += chunk
    os.fsync(fd)


def _publish(directory, name, tip, *, first=False):
    anchor = name + ".checkpoint.json"
    temp = ".audit-" + secrets.token_hex(16)
    fd = os.open(temp, _CREATE | os.O_WRONLY, 0o600, dir_fd=directory)
    renamed = False
    try:
        try:
            os.fchmod(fd, 0o600)
            _sync_write(fd, _encode(tip) + b"\n")
        finally:
            os.close(fd)
        if first:
            os.link(
                temp,
                anchor,
                src_dir_fd=directory,
                dst_dir_fd=directory,
                follow_symlinks=False,
            )
        else:
            os.rename(temp, anchor, src_dir_fd=directory, dst_dir_fd=directory)
            renamed = True
    finally:
        if not renamed:
            os.unlink(temp, dir_fd=directory)
    os.fsync(directory)


def init_ledger(ledger_path):
    """Exclusively create an empty ledger and its sequence-zero checkpoint."""
    with _errors():
        path = Path(ledger_path)
        tip = {"seq": 0, "entry_hash": _ZERO}
        with _locked_parent(path, create=False, timeout=10) as directory:
            try:
                os.stat(
                    path.name + ".checkpoint.json",
                    dir_fd=directory,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                pass
            else:
                raise AuditChainError("audit checkpoint already exists")
            fd = os.open(path.name, _CREATE | os.O_WRONLY, 0o600, dir_fd=directory)
            try:
                os.fchmod(fd, 0o600)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(directory)
            _publish(directory, path.name, tip, first=True)
            return tip


def _rotate(ledger, line):
    # Prepare and sync the new active segment before switching names. Link
    # exclusively so even an unexpected existing archive cannot be replaced.
    directory = ledger.directory
    sealed = _seal_name(ledger.name, ledger.tip["seq"], ledger.tip["entry_hash"])
    temp = ".audit-" + secrets.token_hex(16)
    fd = os.open(temp, _CREATE | os.O_WRONLY, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            _sync_write(out.fileno(), line)
        os.link(
            ledger.name,
            sealed,
            src_dir_fd=directory,
            dst_dir_fd=directory,
            follow_symlinks=False,
        )
        try:
            os.fsync(directory)
            os.rename(temp, ledger.name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(sealed, dir_fd=directory)
            raise
    except BaseException:
        os.unlink(temp, dir_fd=directory)
        raise
    os.fsync(directory)


def append(
    ledger_path, event, actor, detail=None, *, rotate=False, event_byte_cap=None
):
    """Append and checkpoint. Capped events return None before forcing rotation."""
    with _errors():
        row = {
            "event": event,
            "actor": actor,
            "detail": _snapshot({} if detail is None else detail),
        }
        _validate_fields(row)
    with _verified(
        ledger_path,
        writing=True,
        counted_event=event if event_byte_cap is not None else None,
    ) as ledger:
        row.update(
            seq=ledger.tip["seq"] + 1,
            ts=int(time.time()),
            prev_hash=ledger.tip["entry_hash"],
        )
        row["entry_hash"] = _digest(row)
        line = _encode(row) + b"\n"
        if len(line) > _LIMIT:
            raise AuditChainError("oversized audit line")
        size = ledger.scanned + len(line)
        if event_byte_cap is not None and (
            ledger.counted + len(line) > event_byte_cap or size >= MAX_LEDGER_BYTES
        ):
            return None
        if len(line) > MAX_LEDGER_BYTES or (not rotate and size > MAX_LEDGER_BYTES):
            raise AuditChainError("audit ledger byte limit exceeded")
        if rotate and ledger.scanned and size >= MAX_LEDGER_BYTES:
            _rotate(ledger, line)
        else:
            _sync_write(ledger.fd, line)
        _publish(
            ledger.directory,
            ledger.name,
            {"seq": row["seq"], "entry_hash": row["entry_hash"]},
        )
        return row


def verify(ledger_path, *, anchor_seq=None, anchor_hash=None, visit=None):
    """Return the verified tip. Discard all visitor results if verification fails."""
    with _verified(
        ledger_path, anchor_seq=anchor_seq, anchor_hash=anchor_hash, visit=visit
    ) as ledger:
        return ledger.tip


def checkpoint(ledger_path):
    """Republish only a verified tip."""
    with _verified(ledger_path) as ledger:
        _publish(ledger.directory, ledger.name, ledger.tip)
        return ledger.tip


def export_since(
    ledger_path, after_seq=0, *, limit=1000, anchor_seq=None, anchor_hash=None
):
    """Return one page after the cursor only after verifying the entire ledger."""
    if type(after_seq) is not int or after_seq < 0:
        raise AuditChainError("invalid export sequence")
    if type(limit) is not int or not 1 <= limit <= 10_000:
        raise AuditChainError("invalid export limit")
    with _verified(
        ledger_path,
        after_seq=after_seq,
        limit=limit,
        anchor_seq=anchor_seq,
        anchor_hash=anchor_hash,
    ) as ledger:
        return ledger.records
