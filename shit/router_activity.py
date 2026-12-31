"""Shared, durable active reservations. Serialize admission and publication on a stable lock."""

import hashlib
import hmac
import json
import os
import re
import stat
from contextlib import contextmanager, suppress
from pathlib import Path
from uuid import UUID, uuid4

from . import highwater, key_roster, router, tools_registry
from .errors import ShitError

_MAX_BYTES = 1024 * 1024
_FIELDS = {"id", "session", "pool", "worker", "group"}


@contextmanager
def _locked(path, timeout):
    if not path.name or ".." in path.parts:
        raise ValueError("invalid router path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open(path.anchor or ".", flags)
        try:
            for part in path.parent.parts[int(path.is_absolute()) :]:
                try:
                    child = os.open(part, flags, dir_fd=parent)
                except FileNotFoundError:
                    with suppress(FileExistsError):
                        os.mkdir(part, 0o700, dir_fd=parent)
                    os.fsync(parent)
                    child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
                # Only sticky directories may be writable by other users along the walk.
                mode = os.fstat(parent).st_mode
                if mode & 0o022 and not mode & stat.S_ISVTX:
                    raise ValueError("unsafe router ancestor")
            tools_registry._check_ancestor_dir(
                parent, is_immediate_parent=True, label="router"
            )
            with tools_registry._dir_file_lock(
                parent, path.name + ".lock", timeout=timeout, label="router"
            ):
                yield parent
        finally:
            os.close(parent)
    except (ShitError, OSError) as exc:
        raise ValueError("router state unavailable or busy") from exc


@contextmanager
def _stream(parent, name, append):
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT if append else os.O_RDONLY
    try:
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
    except FileNotFoundError:
        if append:
            raise
        yield None
        return
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("unsafe router state")
        with os.fdopen(fd, "a+b" if append else "rb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


@contextmanager
def locked_file(path, *, append=False, timeout=2.0):
    """Open shared binary telemetry under the same lock rules. Missing reads yield None."""
    path = Path(path)
    with _locked(path, timeout) as parent, _stream(parent, path.name, append) as stream:
        yield stream


def _identifier(value):
    return isinstance(value, str) and router._ID.fullmatch(value)


def _reservation_digest(value):
    if not _identifier(value) or str(UUID(value, version=4)) != value:
        raise ValueError("invalid reservation")
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _validate(rows):
    ids, names = set(), set()
    for row in rows:
        if not isinstance(row, dict) or row.keys() != _FIELDS:
            raise ValueError("invalid router record")
        uid, worker, group = row["id"], row["worker"], row["group"]
        if (
            not isinstance(uid, str)
            or not re.fullmatch(r"[0-9a-f]{64}", uid)
            or uid in ids
            or not _identifier(row["session"])
            or not _identifier(row["pool"])
        ):
            raise ValueError("invalid router reservation")
        ids.add(uid)
        if worker is not None:
            key = (row["session"], worker)
            if not _identifier(worker) or worker == "all" or key in names:
                raise ValueError("invalid or duplicate router worker")
            names.add(key)
        if group is not None and (
            not _identifier(group)
            or group == "all"
            or not worker
            or worker.rpartition("-")[0] != group
            or not worker.rpartition("-")[2].isdigit()
        ):
            raise ValueError("invalid router group")


def _read(parent, name):
    with _stream(parent, name, False) as stream:
        if stream is None:
            return []
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES or (data and not data.endswith(b"\n")):
        raise ValueError("oversized or incomplete router state")
    try:
        rows = [
            json.loads(line.decode(), object_pairs_hook=highwater._unique)
            for line in data.splitlines()
        ]
        _validate(rows)
    except (ValueError, RecursionError):
        raise ValueError("invalid router state") from None
    return rows


def _admit(config, rows, used_pct, pace):
    if not all(
        type(v) in (int, float) and 0 <= v < float("inf") for v in (used_pct, pace)
    ):
        raise ValueError("missing or invalid scarce pool readings")
    if used_pct >= config.get("weekly_cap_pct", 40) or pace >= config.get(
        "pace_cap", 1
    ):
        raise ValueError("scarce pool usage cap reached")
    limit = config.get("max_concurrent_scarce", 2)
    if used_pct >= config.get("reduce_at_pct", 25):
        limit = min(limit, 1)
    if sum(r["pool"] == config.get("scarce_pool", "scarce") for r in rows) > limit:
        raise ValueError("scarce pool concurrency cap reached")


def _targets(owned, worker):
    if worker == "all":
        return [r for r in owned if r["worker"] is not None]
    if not _identifier(worker):
        raise ValueError("missing switch target")
    exact = [r for r in owned if r["worker"] == worker]
    group = [r for r in owned if r["group"] == worker]
    if exact and group:
        raise ValueError("ambiguous switch target")
    return exact or group


def apply(
    config,
    action,
    *,
    session,
    pool=None,
    worker=None,
    count=1,
    reservation=None,
    used_pct=None,
    pace=None,
    cyber_pool=None,
):
    """Trusted API. Only reserve returns raw IDs, after durable publication."""
    path = Path(config.get("activity_path", ".shit/router-activity.jsonl"))
    if (
        type(count) is not int
        or not 1 <= count <= 1024
        or (action != "reserve" and count != 1)
    ):
        raise ValueError("invalid reservation count")
    if not _identifier(session) or (worker is not None and not _identifier(worker)):
        raise ValueError("invalid session or worker")
    if action != "stop" and not _identifier(pool):
        raise ValueError("missing pool")
    with _locked(path, 2.0) as parent:
        rows = _read(parent, path.name)
        owned = [r for r in rows if r["session"] == session]
        if action == "reserve":
            group = worker if count > 1 else None
            if group and any(r["group"] == group for r in owned):
                raise ValueError("duplicate worker group")
            changed = [
                {
                    "id": str(uuid4()),
                    "session": session,
                    "pool": pool,
                    "worker": f"{group}-{n}" if group else worker,
                    "group": group,
                }
                for n in range(1, count + 1)
            ]
            rows.extend(dict(r, id=_reservation_digest(r["id"])) for r in changed)
            _validate(rows)
        elif action == "switch":
            changed = _targets(owned, worker)
            if not changed:
                raise ValueError("unknown switch target")
            for row in changed:
                if cyber_pool is not None and (row["pool"] == cyber_pool) != (
                    pool == cyber_pool
                ):
                    raise ValueError("cannot switch across cyber pool boundary")
                row["pool"] = pool
        elif action == "stop":
            digest = _reservation_digest(reservation)
            changed = [
                r
                for r in owned
                if hmac.compare_digest(r["id"], digest) and r["worker"] == worker
            ]
            if len(changed) != 1:
                raise ValueError("reservation binding mismatch")
            rows.remove(changed[0])
        else:
            raise ValueError("invalid activity action")
        if action != "stop" and pool == config.get("scarce_pool", "scarce"):
            _admit(config, rows, used_pct, pace)
        data = b"".join(json.dumps(r).encode() + b"\n" for r in rows)
        if len(data) > _MAX_BYTES:
            raise ValueError("router state full")
        key_roster._write_atomic(parent, path.name, data)
        return changed
