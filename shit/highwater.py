"""Optional per-pool usage maxima for weekly and short reset windows."""

from __future__ import annotations

import fcntl
import grp
import json
import math
import os
import pwd
import re
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path

_MAX_BYTES = 16 * 1024
_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}:(weekly|short)")
_FIELDS = {"used_pct", "resets_at", "updated_at"}
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _private_group(gid):
    if not sys.platform.startswith("linux"):
        return False
    try:
        user = pwd.getpwuid(os.geteuid())
        group = grp.getgrgid(gid)
    except KeyError:
        return False
    return (
        user.pw_gid == gid
        and group.gr_name == user.pw_name
        and not set(group.gr_mem) - {user.pw_name}
        and all(p.pw_uid == user.pw_uid or p.pw_gid != gid for p in pwd.getpwall())
    )


@contextmanager
def _locked_parent(path, create, *, timeout=0.25):
    """Lock the directory inode, which stays stable across state replacements."""
    if not path.name or ".." in path.parts:
        raise ValueError("invalid state path")
    fd = os.open(path.anchor or ".", _DIR)
    try:
        for part in path.parent.parts[int(path.is_absolute()) :]:
            try:
                child = os.open(part, _DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass  # Another reader created it. Reopen with the same checks.
                child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if (
            info.st_uid != os.geteuid()
            or info.st_nlink == 0
            or mode & ~0o770
            or mode & 0o700 != 0o700
            or (mode & 0o070 and not _private_group(info.st_gid))
        ):
            raise ValueError("unsafe state directory")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.005)
        yield fd
    finally:
        os.close(fd)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate state key")
    return result


def _finite(value):
    return type(value) in (float, int) and math.isfinite(value)


def _read(directory, name):
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    except FileNotFoundError:
        return {}, None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size > _MAX_BYTES
        ):
            raise ValueError("unsafe state file")
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("oversized state")
    state = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(state, dict):
        raise TypeError("invalid state")
    for key, row in state.items():
        if (
            not _KEY.fullmatch(key)
            or not isinstance(row, dict)
            or row.keys() != _FIELDS
            or not all(_finite(v) for v in row.values())
            or not 0 <= row["used_pct"] <= 100
        ):
            raise ValueError("invalid state entry")
    return state, info


def _publish(directory, name, state, original):
    data = json.dumps(state, allow_nan=False, separators=(",", ":")).encode()
    if len(data) > _MAX_BYTES:
        raise ValueError("state full")
    temp = ".highwater-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600, dir_fd=directory)
    renamed = False
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(fd, 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        if original is None:
            os.link(
                temp,
                name,
                src_dir_fd=directory,
                dst_dir_fd=directory,
                follow_symlinks=False,
            )
            os.fsync(directory)
        else:
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (original.st_dev, original.st_ino) != (
                current.st_dev,
                current.st_ino,
            ) or current.st_ctime_ns != original.st_ctime_ns:
                raise ValueError("state changed during update")
            # POSIX rename atomically replaces the old file under the directory lock.
            os.rename(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
            renamed = True
            os.fsync(directory)
    finally:
        if not renamed:
            os.unlink(temp, dir_fd=directory)


def clamp(
    path: Path,
    pool: str,
    window: str,
    used_pct: float,
    resets_at: float | None,
    now: float,
    *,
    jitter_seconds: float = 60.0,
    persist: bool = True,
) -> float:
    """Keep the maximum for a fixed reset anchor, falling back to the snapshot on failure."""
    key = f"{pool}:{window}"
    try:
        if (
            not _KEY.fullmatch(key)
            or not all(_finite(v) for v in (used_pct, resets_at, now, jitter_seconds))
            or resets_at <= now
            or not 0 <= used_pct <= 100
            or not 0 <= jitter_seconds <= 3600
        ):
            return used_pct
        with _locked_parent(path, persist) as directory:
            state, original = _read(directory, path.name)
            state = {k: v for k, v in state.items() if v["resets_at"] > now}
            previous = state.get(key)
            if previous is not None:
                delta = resets_at - previous["resets_at"]
                if delta < -jitter_seconds:
                    return previous["used_pct"]
                if delta <= jitter_seconds:
                    if used_pct <= previous["used_pct"]:
                        return previous["used_pct"]
                    resets_at = previous["resets_at"]
            if persist:
                state[key] = {
                    "used_pct": float(used_pct),
                    "resets_at": float(resets_at),
                    "updated_at": float(now),
                }
                _publish(directory, path.name, state, original)
    except (OSError, TypeError, ValueError, OverflowError, RecursionError):
        return used_pct
    return used_pct
