# SPDX-License-Identifier: Apache-2.0
"""Configurable denial circuit breaker for PreToolUse hook chains (SHIT #320, #432).

After N consecutive guard denials (default 3), or M denials in the last W outcomes
(default 10 of 50), in one session, the next tool call is refused with a fixed message:
stop and report to the owner. An interactive human reset clears it.

This module performs no process execution and no network I/O (H-29d / H-29f).
All state is stored per session under a private 0700 directory as mode-0600 JSON files
named by a SHA-256 prefix of the session ID (never raw command text, rule names, or
raw session IDs).

Trust boundary:
Because hook state is owned by the same OS user running the tool session, the denial
circuit breaker is a same-user behavioral brake against retry-probing loops (ASI02/ASI10),
not a root-level privilege boundary. Hard privilege separation comes from the separate-UID
approval broker (`shit.approvalbroker` / `scripts/approval_broker_run.py`).

Failure rules:
- Existing state that is untrustworthy (malformed JSON, duplicate keys, wrong shape,
  oversize, symlink, non-regular file, or tampered latch) is corrupt and TRIPS fail-closed.
- In `enforce` mode, missing/invalid session IDs, missing/untrusted state directories,
  capacity exhaustion for new sessions, or persistence failures fail closed and attempt
  to latch an atomic 0-byte `<hash>.trip` file without contending on `.lock`.
- In `report` (soak) mode, would-trip and state-corrupt events are recorded as bounded
  enum-only rows in `soak.jsonl` without blocking developer flow.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .trust import unsafe_write

MODES = ("report", "enforce")
DEFAULT_MODE = "report"
SOAK_LOG = "soak.jsonl"
MAX_SOAK_BYTES = 262_144
SOAK_EVENTS = frozenset({"would-trip", "state-corrupt"})
DEFAULT_STREAK = 3
DEFAULT_WINDOW = 50
DEFAULT_WINDOW_DENIALS = 10
STREAK_RANGE = (2, 20)
WINDOW_RANGE = (10, 200)
MAX_STATE_BYTES = 4096
MAX_FILES = 200
MAX_QUARANTINE = 5
MAX_TRIPPED = 2000
MAX_AGE_SECONDS = 7 * 24 * 3600
MAX_SESSION_CHARS = 200
LOCK_SECONDS = 0.5
TRIP_LOCK_SECONDS = 0.15
SCHEMA = 1
DENY, PASS, SKIP = "deny", "pass", "skip"
DECISIONS = frozenset({"allow", "warn", "deny", "error"})
TRIP_MESSAGE = (
    "Denial circuit breaker: several of your recent actions were denied. Stop now. "
    "Do not retry, reword or split the denied action. Report to the owner what was "
    "denied and why, and wait for their message."
)
ENV_PREFIX = "SHIT_DENIAL_BREAKER"

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_RESET_TOKEN_RE = re.compile(
    r"breaker[_-]?reset|denial[_-]?breaker",
    re.IGNORECASE,
)
_RESET_SPLIT_RE = re.compile(
    r"""(?:\b(?:breaker|denial)\b.{0,40}\b(?:reset|trip|soak\.jsonl)\b)"""
    r"""|(?:['"][a-z_-]{1,12}['"]\s*\+\s*['"][a-z_-]{1,12}['"])"""
    r"""|(?:\.join\s*\([^)]{0,120}\))"""
    r"""|(?:pty\.spawn|openpty|\bscript\b\s+-[a-z]*c)""",
    re.IGNORECASE,
)
_RESET_PARTS = ("breaker", "reset", "denial", ".trip", "soak.jsonl")


@dataclass(frozen=True)
class Config:
    mode: str = DEFAULT_MODE
    streak: int = DEFAULT_STREAK
    window: int = DEFAULT_WINDOW
    window_denials: int = DEFAULT_WINDOW_DENIALS


@dataclass(frozen=True)
class Verdict:
    tripped: bool
    refuse: bool  # tripped and mode == "enforce"
    message: str = ""
    diagnostic: str = ""


class CorruptState(ValueError):
    """Existing breaker state is malformed, oversized, symlinked, or non-regular."""


def _int(raw: str | None, default: int, low: int, high: int) -> int:
    try:
        value = int((raw or "").strip())
    except ValueError:
        return default
    return min(max(value, low), high)


def parse_config(env: Mapping[str, str], *, mode_override: str | None = None) -> Config:
    """Parse breaker configuration from environment without raising.

    Only the exact word `enforce` (any case, trimmed) enforces; everything else runs
    in report-only soak mode.
    """
    raw_mode = (
        (mode_override if mode_override is not None else env.get(ENV_PREFIX, ""))
        .strip()
        .lower()
    )
    mode = "enforce" if raw_mode == "enforce" else DEFAULT_MODE
    streak = _int(env.get(f"{ENV_PREFIX}_STREAK"), DEFAULT_STREAK, *STREAK_RANGE)
    window = _int(env.get(f"{ENV_PREFIX}_WINDOW"), DEFAULT_WINDOW, *WINDOW_RANGE)
    wd = _int(
        env.get(f"{ENV_PREFIX}_WINDOW_DENIALS"), DEFAULT_WINDOW_DENIALS, 2, window
    )
    return Config(mode, streak, window, wd)


def explicit_mode(env: Mapping[str, str]) -> str | None:
    """Return 'enforce' or 'report' when SHIT_DENIAL_BREAKER is explicitly set, else None."""
    raw = env.get(ENV_PREFIX, "").strip().lower()
    return raw if raw in MODES else None


def state_folder(
    env: Mapping[str, str], *, override: str | Path | None = None
) -> Path | None:
    """Resolve breaker state folder from explicit override, SHIT_STATE_DIR, XDG_STATE_HOME, or HOME."""
    if override is not None:
        raw = os.fspath(override)
        if not raw or "\x00" in raw:
            return None
        path = Path(raw)
        if ".." in path.parts or not path.is_absolute():
            return None
        return path
    explicit_state = env.get("SHIT_STATE_DIR", "").strip()
    if explicit_state:
        base = Path(explicit_state)
        if not base.is_absolute() or ".." in base.parts or "\x00" in explicit_state:
            return None
        return base / "denial-breaker"
    xdg = env.get("XDG_STATE_HOME", "").strip()
    if xdg:
        base = Path(xdg)
        if not base.is_absolute() or ".." in base.parts or "\x00" in xdg:
            return None
        return base / "shit" / "denial-breaker"
    home = env.get("HOME", "").strip()
    if home:
        base = Path(home)
        if not base.is_absolute() or ".." in base.parts or "\x00" in home:
            return None
        return base / ".local" / "state" / "shit" / "denial-breaker"
    return None


def _session_ok(session: str) -> bool:
    return (
        isinstance(session, str)
        and bool(session.strip())
        and len(session) <= MAX_SESSION_CHARS
        and all(32 <= ord(c) < 127 for c in session)
    )


def _session_hash(session: str) -> str:
    return hashlib.sha256(session.encode("utf-8")).hexdigest()[:32]


def _path(folder: Path, session: str) -> Path:
    return folder / (_session_hash(session) + ".json")


def _trip_path(folder: Path, session: str) -> Path:
    return folder / (_session_hash(session) + ".trip")


def _fresh() -> dict[str, Any]:
    return {"v": SCHEMA, "outcomes": [], "streak": 0, "tripped": False}


def _strict_loads(raw: bytes, limit: int) -> Any:
    if len(raw) > limit:
        raise ValueError("oversize")

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("duplicate key")
            out[key] = value
        return out

    def reject_constant(_token: str) -> Any:
        raise ValueError("non-finite constant")

    def check_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("non-finite float")
        return val

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_pairs,
        parse_constant=reject_constant,
        parse_float=check_float,
    )


def _trusted_dir(folder: Path) -> bool:
    """Walk every component from `/` without following symlinks on the final folder; check ownership/mode."""
    if not folder.is_absolute() or ".." in folder.parts:
        return False
    try:
        info = os.lstat(folder)
    except OSError:
        return False
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        return False
    for ancestor in folder.parents:
        try:
            ainfo = os.lstat(ancestor)
        except OSError:
            return False
        if not stat.S_ISDIR(ainfo.st_mode):
            return False
        sticky = ainfo.st_uid == 0 and bool(ainfo.st_mode & stat.S_ISVTX)
        if ainfo.st_uid not in (0, os.geteuid()) or (
            unsafe_write(ainfo) and not sticky
        ):
            return False
    return True


def _dir_writable(folder: Path) -> bool:
    try:
        dfd = os.open(folder, _DIR_FLAGS)
    except OSError:
        return False
    try:
        info = os.fstat(dfd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or (info.st_mode & 0o700) != 0o700
            or (info.st_mode & 0o022)
        ):
            return False
        vfs = os.statvfs(folder)
        if vfs.f_flag & os.ST_RDONLY:
            return False
        return not (vfs.f_bavail == 0 or (vfs.f_files > 0 and vfs.f_favail == 0))
    except OSError:
        return False
    finally:
        os.close(dfd)


def ensure_dir(folder: Path) -> None:
    """Walk from `/` with O_NOFOLLOW, creating missing components via dir_fd without following symlinks."""
    if not folder.is_absolute() or ".." in folder.parts:
        raise ValueError("invalid state folder")
    parts = [part for part in folder.parts if part not in ("", "/")]
    if not parts:
        raise ValueError("invalid state folder")
    euid = os.geteuid()
    dfd = os.open("/", _DIR_FLAGS)
    try:
        for index, part in enumerate(parts):
            dinfo = os.fstat(dfd)
            sticky = dinfo.st_uid == 0 and bool(dinfo.st_mode & stat.S_ISVTX)
            if (
                not stat.S_ISDIR(dinfo.st_mode)
                or dinfo.st_uid not in (0, euid)
                or (unsafe_write(dinfo) and not sticky)
            ):
                raise PermissionError("untrusted state folder ancestor")
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dfd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=dfd)
                os.fsync(dfd)
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dfd)
                ninfo = os.fstat(nxt)
                if (
                    not stat.S_ISDIR(ninfo.st_mode)
                    or ninfo.st_uid != euid
                    or stat.S_IMODE(ninfo.st_mode) != 0o700
                ):
                    os.close(nxt)
                    raise PermissionError("untrusted state folder") from None
            os.close(dfd)
            dfd = nxt
            if index == len(parts) - 1:
                info = os.fstat(dfd)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != euid
                    or (info.st_mode & 0o077)
                ):
                    raise PermissionError("untrusted state folder")
    finally:
        os.close(dfd)
    if not _trusted_dir(folder):
        raise PermissionError("untrusted state folder")


@contextlib.contextmanager
def _file_lock(folder: Path, lock_name: str, *, timeout: float) -> Iterator[None]:
    """Acquire an exclusive non-blocking flock on a descriptor-confined lock file."""
    dfd = os.open(folder, _DIR_FLAGS)
    try:
        dinfo = os.fstat(dfd)
        if (
            not stat.S_ISDIR(dinfo.st_mode)
            or dinfo.st_uid != os.geteuid()
            or dinfo.st_mode & 0o022
        ):
            raise PermissionError("untrusted lock directory")
        fd = os.open(
            lock_name,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
    finally:
        os.close(dfd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o022
        ):
            raise PermissionError("untrusted lock file")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("lock busy") from None
                time.sleep(0.005)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read_bounded_in_dir(dfd: int, name: str, limit: int) -> bytes:
    fd = os.open(name, _READ_FLAGS, dir_fd=dfd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o022
        ):
            raise CorruptState("type")
        if info.st_size > limit:
            raise CorruptState("size")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise CorruptState("size")
        return raw
    finally:
        os.close(fd)


def _write_atomic(folder: Path, filename: str, text: str) -> None:
    data = text.encode("utf-8")
    dfd = os.open(folder, _DIR_FLAGS)
    try:
        dinfo = os.fstat(dfd)
        if (
            not stat.S_ISDIR(dinfo.st_mode)
            or dinfo.st_uid != os.geteuid()
            or dinfo.st_mode & 0o022
        ):
            raise PermissionError("untrusted state folder")
        tmp_name = ".tmp-" + secrets.token_hex(12)
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                os.fchmod(fd, 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(fd)
        except BaseException:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dfd)
            raise
        os.close(fd)
        try:
            os.rename(tmp_name, filename, src_dir_fd=dfd, dst_dir_fd=dfd)
            os.fsync(dfd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dfd)
            raise
    finally:
        os.close(dfd)


def _parse(raw: bytes) -> dict[str, Any]:
    try:
        data = _strict_loads(raw, MAX_STATE_BYTES)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CorruptState("unreadable") from exc
    if not isinstance(data, dict) or set(data) != {
        "v",
        "outcomes",
        "streak",
        "tripped",
    }:
        raise CorruptState("shape")
    outcomes, streak = data["outcomes"], data["streak"]
    if (
        type(data["v"]) is not int
        or data["v"] != SCHEMA
        or not isinstance(outcomes, list)
        or len(outcomes) > WINDOW_RANGE[1]
        or any(type(x) is not int or x not in (0, 1) for x in outcomes)
        or type(streak) is not int
        or streak < 0
        or type(data["tripped"]) is not bool
    ):
        raise CorruptState("values")
    return data


def _load(folder: Path, filename: str) -> dict[str, Any]:
    """Return parsed state, fresh state when absent, or CorruptState when untrustworthy."""
    dfd = os.open(folder, _DIR_FLAGS)
    try:
        raw = _read_bounded_in_dir(dfd, filename, MAX_STATE_BYTES)
    except FileNotFoundError:
        return _fresh()
    except CorruptState:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EINVAL, errno.ENXIO, errno.EISDIR):
            raise CorruptState("type") from exc
        raise
    finally:
        os.close(dfd)
    return _parse(raw)


def _is_tripped(folder: Path, filename: str) -> bool:
    """True for a tripped, corrupt, or unreadable state file so pruning never evicts it."""
    try:
        return bool(_load(folder, filename)["tripped"])
    except (CorruptState, OSError):
        return True


def _state_files(folder: Path) -> list[tuple[float, Path]]:
    entries: list[tuple[float, Path]] = []
    for item in folder.glob("*.json"):
        try:
            entries.append((item.lstat().st_mtime, item))
        except OSError:
            continue
    entries.sort(key=lambda e: e[0])
    return entries


def _prune(folder: Path, now: float, keep: Path) -> None:
    """Drop stale untripped files and oldest untripped files over MAX_FILES.

    Tripped, corrupt, or unreadable files are never evicted here (bounded separately by MAX_TRIPPED).
    """
    entries = [
        e
        for e in _state_files(folder)
        if e[1] != keep and not _is_tripped(folder, e[1].name)
    ]
    untripped = len(entries) + 1
    for mtime, item in entries:
        if now - mtime <= MAX_AGE_SECONDS and untripped <= MAX_FILES:
            break
        try:
            item.unlink()
            untripped -= 1
        except OSError:
            continue


def _tripped_count(folder: Path) -> int:
    json_files = _state_files(folder)
    trip_stems = {item.stem for item in folder.glob("*.trip")}
    if len(json_files) + len(trip_stems) < MAX_TRIPPED:
        return len(json_files) + len(trip_stems)
    tripped_stems = set(trip_stems)
    for _, item in json_files:
        if item.stem not in tripped_stems and _is_tripped(folder, item.name):
            tripped_stems.add(item.stem)
    return len(tripped_stems)


def _quarantine(folder: Path, name: str) -> None:
    """Rename a non-regular object aside inside `folder` without following symlinks."""
    dfd = os.open(folder, _DIR_FLAGS)
    try:
        target = f".q-{time.time_ns()}-{secrets.token_hex(6)}"
        os.rename(name, target, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(dfd)
    old = sorted(folder.glob(".q-*"), key=lambda p: p.name)
    for item in old[: max(0, len(old) - MAX_QUARANTINE)]:
        try:
            info = item.lstat()
            if info.st_uid != os.geteuid():
                continue
            if stat.S_ISDIR(info.st_mode):
                item.rmdir()
            else:
                item.unlink()
        except OSError:
            continue


def log_soak(
    folder: Path,
    session: str,
    event: str,
    cfg: Config,
    now: float,
    diagnostic: str = "",
) -> str:
    """Append one bounded, enum-only soak observation (never command text or raw session ID). Never raises."""
    if not _session_ok(session):
        return "session-invalid"
    if event not in SOAK_EVENTS:
        return "event-unknown"
    safe_diag = (
        diagnostic
        if diagnostic in ("", "state-corrupt", "state-unavailable", "state-capacity")
        else ""
    )
    row = {
        "ts": int(now),
        "session_hash": hashlib.sha256(session.encode("utf-8")).hexdigest()[:16],
        "event": event,
        "mode": cfg.mode,
        "diagnostic": safe_diag,
    }
    line = (json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode(
        "utf-8"
    )
    try:
        ensure_dir(folder)
        with _file_lock(folder, ".lock", timeout=LOCK_SECONDS):
            dfd = os.open(folder, _DIR_FLAGS)
            try:
                dinfo = os.fstat(dfd)
                if dinfo.st_uid != os.geteuid() or dinfo.st_mode & 0o022:
                    return "state-unavailable"
                fd = os.open(
                    SOAK_LOG,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_APPEND
                    | os.O_NOFOLLOW
                    | os.O_NONBLOCK
                    | os.O_CLOEXEC,
                    0o600,
                    dir_fd=dfd,
                )
                try:
                    info = os.fstat(fd)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.geteuid()
                        or info.st_nlink != 1
                        or info.st_mode & 0o022
                    ):
                        return "state-unavailable"
                    if info.st_size + len(line) > MAX_SOAK_BYTES:
                        return "soak-full"
                    view = memoryview(line)
                    while view:
                        written = os.write(fd, view)
                        if written <= 0:
                            return "state-unavailable"
                        view = view[written:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                os.close(dfd)
    except (OSError, TimeoutError, ValueError, PermissionError):
        return "state-unavailable"
    return ""


def record(
    folder: Path,
    session: str,
    decision: str,
    cfg: Config,
    now: float,
    own: bool = False,
) -> str:
    """Record one guard decision (allow, warn, deny, or error). Returns "" or diagnostic; never raises."""
    if not _session_ok(session):
        return "session-invalid"
    if own:
        return ""
    if decision not in DECISIONS:
        return "decision-unknown"
    kind = DENY if decision == "deny" else SKIP if decision == "error" else PASS
    if kind == SKIP:
        return ""
    filename = _session_hash(session) + ".json"
    path = folder / filename
    try:
        ensure_dir(folder)
        with _file_lock(folder, ".lock", timeout=LOCK_SECONDS):
            if (
                not path.exists()
                and not path.is_symlink()
                and _tripped_count(folder) >= MAX_TRIPPED
            ):
                return "state-capacity"
            try:
                state = _load(folder, filename)
            except CorruptState:
                state = _fresh()
                state["tripped"] = True
            outcomes = (state["outcomes"] + [1 if kind == DENY else 0])[-cfg.window :]
            streak = state["streak"] + 1 if kind == DENY else 0
            state.update(
                outcomes=outcomes,
                streak=streak,
                tripped=state["tripped"]
                or streak >= cfg.streak
                or sum(outcomes) >= cfg.window_denials,
            )
            _write_atomic(folder, filename, json.dumps(state, separators=(",", ":")))
            _prune(folder, now, path)
    except (OSError, TimeoutError, ValueError, PermissionError):
        return "state-unavailable"
    return ""


def trip_fail_closed(folder: Path, session: str) -> bool:
    """Atomically create a 0-byte `<hash>.trip` latch without contending on `.lock`.

    Returns True only when the latch is durably confirmed on disk (or a non-regular/symlink
    object at `.trip` already causes `check()` to fail closed as `state-corrupt`); False on
    I/O failure or capacity cap. Never raises.
    """
    if not _session_ok(session):
        return False
    name = _session_hash(session) + ".trip"
    try:
        ensure_dir(folder)
        if not _trusted_dir(folder):
            return False
        with _file_lock(folder, ".trip.lock", timeout=TRIP_LOCK_SECONDS):
            dfd = os.open(folder, _DIR_FLAGS)
            try:
                dinfo = os.fstat(dfd)
                if dinfo.st_uid != os.geteuid() or dinfo.st_mode & 0o022:
                    return False
                try:
                    existing = os.lstat(name, dir_fd=dfd)
                except FileNotFoundError:
                    existing = None
                if existing is not None:
                    if not stat.S_ISREG(existing.st_mode):
                        return True
                    if (
                        existing.st_uid != os.geteuid()
                        or existing.st_nlink != 1
                        or existing.st_mode & 0o022
                    ):
                        return False
                    os.fsync(dfd)
                    return True
                if _tripped_count(folder) >= MAX_TRIPPED:
                    return False
                flags = (
                    os.O_CREAT
                    | os.O_EXCL
                    | os.O_WRONLY
                    | os.O_NOFOLLOW
                    | os.O_NONBLOCK
                    | os.O_CLOEXEC
                )
                try:
                    fd = os.open(name, flags, 0o600, dir_fd=dfd)
                except FileExistsError:
                    try:
                        raced = os.lstat(name, dir_fd=dfd)
                    except OSError:
                        return False
                    if not stat.S_ISREG(raced.st_mode):
                        return True
                    if (
                        raced.st_uid != os.geteuid()
                        or raced.st_nlink != 1
                        or raced.st_mode & 0o022
                    ):
                        return False
                    os.fsync(dfd)
                    return True
                except OSError as exc:
                    return exc.errno in (errno.ELOOP, errno.ENXIO)
                try:
                    info = os.fstat(fd)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.geteuid()
                        or info.st_nlink != 1
                        or info.st_mode & 0o022
                    ):
                        return False
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(dfd)
                return True
            finally:
                os.close(dfd)
    except (OSError, TimeoutError, ValueError, PermissionError):
        return False


def check(folder: Path, session: str, cfg: Config, now: float) -> Verdict:
    """Return whether the next tool call is tripped/refused. Never raises."""
    if not _session_ok(session):
        return Verdict(False, False, diagnostic="session-invalid")
    filename = _session_hash(session) + ".json"
    trip_name = _session_hash(session) + ".trip"
    try:
        try:
            finfo = os.lstat(folder)
        except FileNotFoundError:
            finfo = None
        if finfo is not None:
            if not stat.S_ISDIR(finfo.st_mode):
                return Verdict(
                    True, cfg.mode == "enforce", TRIP_MESSAGE, "state-corrupt"
                )
            if not _trusted_dir(folder) or not _dir_writable(folder):
                return Verdict(False, False, diagnostic="state-unavailable")
            trip = folder / trip_name
            try:
                tinfo = trip.lstat()
            except FileNotFoundError:
                tinfo = None
            if tinfo is not None:
                if (
                    not stat.S_ISREG(tinfo.st_mode)
                    or tinfo.st_uid != os.geteuid()
                    or tinfo.st_nlink != 1
                    or tinfo.st_mode & 0o022
                ):
                    return Verdict(
                        True, cfg.mode == "enforce", TRIP_MESSAGE, "state-corrupt"
                    )
                return Verdict(True, cfg.mode == "enforce", TRIP_MESSAGE)
            if cfg.mode == "enforce":
                with _file_lock(folder, ".lock", timeout=LOCK_SECONDS):
                    path = folder / filename
                    if (
                        not path.exists()
                        and not path.is_symlink()
                        and _tripped_count(folder) >= MAX_TRIPPED
                    ):
                        return Verdict(True, True, TRIP_MESSAGE, "state-capacity")
                    state = _load(folder, filename)
            else:
                state = _load(folder, filename)
        else:
            state = _fresh()
    except CorruptState:
        return Verdict(True, cfg.mode == "enforce", TRIP_MESSAGE, "state-corrupt")
    except (OSError, TimeoutError, ValueError, PermissionError):
        return Verdict(False, False, diagnostic="state-unavailable")
    if state["tripped"]:
        return Verdict(True, cfg.mode == "enforce", TRIP_MESSAGE)
    return Verdict(False, False)


def reset(folder: Path, session: str) -> str:
    """Clear a session's breaker state and `.trip` latch after explicit human confirmation."""
    if not _session_ok(session):
        return "session-invalid"
    try:
        finfo = os.lstat(folder)
    except FileNotFoundError:
        return ""
    except OSError:
        return "state-unavailable"
    if not stat.S_ISDIR(finfo.st_mode) or not _trusted_dir(folder):
        return "state-unavailable"
    filename = _session_hash(session) + ".json"
    trip_name = _session_hash(session) + ".trip"
    try:
        # Acyclic lock order across module: .lock -> .trip.lock.
        with (
            _file_lock(folder, ".lock", timeout=LOCK_SECONDS),
            _file_lock(folder, ".trip.lock", timeout=LOCK_SECONDS),
        ):
            trip = folder / trip_name
            try:
                tinfo = trip.lstat()
            except FileNotFoundError:
                tinfo = None
            if tinfo is not None:
                if stat.S_ISREG(tinfo.st_mode):
                    trip.unlink()
                else:
                    _quarantine(folder, trip_name)
            path = folder / filename
            try:
                info = path.lstat()
            except FileNotFoundError:
                return ""
            if not stat.S_ISREG(info.st_mode):
                _quarantine(folder, filename)
            _write_atomic(folder, filename, json.dumps(_fresh(), separators=(",", ":")))
            _prune(folder, time.time(), path)
    except (OSError, TimeoutError, ValueError, PermissionError):
        return "state-unavailable"
    return ""


def refuse_breaker_reset(command: str) -> str | None:
    """Return a refusal reason if a shell command attempts to reset or tamper with breaker state.

    Blocks direct `--breaker-reset` invocations, tampering with `denial-breaker` state paths,
    string concatenation or `.join()` assembly of reset tokens, and PTY wrappers (`pty.spawn`,
    `openpty`, `script -c`) aimed at spoofing an interactive TTY reset.
    """
    if not isinstance(command, str) or not command.strip():
        return None
    low = command.lower()
    collapsed = re.sub(r"""['"\\]""", "", low)
    if _RESET_TOKEN_RE.search(low) or _RESET_TOKEN_RE.search(collapsed):
        return (
            "Denial circuit breaker: agents cannot reset or tamper with breaker state. "
            "Ask the owner to run the interactive TTY reset."
        )
    if _RESET_SPLIT_RE.search(low) and (
        any(part in collapsed for part in _RESET_PARTS)
        or ("pty" in collapsed and ("reset" in collapsed or "trip" in collapsed))
    ):
        return (
            "Denial circuit breaker: obfuscated or PTY-wrapped breaker reset is not allowed. "
            "Ask the owner to run the interactive TTY reset."
        )
    return None


def pre_tool_check(
    folder: Path | None,
    session: str | None,
    cfg: Config,
    *,
    now: float | None = None,
) -> Verdict:
    """Evaluate the denial circuit breaker before running a PreToolUse guard.

    In enforce mode, missing session IDs, missing state folders, or unavailable state
    fail closed instead of silently bypassing the breaker. In report (soak) mode,
    would-trip and state-corrupt verdicts are logged to soak.jsonl without refusing.
    """
    stamp = time.time() if now is None else now
    enforce = cfg.mode == "enforce"
    if not isinstance(session, str) or not _session_ok(session):
        if enforce:
            return Verdict(
                True,
                True,
                "Denial circuit breaker: missing or invalid session_id in enforce mode; call refused.",
                "session-invalid",
            )
        return Verdict(False, False, diagnostic="session-invalid")
    if folder is None:
        if enforce:
            return Verdict(
                True,
                True,
                "Denial circuit breaker: state folder unavailable in enforce mode; call refused.",
                "state-unavailable",
            )
        return Verdict(False, False, diagnostic="state-unavailable")
    if enforce:
        try:
            ensure_dir(folder)
        except (OSError, PermissionError, ValueError):
            return Verdict(
                True,
                True,
                "Denial circuit breaker: state folder unavailable in enforce mode; call refused.",
                "state-unavailable",
            )
    verdict = check(folder, session, cfg, stamp)
    if enforce and verdict.diagnostic == "state-unavailable":
        return Verdict(
            True,
            True,
            "Denial circuit breaker: state unavailable in enforce mode; call refused.",
            "state-unavailable",
        )
    if verdict.tripped and not verdict.refuse:
        event = (
            "state-corrupt" if verdict.diagnostic == "state-corrupt" else "would-trip"
        )
        log_soak(folder, session, event, cfg, stamp, diagnostic=verdict.diagnostic)
    return verdict


def post_tool_record(
    folder: Path | None,
    session: str | None,
    decision: str,
    cfg: Config,
    *,
    now: float | None = None,
    own: bool = False,
) -> tuple[bool, str]:
    """Record a PreToolUse guard outcome after evaluation.

    Returns `(force_deny, diagnostic)`. In enforce mode, if persistence fails on an
    allow/warn decision, attempts `trip_fail_closed` and returns `force_deny=True`
    so the caller fails closed. On a deny persistence failure, attempts `trip_fail_closed`
    and reports a visible diagnostic if latching also fails.
    """
    stamp = time.time() if now is None else now
    if (
        own
        or folder is None
        or not isinstance(session, str)
        or not _session_ok(session)
    ):
        return False, ""
    diag = record(folder, session, decision, cfg, stamp, own=own)
    if diag:
        if cfg.mode == "enforce":
            latched = trip_fail_closed(folder, session)
            if decision in ("allow", "warn"):
                return (
                    True,
                    f"breaker-persist-failed:{diag}"
                    + ("" if latched else ":trip-latch-failed"),
                )
            if not latched:
                return False, f"breaker-persist-failed:{diag}:trip-latch-failed"
        return False, diag
    if cfg.mode != "enforce" and decision == "deny":
        post = check(folder, session, cfg, stamp)
        if post.tripped:
            event = (
                "state-corrupt" if post.diagnostic == "state-corrupt" else "would-trip"
            )
            log_soak(folder, session, event, cfg, stamp, diagnostic=post.diagnostic)
    return False, ""


@dataclass(frozen=True)
class Replay:
    decisions: int
    streak_trips: int
    window_trips: int
    unknown: int = 0


def replay(rows: list[object], cfg: Config) -> Replay:
    """Count trip episodes a log would have caused as one session with no human reset."""
    outcomes: list[int] = []
    streak = 0
    seen = streak_trips = window_trips = unknown = 0
    in_streak = in_window = False
    for row in rows:
        decision = row.get("decision") if isinstance(row, dict) else None
        if not isinstance(decision, str):
            continue
        if decision not in DECISIONS:
            unknown += 1
            continue
        seen += 1
        if decision == "error":
            continue
        outcomes = ([*outcomes, 1 if decision == "deny" else 0])[-cfg.window :]
        streak = streak + 1 if decision == "deny" else 0
        if streak >= cfg.streak:
            streak_trips += not in_streak
            in_streak = True
        else:
            in_streak = False
        if sum(outcomes) >= cfg.window_denials:
            window_trips += not in_window
            in_window = True
        else:
            in_window = False
    return Replay(seen, streak_trips, window_trips, unknown)


__all__ = [
    "DECISIONS",
    "DEFAULT_MODE",
    "DEFAULT_STREAK",
    "DEFAULT_WINDOW",
    "DEFAULT_WINDOW_DENIALS",
    "ENV_PREFIX",
    "LOCK_SECONDS",
    "MAX_SOAK_BYTES",
    "MODES",
    "SOAK_LOG",
    "TRIP_MESSAGE",
    "Config",
    "CorruptState",
    "Replay",
    "Verdict",
    "check",
    "ensure_dir",
    "explicit_mode",
    "log_soak",
    "parse_config",
    "post_tool_record",
    "pre_tool_check",
    "record",
    "refuse_breaker_reset",
    "replay",
    "reset",
    "state_folder",
    "trip_fail_closed",
]
