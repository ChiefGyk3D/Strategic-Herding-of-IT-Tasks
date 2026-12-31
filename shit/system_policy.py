"""Read policy from pinned system or private user directories without modifying either."""

import math
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .errors import ShitError
from .records import parse_value
from .trust import private_group as _private_group

DEFAULT_SYSTEM_DIR = Path("/etc/shit")
_DEFAULT_LIMIT = 65536
_MAX_JSON_DEPTH = 64
try:
    _DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    _FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    _POSIX_FLAGS_AVAILABLE = True
except AttributeError:
    _DIRECTORY = 0
    _FILE = 0
    _POSIX_FLAGS_AVAILABLE = False
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class SystemPolicyError(ValueError):
    """A printable reason without filesystem diagnostics or rejected input."""

    def __init__(self, reason):
        self.reason = re.sub(r"[^ -~]", "?", " ".join(reason.split()))
        super().__init__(self.reason)


@dataclass(frozen=True)
class PolicySource:
    path: Path
    scope: str
    read_only: bool
    uid: int
    mode: int


def _validate_name(name):
    if not isinstance(name, str) or not _NAME.fullmatch(name) or ".." in name:
        raise SystemPolicyError("invalid policy filename")


def _check_permissions(info, scope, *, allow_sticky=False):
    mode = stat.S_IMODE(info.st_mode)
    if scope == "system":
        sticky = allow_sticky and stat.S_ISDIR(info.st_mode) and mode & stat.S_ISVTX
        if info.st_uid != 0 or (mode & 0o022 and not sticky):
            raise SystemPolicyError("unsafe system policy ownership or mode")
    elif (
        info.st_uid != os.geteuid()
        or mode & 0o007
        or (mode & 0o070 and not _private_group(info.st_gid))
    ):
        raise SystemPolicyError("unsafe user policy ownership or mode")


@contextmanager
def _directory(path, scope):
    """Only ENOENT during the walk permits a missing directory."""
    if not _POSIX_FLAGS_AVAILABLE:
        raise SystemPolicyError("system policy checks require POSIX descriptor flags")
    if ".." in path.parts or "\0" in str(path):
        raise SystemPolicyError("invalid policy directory")
    path = path.absolute()
    fd = os.open(path.anchor, _DIRECTORY)
    try:
        for part in path.parts[1:]:
            if scope == "system":
                _check_permissions(os.fstat(fd), scope, allow_sticky=True)
            try:
                child = os.open(part, _DIRECTORY, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            os.close(fd)
            fd = child
        _check_permissions(os.fstat(fd), scope, allow_sticky=False)
        yield fd
    finally:
        os.close(fd)


def _snapshot(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_gid,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _inspect(directory, name, scope, limit, read):
    """Check the entry before opening special files and verify the actual descriptor."""
    try:
        entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(entry.st_mode):
        raise SystemPolicyError("policy must be a regular file")
    fd = os.open(name, _FILE, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)
        ):
            raise SystemPolicyError("unsafe policy file")
        _check_permissions(info, scope)
        if info.st_size > limit:
            raise SystemPolicyError("policy exceeds size limit")
        data = bytearray()
        if read:
            while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
                data.extend(chunk)
                if len(data) > limit:
                    raise SystemPolicyError("policy exceeds size limit")
            if len(data) != info.st_size or _snapshot(info) != _snapshot(os.fstat(fd)):
                raise SystemPolicyError("policy changed during read")
        return info, bytes(data)
    finally:
        os.close(fd)


def _audit_entries(directory):
    names = sorted(os.listdir(directory))
    for name in names:
        _validate_name(name)
        if _inspect(directory, name, "system", _DEFAULT_LIMIT, False) is None:
            raise SystemPolicyError("policy disappeared during audit")
    return names


def _lookup(filename, user_dir, system_dir, limit, read):
    _validate_name(filename)
    if type(limit) is not int or limit < 0 or limit > _DEFAULT_LIMIT:
        raise SystemPolicyError("invalid policy size limit")
    for scope, base in (("system", system_dir), ("user", user_dir)):
        try:
            path = Path(base)
            with _directory(path, scope) as directory:
                if directory is None:
                    continue
                result = _inspect(directory, filename, scope, limit, read)
                if result is None:
                    # An unsafe installation cannot authorize user fallback.
                    if scope == "system" and filename in _audit_entries(directory):
                        raise SystemPolicyError("policy appeared during lookup")
                    continue
                info, data = result
                source = PolicySource(
                    path / filename,
                    scope,
                    scope == "system",
                    info.st_uid,
                    stat.S_IMODE(info.st_mode),
                )
                return source, data
        except OSError:
            raise SystemPolicyError(f"cannot access {scope} policy") from None
    return None


def resolve_policy_file(
    filename, *, user_dir, system_dir=DEFAULT_SYSTEM_DIR
) -> PolicySource | None:
    """Return metadata only. Never reopen the returned path to read policy."""
    result = _lookup(filename, user_dir, system_dir, _DEFAULT_LIMIT, False)
    return result[0] if result else None


def read_policy_bytes(
    filename, *, user_dir, limit=_DEFAULT_LIMIT, system_dir=DEFAULT_SYSTEM_DIR
) -> tuple[PolicySource, bytes]:
    """Resolve and read in one descriptor walk."""
    result = _lookup(filename, user_dir, system_dir, limit, True)
    if result is None:
        raise SystemPolicyError("policy file absent")
    return result


def _check_finite(value: object) -> None:
    # A valid exponent can overflow to infinity without invoking parse_constant.
    if isinstance(value, dict):
        for child in value.values():
            _check_finite(child)
    elif isinstance(value, list):
        for child in value:
            _check_finite(child)
    elif isinstance(value, float) and not math.isfinite(value):
        raise SystemPolicyError("invalid policy JSON")


def read_policy_json(
    filename, *, user_dir, system_dir=DEFAULT_SYSTEM_DIR
) -> tuple[PolicySource, dict[str, object]]:
    """Read a strict JSON object. Consumers must validate their closed schema."""
    source, raw = read_policy_bytes(filename, user_dir=user_dir, system_dir=system_dir)
    try:
        data = parse_value(raw, _DEFAULT_LIMIT, _MAX_JSON_DEPTH)
    except ShitError:
        raise SystemPolicyError("invalid policy JSON") from None
    if not isinstance(data, dict):
        raise SystemPolicyError("invalid policy JSON")
    _check_finite(data)
    return source, data


def audit_system_dir(system_dir=DEFAULT_SYSTEM_DIR) -> dict[str, object]:
    """Inspect every entry without exposing file contents or invalid names."""
    try:
        with _directory(Path(system_dir), "system") as directory:
            if directory is None:
                return {"status": "absent", "files": []}
            return {"status": "trusted", "files": _audit_entries(directory)}
    except SystemPolicyError as exc:
        return {"status": "unsafe", "files": [], "reason": exc.reason}
    except OSError:
        return {
            "status": "unsafe",
            "files": [],
            "reason": "cannot access system policy",
        }
