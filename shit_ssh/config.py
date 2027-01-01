# SPDX-License-Identifier: Apache-2.0
"""Local-only target configuration for brokered shit-ssh (0600, O_NOFOLLOW, dir_fd traversal)."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .probes import ProbeError, validate_write_unit_name

OWNER_DIR_MODE = stat.S_IRWXU
OWNER_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
OWNER_READ_ONLY_MODE = stat.S_IRUSR
GROUP_OR_OTHER_ALL = stat.S_IRWXG | stat.S_IRWXO
GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "shit" / "ssh-targets.json"
DEFAULT_KEYS_DIR = Path.home() / ".config" / "shit" / "ssh-keys"
DEFAULT_KNOWN_HOSTS_PATH = Path.home() / ".config" / "shit" / "ssh-known-hosts"
MAX_CONFIG_BYTES = 262_144
MAX_JSON_DEPTH = 32
DEFAULT_LOCK_TIMEOUT_SECONDS = 10.0

KEY_MODES: frozenset[str] = frozenset({"fido2-sk", "local-ed25519", "explicit-local"})
ACCESS_MODES: frozenset[str] = frozenset({"read-only", "lease-gated-write"})
DATA_CLASSES: frozenset[str] = frozenset({"private", "internal", "public"})

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FILE_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_LOCK_FILE_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC


class SshConfigError(ValueError):
    """Raised when SSH target configuration or path safety checks fail."""


@dataclass(frozen=True)
class SshTarget:
    """Validated target entry for shit-ssh."""

    alias: str
    host: str
    user: str
    port: int
    key_mode: str
    key_path: Path
    known_hosts_path: Path
    access_mode: str = "read-only"
    data_class: str = "private"
    timeout_seconds: int = 30
    resident: bool = False
    lease_config_path: Path | None = None
    allowed_units: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "host": self.host,
            "user": self.user,
            "port": self.port,
            "key_mode": self.key_mode,
            "key_path": str(self.key_path),
            "known_hosts_path": str(self.known_hosts_path),
            "access_mode": self.access_mode,
            "data_class": self.data_class,
            "timeout_seconds": self.timeout_seconds,
            "resident": self.resident,
            "allowed_units": list(self.allowed_units),
        }
        if self.lease_config_path is not None:
            row["lease_config_path"] = str(self.lease_config_path)
        return row

    def public_summary(self) -> dict[str, Any]:
        """Metadata summary safe for list output."""
        return {
            "alias": self.alias,
            "user": self.user,
            "port": self.port,
            "key_mode": self.key_mode,
            "access_mode": self.access_mode,
            "data_class": self.data_class,
            "timeout_seconds": self.timeout_seconds,
            "allowed_units": list(self.allowed_units),
        }


def resolve_config_path(override: Path | str | None = None) -> Path:
    """Resolve the local target config path from CLI flag, env, or default."""
    if override is not None:
        return Path(override).expanduser()
    env_val = os.environ.get("SHIT_SSH_CONFIG", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return DEFAULT_CONFIG_PATH


def validate_alias(alias: str) -> str:
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise SshConfigError(
            "alias must match ^[a-z0-9][a-z0-9_-]{0,62}$ (lowercase alphanumeric, '_' or '-')"
        )
    return alias


def validate_host(host: str) -> str:
    if (
        not isinstance(host, str)
        or not HOST_RE.fullmatch(host)
        or ".." in host
        or host.startswith("-")
    ):
        raise SshConfigError("invalid host value")
    return host


def validate_user(user: str) -> str:
    if not isinstance(user, str) or not USER_RE.fullmatch(user) or ".." in user:
        raise SshConfigError("invalid SSH username")
    return user


def validate_port(port: int) -> int:
    if type(port) is not int or not (1 <= port <= 65535):
        raise SshConfigError("port must be an integer between 1 and 65535")
    return port


def validate_timeout(timeout_seconds: int) -> int:
    if type(timeout_seconds) is not int or not (1 <= timeout_seconds <= 300):
        raise SshConfigError("timeout_seconds must be an integer between 1 and 300")
    return timeout_seconds


def validate_safe_path_string(raw: Any, label: str) -> Path:
    """Validate an absolute path string, rejecting '..', whitespace, and control characters."""
    if not isinstance(raw, str) or not raw.startswith("/"):
        raise SshConfigError(f"{label} must be an absolute path")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise SshConfigError(
            f"{label} must not contain whitespace or control characters"
        )
    path = Path(raw)
    if ".." in path.parts:
        raise SshConfigError(f"{label} contains disallowed '..' segments")
    return path


def is_inside_git_repo(path: Path) -> bool:
    """Return True if path or any ancestor directory (stopping at sticky world-writable temp dirs) contains .git."""
    for parent in (path, *path.parents):
        try:
            info = parent.lstat()
        except OSError:
            info = None
        if (
            info is not None
            and (info.st_mode & stat.S_ISVTX)
            and (info.st_mode & stat.S_IWOTH)
        ):
            break
        git_marker = parent / ".git"
        if git_marker.exists() or git_marker.is_symlink():
            return True
    return False


def reject_git_repo_path(path: Path, label: str) -> None:
    """Refuse local state/config/key paths located inside a Git repository."""
    if is_inside_git_repo(path.parent):
        raise SshConfigError(f"{label} must be outside any Git repository: {path}")


def _verify_dir_fd(
    dir_fd: int,
    display_path: str,
    *,
    is_leaf: bool,
    require_owner_only: bool,
    allow_root_owner: bool,
) -> None:
    info = os.fstat(dir_fd)
    euid = os.geteuid()
    if not stat.S_ISDIR(info.st_mode):
        raise SshConfigError(
            f"non-directory component in path hierarchy: {display_path}"
        )
    if allow_root_owner:
        if info.st_uid not in (0, euid):
            raise SshConfigError(f"untrusted owner on directory: {display_path}")
    elif info.st_uid != euid:
        raise SshConfigError(f"directory must be owned by current user: {display_path}")

    if is_leaf and require_owner_only:
        if info.st_mode & GROUP_OR_OTHER_ALL:
            raise SshConfigError(
                f"directory must be owner-only (0700), not group/other accessible: {display_path}"
            )
    elif (info.st_mode & GROUP_OR_OTHER_WRITE) and not (
        not is_leaf and info.st_uid == 0 and (info.st_mode & stat.S_ISVTX)
    ):
        raise SshConfigError(f"directory is group/other writable: {display_path}")


def open_trusted_dir_fd(
    directory: Path,
    *,
    create: bool = False,
    require_owner_only: bool = False,
    allow_root_leaf: bool = False,
) -> int:
    """Step-by-step dir_fd traversal from '/' with O_NOFOLLOW pinning every component."""
    clean = validate_safe_path_string(str(directory), "directory")
    parts = [part for part in clean.parts[1:] if part and part != "."]

    try:
        cur_fd = os.open("/", _DIR_FLAGS)
    except OSError as exc:
        raise SshConfigError(f"cannot open root directory: {exc}") from None

    traversed = "/"
    try:
        if not parts:
            _verify_dir_fd(
                cur_fd,
                traversed,
                is_leaf=True,
                require_owner_only=require_owner_only,
                allow_root_owner=allow_root_leaf,
            )
            return cur_fd

        _verify_dir_fd(
            cur_fd,
            traversed,
            is_leaf=False,
            require_owner_only=False,
            allow_root_owner=True,
        )

        for idx, part in enumerate(parts):
            is_leaf = idx == len(parts) - 1
            next_display = f"/{part}" if traversed == "/" else f"{traversed}/{part}"
            try:
                next_fd = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise SshConfigError(
                        f"directory does not exist: {next_display}"
                    ) from None
                try:
                    os.mkdir(part, OWNER_DIR_MODE, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise SshConfigError(
                        f"cannot create directory {next_display}: {exc}"
                    ) from None
                try:
                    next_fd = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise SshConfigError(
                            f"symlink or non-directory not allowed in path hierarchy: {next_display}"
                        ) from None
                    raise SshConfigError(
                        f"cannot open directory {next_display}: {exc}"
                    ) from None
                os.fchmod(next_fd, OWNER_DIR_MODE)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SshConfigError(
                        f"symlink or non-directory not allowed in path hierarchy: {next_display}"
                    ) from None
                raise SshConfigError(
                    f"cannot open directory {next_display}: {exc}"
                ) from None

            os.close(cur_fd)
            cur_fd = next_fd
            traversed = next_display
            _verify_dir_fd(
                cur_fd,
                traversed,
                is_leaf=is_leaf,
                require_owner_only=require_owner_only if is_leaf else False,
                allow_root_owner=allow_root_leaf if is_leaf else True,
            )
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def ensure_private_dir(path: Path) -> int:
    """Create a 0700 owner-only directory chain via dir_fd traversal and return a pinned dir_fd."""
    return open_trusted_dir_fd(
        path, create=True, require_owner_only=True, allow_root_leaf=False
    )


def open_owner_file_readonly(
    path: Path, *, allow_read_only_mode: bool = False
) -> tuple[int, os.stat_result]:
    """Open an existing regular owner-only file via pinned dir_fd + O_NOFOLLOW and verify mode/ownership/links."""
    clean = validate_safe_path_string(str(path), "file path")
    parent_fd = open_trusted_dir_fd(
        clean.parent, create=False, require_owner_only=False, allow_root_leaf=True
    )
    try:
        try:
            fd = os.open(clean.name, _FILE_READ_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SshConfigError(f"symlink not allowed: {clean}") from None
            raise SshConfigError(f"cannot open file {clean}: {exc}") from None
    finally:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SshConfigError(f"path must be a regular file: {clean}")
        if info.st_nlink != 1:
            raise SshConfigError(f"file must not have multiple hardlinks: {clean}")
        if info.st_uid != os.geteuid():
            raise SshConfigError(f"file must be owned by current user: {clean}")
        mode = stat.S_IMODE(info.st_mode)
        allowed = {OWNER_FILE_MODE}
        if allow_read_only_mode:
            allowed.add(OWNER_READ_ONLY_MODE)
        if mode not in allowed:
            raise SshConfigError(
                f"file permissions on {clean} are too permissive or invalid (require owner-only 0600)"
            )
        return fd, info
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def locked_sidecar(
    dir_fd: int,
    lock_name: str,
    *,
    timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
) -> Iterator[None]:
    """Acquire a bounded non-blocking fcntl.flock on a 0600 sidecar file inside a pinned dir_fd."""
    try:
        fd = os.open(lock_name, _LOCK_FILE_FLAGS, OWNER_FILE_MODE, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SshConfigError(
                f"lock file must not be a symlink: {lock_name}"
            ) from None
        raise SshConfigError(f"cannot open lock file {lock_name}: {exc}") from None

    locked = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise SshConfigError(
                f"lock file must be a regular single-link file: {lock_name}"
            )
        if info.st_uid != os.geteuid():
            raise SshConfigError(
                f"lock file must be owned by current user: {lock_name}"
            )
        if stat.S_IMODE(info.st_mode) != OWNER_FILE_MODE:
            os.fchmod(fd, OWNER_FILE_MODE)

        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SshConfigError(
                        f"timed out acquiring lock {lock_name}"
                    ) from None
                time.sleep(0.02)
        yield
    finally:
        if locked:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def atomic_write_owner_file(path: Path, data: bytes) -> None:
    """Atomically write a 0600 owner-only file inside a verified 0700 directory."""
    clean = validate_safe_path_string(str(path), "file path")
    dir_fd = ensure_private_dir(clean.parent)
    tmp_name = f".{clean.name}.{secrets.token_hex(8)}.tmp"
    out_fd: int | None = None
    try:
        out_fd = os.open(tmp_name, _FILE_WRITE_FLAGS, OWNER_FILE_MODE, dir_fd=dir_fd)
        os.fchmod(out_fd, OWNER_FILE_MODE)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(out_fd, view[written:])
        os.fsync(out_fd)
        os.close(out_fd)
        out_fd = None
        os.rename(tmp_name, clean.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except BaseException:
        if out_fd is not None:
            os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise
    finally:
        os.close(dir_fd)


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Pre-parse JSON depth check to prevent deep-nesting RecursionError."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise SshConfigError(
                    f"config JSON nesting depth exceeds limit ({max_depth})"
                )
        elif ch in "}]":
            depth = max(0, depth - 1)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SshConfigError(f"duplicate key in config JSON: {key!r}")
        out[key] = value
    return out


def validate_allowed_units(raw_units: Any) -> tuple[str, ...]:
    """Validate an explicit per-target unit allowlist for write operations."""
    if raw_units is None:
        return ()
    if not isinstance(raw_units, (list, tuple)) or len(raw_units) > 64:
        raise SshConfigError("allowed_units must be a list of at most 64 unit names")
    cleaned: list[str] = []
    for item in raw_units:
        try:
            cleaned.append(validate_write_unit_name(item))
        except ProbeError as exc:
            raise SshConfigError(f"invalid allowed_units entry: {exc}") from None
    return tuple(sorted(set(cleaned)))


def _parse_target(alias: str, raw: Any) -> SshTarget:
    validate_alias(alias)
    if not isinstance(raw, dict):
        raise SshConfigError(f"target '{alias}' must be a JSON object")
    host = validate_host(raw.get("host"))
    user = validate_user(raw.get("user", "ops-diag"))
    port = validate_port(raw.get("port", 22))
    key_mode = raw.get("key_mode")
    if key_mode not in KEY_MODES:
        raise SshConfigError(f"target '{alias}' has invalid key_mode: {key_mode!r}")
    access_mode = raw.get("access_mode", "read-only")
    if access_mode not in ACCESS_MODES:
        raise SshConfigError(
            f"target '{alias}' has invalid access_mode: {access_mode!r}"
        )
    data_class = raw.get("data_class", "private")
    if data_class not in DATA_CLASSES:
        raise SshConfigError(f"target '{alias}' has invalid data_class: {data_class!r}")
    timeout_seconds = validate_timeout(raw.get("timeout_seconds", 30))
    resident = raw.get("resident", False)
    if type(resident) is not bool:
        raise SshConfigError(f"target '{alias}' resident flag must be boolean")

    key_path = validate_safe_path_string(
        raw.get("key_path"), f"target '{alias}' key_path"
    )
    known_hosts_path = validate_safe_path_string(
        raw.get("known_hosts_path"), f"target '{alias}' known_hosts_path"
    )

    lease_cfg_raw = raw.get("lease_config_path")
    lease_config_path: Path | None = None
    if lease_cfg_raw is not None:
        lease_config_path = validate_safe_path_string(
            lease_cfg_raw, f"target '{alias}' lease_config_path"
        )

    allowed_units = validate_allowed_units(raw.get("allowed_units", ()))

    return SshTarget(
        alias=alias,
        host=host,
        user=user,
        port=port,
        key_mode=key_mode,
        key_path=key_path,
        known_hosts_path=known_hosts_path,
        access_mode=access_mode,
        data_class=data_class,
        timeout_seconds=timeout_seconds,
        resident=resident,
        lease_config_path=lease_config_path,
        allowed_units=allowed_units,
    )


def load_targets(config_path: Path) -> dict[str, SshTarget]:
    """Load and validate all targets from the 0600 JSON config file."""
    clean = validate_safe_path_string(str(config_path), "config_path")
    if not clean.exists() and not clean.is_symlink():
        return {}
    fd, info = open_owner_file_readonly(clean, allow_read_only_mode=False)
    try:
        if info.st_size > MAX_CONFIG_BYTES:
            raise SshConfigError("config file exceeds maximum allowed size")
        with os.fdopen(fd, "rb") as stream:
            raw_bytes = stream.read(MAX_CONFIG_BYTES + 1)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    if len(raw_bytes) > MAX_CONFIG_BYTES:
        raise SshConfigError("config file exceeds maximum allowed size")
    try:
        decoded = raw_bytes.decode("utf-8")
        _check_json_depth(decoded)
        payload = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise SshConfigError(f"invalid JSON in config file: {exc}") from None
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise SshConfigError("config must be a JSON object with version=1")
    targets_raw = payload.get("targets")
    if not isinstance(targets_raw, dict):
        raise SshConfigError("config 'targets' must be a JSON object")
    return {alias: _parse_target(alias, row) for alias, row in targets_raw.items()}


def save_targets(config_path: Path, targets: dict[str, SshTarget]) -> None:
    """Persist validated targets atomically with mode 0600 outside any Git repository."""
    clean = validate_safe_path_string(str(config_path), "config_path")
    reject_git_repo_path(clean, "config_path")
    payload = {
        "version": 1,
        "targets": {alias: targets[alias].to_dict() for alias in sorted(targets)},
    }
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_owner_file(clean, encoded)
