"""Offline hook and Git checks. Only fixed diagnostics cross the CLI boundary."""

import os
import re
import stat
from pathlib import Path

from . import clone_guard, dlp_policy, failclosed
from .errors import PRECONDITION, ShitError
from .highwater import _private_group

_LIMIT = 65536
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _trusted(info):
    return (
        info.st_uid in (0, os.geteuid())
        and not info.st_mode & 0o002
        and (not info.st_mode & 0o020 or _private_group(info.st_gid))
    )


def _check_hook(name):
    path = Path(name)
    if (
        path.anchor != "/"
        or ".." in path.parts
        or not path.name
        or len(path.parts) > 128
        or name.endswith(("/", "/."))
    ):
        raise ValueError
    fd = os.open(os.sep, _DIR)
    try:
        for part in path.parts[1:-1]:
            if not _trusted(os.fstat(fd)):
                raise ValueError
            previous = fd
            fd = os.open(part, _DIR, dir_fd=previous)
            os.close(previous)
        if not _trusted(os.fstat(fd)):
            raise ValueError
        info = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        execute = stat.S_IXUSR if info.st_uid == os.geteuid() else stat.S_IXOTH
        if (
            not stat.S_ISREG(info.st_mode)
            or not _trusted(info)
            or info.st_mode & 0o6000
            or not info.st_mode & execute
        ):
            raise ValueError
    finally:
        os.close(fd)


def hooks(paths, system_config, user_config):
    """Return a bounded status for all explicitly selected binaries."""
    names = list(paths)
    failed = False
    if system_config is not None or user_config is not None:
        user = user_config is not None
        try:
            cfg = failclosed.load_config(
                user_config if user else system_config, allow_user_owned=user
            )
            if cfg.guard:
                names.append(cfg.guard[0])
        except Exception:  # noqa: BLE001 - still inspect explicit paths
            failed = True
    if len(names) > 128:
        failed = True
    else:
        for name in names:
            try:
                _check_hook(name)
            except Exception:  # noqa: BLE001 - aggregate without exposing paths
                failed = True
    if failed:
        return False, "FAIL: hook binaries missing, unsafe or unverifiable"
    if not names:
        return True, "hook binaries: none configured"
    return True, "hook binaries: ok"


def _check_setting(key, value, allowed):
    key = key.lower()
    section, _, field = key.partition(".")
    if section in {"include", "includeif"}:
        raise ValueError
    if (
        section == "credential"
        and field.split(".")[-1] == "helper"
        and value
        and value not in allowed
    ):
        raise ValueError


def _check_file(data, allowed):
    """Accept a small unambiguous subset of Git syntax. Never expand includes."""
    section = None
    if b"\x00" in data:
        raise ValueError
    for raw in data.decode("utf-8-sig").split("\n"):
        line = raw.strip(" \t\r")
        if not line or line.startswith(("#", ";")):
            continue
        if line.endswith("\\") or "\r" in line:
            raise ValueError
        if line.startswith("["):
            match = re.fullmatch(
                r'\[([a-zA-Z0-9.-]+)(?:[ \t]+"[^"\\]*")?\][ \t]*(?:[#;].*)?', line
            )
            if not match:
                raise ValueError
            section = match[1]
            continue
        key, sep, value = line.partition("=")
        key = key.rstrip(" \t")
        if not section or not re.fullmatch("[a-zA-Z][a-zA-Z0-9-]*", key):
            raise ValueError
        value = value.strip(" \t")
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        _check_setting(section + "." + key, value if sep else "true", allowed)


def _check_environment(allowed):
    if "GIT_CONFIG_PARAMETERS" in os.environ:
        raise ValueError
    count = os.environ.get("GIT_CONFIG_COUNT", "0")
    if not re.fullmatch(r"[0-9]{1,3}", count) or int(count) > 128:
        raise ValueError
    for i in range(int(count)):
        key = os.environ[f"GIT_CONFIG_KEY_{i}"]
        value = os.environ[f"GIT_CONFIG_VALUE_{i}"]
        if not re.fullmatch(r"[a-zA-Z0-9-]+\..+", key):
            raise ValueError
        _check_setting(key, value, allowed)


def git(policy):
    try:
        cfg = (
            clone_guard.CloneGuardConfig()
            if policy is None
            else clone_guard.parse_config(
                dlp_policy._open_regular_bounded(policy, _LIMIT)
            )
        )
        allowed = cfg.allowed_credential_helpers
        _check_environment(allowed)
        explicit = [
            os.environ[k]
            for k in ("GIT_CONFIG", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL")
            if k in os.environ
        ]
        for name in explicit:
            if name == "/dev/null" and stat.S_ISCHR(os.lstat(name).st_mode):
                continue
            _check_file(dlp_policy._open_regular_bounded(name, _LIMIT), allowed)
        if "GIT_CONFIG_GLOBAL" not in os.environ:
            home = Path.home()
            xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
            for path in (home / ".gitconfig", xdg / "git" / "config"):
                try:
                    data = dlp_policy._open_regular_bounded(path, _LIMIT)
                except ShitError as exc:
                    if exc.code == PRECONDITION:
                        continue
                    raise
                _check_file(data, allowed)
        return True, "git preflight: ok"
    except Exception:  # noqa: BLE001 - suppress all untrusted exception text
        return (
            False,
            "WARN: git preflight: credential helper, include or configuration unverifiable",
        )
