"""Filesystem write permissions for user-owned paths on portable installations."""

import os
import stat
import sys

_LOCAL_LIMIT = 1 << 20


def _read_local(path: str) -> bytes:
    """Refuse special files, symlinks, oversized files and partial reads."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _LOCAL_LIMIT:
            raise ValueError("invalid account database")
        data = os.read(fd, info.st_size + 1)
        if len(data) != info.st_size or b"\0" in data:
            raise ValueError("incomplete or malformed account database")
        return data
    finally:
        os.close(fd)


def _local_nss() -> bool:
    # A directory service can return a plausible but incomplete enumeration.
    # An explicit initgroups entry overrides group for supplementary membership.
    seen = set()
    for line in _read_local("/etc/nsswitch.conf").decode().split("\n"):
        entry = line.partition("#")[0].strip()
        if not entry:
            continue
        key, sep, value = entry.partition(":")
        if not sep or entry.endswith("\\"):
            return False
        key = key.strip().lower()
        if key in ("passwd", "group", "initgroups"):
            if key in seen or value.split() not in (["files"], ["files", "systemd"]):
                return False
            seen.add(key)
    return {"passwd", "group"} <= seen


def _records(path: str, width: int):
    for line in _read_local(path).decode().split("\n"):
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if (
            len(fields) != width
            or not fields[0]
            or fields[0].startswith(("+", "-"))
            or not fields[2].isascii()
            or not fields[2].isdecimal()
        ):
            raise ValueError("invalid local account record")
        yield fields


def _local_membership(name: str, gid: int, members: list[str]) -> bool:
    # Reject split groups and aliases sharing either the name or numeric ID.
    matches = []
    for group, _, number, listed in _records("/etc/group", 4):
        if group == name or int(number) == gid:
            matches.append((group, int(number), listed))
    return matches == [(name, gid, ",".join(members))]


def private_group(gid: int) -> bool:
    """Require a Linux user-private primary group with no other members."""
    if sys.platform != "linux":
        return False
    try:
        import grp
        import pwd

        if not _local_nss():
            return False
        uid = os.geteuid()
        user = pwd.getpwuid(uid)
        group = grp.getgrgid(gid)
        if (
            user.pw_uid != uid
            or user.pw_gid != gid
            or group.gr_gid != user.pw_gid
            or group.gr_name != user.pw_name
            or any(member != user.pw_name for member in group.gr_mem)
            or not _local_membership(user.pw_name, gid, group.gr_mem)
        ):
            return False
        # Primary memberships are omitted from gr_mem. Check the entire
        # enumeration against local identities, including unrelated accounts.
        local = []
        for name, _password, number, primary, *_rest in _records("/etc/passwd", 7):
            if not primary.isascii() or not primary.isdecimal():
                return False
            local.append((name, int(number), int(primary)))
        accounts = [(p.pw_name, p.pw_uid, p.pw_gid) for p in pwd.getpwall()]
        return sorted(local) == sorted(accounts) and [
            account
            for account in local
            if account[2] == gid or account[0] == user.pw_name
        ] == [(user.pw_name, uid, gid)]
    except (ImportError, KeyError, OSError, OverflowError, ValueError):
        return False


def unsafe_write(info) -> bool:
    """Check write bits only. Callers still validate ownership and file type."""
    if info.st_mode & stat.S_IWOTH:
        return True
    return bool(info.st_mode & stat.S_IWGRP) and (
        info.st_uid != os.geteuid() or not private_group(info.st_gid)
    )
