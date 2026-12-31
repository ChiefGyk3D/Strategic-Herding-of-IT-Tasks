"""Filesystem write permissions for user-owned paths on portable installations."""

import os
import stat
import sys


def private_group(gid: int) -> bool:
    """Require a Linux user-private primary group with no other members."""
    if sys.platform != "linux":
        return False
    try:
        import grp
        import pwd

        user = pwd.getpwuid(os.geteuid())
        group = grp.getgrgid(gid)
        if (
            user.pw_gid != gid
            or group.gr_name != user.pw_name
            or any(member != user.pw_name for member in group.gr_mem)
        ):
            return False
        # Primary memberships are omitted from gr_mem. Require the caller to
        # appear in the enumeration too, so an empty lookup cannot grant access.
        return {p.pw_uid for p in pwd.getpwall() if p.pw_gid == gid} == {user.pw_uid}
    except (ImportError, KeyError, OSError, OverflowError):
        return False


def unsafe_write(info) -> bool:
    """Check write bits only. Callers still validate ownership and file type."""
    if info.st_mode & stat.S_IWOTH:
        return True
    return bool(info.st_mode & stat.S_IWGRP) and (
        info.st_uid != os.geteuid() or not private_group(info.st_gid)
    )
