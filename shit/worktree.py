"""Validate a new private worktree. Git execution lives in shit_worktree."""

import os
import re
import stat
from pathlib import Path

from .trust import unsafe_write

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def checkout_mode(settings: dict) -> int:
    mode = settings.get("mode", "0700")
    if mode == "0750":
        return stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP
    if mode != "0700":
        raise ValueError("invalid worktree mode")
    return stat.S_IRWXU


def destination(repo: Path, settings: dict, agent: str, branch: str) -> Path:
    """Restrict agent to a single name and branch to slash-separated names."""
    if "/" in agent or len(branch) > 255 or branch == "HEAD":
        raise ValueError("invalid worktree name")
    for name in (agent, *branch.split("/")):
        if (
            not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", name)
            or ".." in name
            or name.endswith((".", ".lock"))
        ):
            raise ValueError("invalid worktree name")
    root = Path(settings.get("root", ""))
    checkout_mode(settings)
    if (
        root.anchor != "/"
        or ".." in root.parts
        or root.is_relative_to(repo)
        or repo.is_relative_to(root)
    ):
        raise ValueError("invalid worktree root")
    return root / agent


def check_owned(info, *, directory: bool) -> None:
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.geteuid() or unsafe_write(info):
        raise ValueError("unsafe ownership or permissions")


def check_identity(path: Path, fd: int) -> None:
    info = os.fstat(fd)
    check_owned(info, directory=True)
    current = path.lstat()
    if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
        raise ValueError("directory changed")


def check_source(repo: Path, root_fd: int, git_fd: int) -> None:
    """Validate the same source and metadata directories Git will use."""
    check_identity(repo, root_fd)
    check_identity(repo / ".git", git_fd)
    for fd, name in ((git_fd, "HEAD"), (git_fd, "config"), (root_fd, "config.toml")):
        check_owned(os.stat(name, dir_fd=fd, follow_symlinks=False), directory=False)
    for name in ("objects", "refs", "worktrees"):
        try:
            info = os.stat(name, dir_fd=git_fd, follow_symlinks=False)
        except FileNotFoundError:
            if name == "worktrees":
                continue
            raise
        check_owned(info, directory=True)


def create_destination(path: Path, mode: int = stat.S_IRWXU) -> int:
    """Reserve a new leaf and return its open descriptor to the caller."""
    if path.anchor != "/" or not path.name or ".." in path.parts:
        raise ValueError("invalid destination")
    if mode not in (stat.S_IRWXU, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP):
        raise ValueError("invalid worktree mode")
    fd = os.open("/", DIR_FLAGS)
    try:
        # In a user namespace the filesystem root and sticky /tmp may map to overflowuid.
        system_uid = os.fstat(fd).st_uid
        for index, part in enumerate(path.parts[1:], 1):
            leaf = index == len(path.parts) - 1
            try:
                os.mkdir(part, stat.S_IRWXU, dir_fd=fd)
            except FileExistsError:
                if leaf:
                    raise
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if index >= len(path.parts) - 2:
                check_owned(info, directory=True)
            elif info.st_uid not in (0, system_uid, os.geteuid()) or (
                unsafe_write(info)
                and not (info.st_uid in (0, system_uid) and info.st_mode & stat.S_ISVTX)
            ):
                raise ValueError("unsafe ancestor")
        os.fchmod(fd, mode)
        if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
            raise ValueError("unsafe checkout permissions")
        return os.dup(fd)
    finally:
        os.close(fd)
