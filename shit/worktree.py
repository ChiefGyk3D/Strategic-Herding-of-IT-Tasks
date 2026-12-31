"""Validate a new private worktree. Git execution lives in shit_worktree."""

import os
import re
import stat
from pathlib import Path

from .trust import unsafe_write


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
    if (
        settings.get("mode", "0700") != "0700"
        or root.anchor != "/"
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


def check_source(repo: Path) -> None:
    """Require a trusted main checkout, including Git's metadata and our settings."""
    check_owned(repo.lstat(), directory=True)
    git = repo / ".git"
    check_owned(git.lstat(), directory=True)
    for path in (git / "HEAD", git / "config", repo / "config.toml"):
        check_owned(path.lstat(), directory=False)
    for name in ("objects", "refs", "worktrees"):
        try:
            info = (git / name).lstat()
        except FileNotFoundError:
            if name == "worktrees":
                continue
            raise
        check_owned(info, directory=True)


def create_destination(path: Path) -> None:
    """Walk by descriptor, creating missing directories and declining any existing leaf."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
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
            child = os.open(part, flags, dir_fd=fd)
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
        if stat.S_IMODE(info.st_mode) != stat.S_IRWXU:
            raise ValueError("worktree must be private")
    finally:
        os.close(fd)
