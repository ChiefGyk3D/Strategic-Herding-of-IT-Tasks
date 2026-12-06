"""Build a confined, read-only inventory of a project store."""

import os
import stat
from dataclasses import dataclass

from . import project


@dataclass(frozen=True)
class Entry:
    path: str
    size: int
    directory: bool
    device: int
    inode: int


class UnsafeEntry(Exception):
    """A store entry cannot safely be included in a prune plan."""


def plan(root_fd):
    """Inventory without following links; reject anything other than files and directories."""
    entries = []

    def walk(fd, prefix):
        for name in sorted(project.bounded_names(fd)):
            path = f"{prefix}/{name}" if prefix else name
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
                try:
                    current = os.fstat(child)
                    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                        raise UnsafeEntry(path)
                    entries.append(Entry(path, 0, True, info.st_dev, info.st_ino))
                    walk(child, path)
                finally:
                    os.close(child)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                entries.append(
                    Entry(path, info.st_size, False, info.st_dev, info.st_ino)
                )
            else:
                raise UnsafeEntry(path)

    walk(root_fd, "")
    return entries
