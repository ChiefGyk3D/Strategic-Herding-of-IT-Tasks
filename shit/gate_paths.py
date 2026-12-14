"""Guard path identity: walk without following symlinks, compare by (st_dev, st_ino), pin the parent.

A request is matched against protected paths by filesystem identity, never by spelling, so hard
links, directory aliases and (on case-insensitive filesystems) case or Unicode aliases of an
existing path are caught. For a name that does not exist yet, identity is that of the nearest
existing ancestor plus the missing names, compared Unicode-normalized and case-folded (this
over-gates on case-sensitive filesystems, which is the safe direction). Any symlink on the path is
refused. The parent directory is held open so the executor can act through the pinned handle.
"""

import os
import stat
import unicodedata


class PathError(Exception):
    """A content-free path refusal."""


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _fold(name):
    return unicodedata.normalize("NFC", name).casefold()


class Walk:
    """Identities of the existing components of a path, the missing tail and the pinned parent."""

    __slots__ = ("dir_fd", "ids", "name", "relative", "tail")

    def __init__(self, ids, tail, relative, dir_fd, name):
        self.ids, self.tail = tuple(ids), tuple(tail)
        self.relative, self.dir_fd, self.name = relative, dir_fd, name

    def same_as(self, other):
        return self.ids == other.ids and self.tail == other.tail

    def close(self):
        fd, self.dir_fd = self.dir_fd, None
        if fd is not None:
            os.close(fd)


def walk(root, parts, *, pin):
    """Walk parts (already normalized, non-empty) below root without following symlinks.

    With pin, the parent directory of the last component stays open in `dir_fd` and a missing
    parent is refused; without it nothing is kept open and any number of names may be missing.
    """
    try:
        root_fd = os.open(os.fspath(root), _DIR & ~os.O_NOFOLLOW)
    except (OSError, TypeError, ValueError):
        raise PathError("bad-root") from None
    cur = root_fd
    keep = False
    try:
        info = os.fstat(cur)
        ids = [(info.st_dev, info.st_ino)]
        tail = ()
        for index, name in enumerate(parts):
            last = index == len(parts) - 1
            try:
                st = os.stat(name, dir_fd=cur, follow_symlinks=False)
            except FileNotFoundError:
                tail = tuple(parts[index:])
                break
            if stat.S_ISLNK(st.st_mode):
                raise PathError("symlink")
            ids.append((st.st_dev, st.st_ino))
            if last:
                break
            nxt = os.open(name, _DIR, dir_fd=cur)
            if (os.fstat(nxt).st_dev, os.fstat(nxt).st_ino) != ids[-1]:
                os.close(nxt)
                raise PathError("changed")
            os.close(cur)
            cur = nxt
        if pin and len(tail) > 1:
            raise PathError("missing-parent")
        result = Walk(
            ids,
            tuple(_fold(n) for n in tail),
            "/".join(parts),
            cur if pin else None,
            parts[-1],
        )
        keep = pin
        return result
    except OSError:
        raise PathError("unresolvable") from None
    finally:
        if not keep:
            os.close(cur)


def matches(request, protected):
    """True when request equals, lies inside, or is a parent of protected (by identity)."""
    if not protected.tail and protected.ids[-1] in request.ids:
        return True  # request is the protected path or inside it
    if not request.tail and request.ids[-1] in protected.ids:
        return True  # request is the protected path or a parent of it
    if request.ids[-1] == protected.ids[-1] and request.tail and protected.tail:
        short = min(len(request.tail), len(protected.tail))
        return request.tail[:short] == protected.tail[:short]
    return False


def parts_of(normalized):
    return tuple(normalized.rstrip("/").split("/"))
