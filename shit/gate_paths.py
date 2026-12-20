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


_REOPEN_FLAGS = frozenset(
    mode | extra
    for mode in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR)
    for extra in (0, os.O_APPEND)
)


def _fold(name):
    return unicodedata.normalize("NFC", name).casefold()


def root_identity(root):
    """(st_dev, st_ino) of the root; a symlinked or missing root is refused."""
    try:
        fd = os.open(os.fspath(root), _DIR)
    except (OSError, TypeError, ValueError):
        raise PathError("bad-root") from None
    try:
        info = os.fstat(fd)
        return (info.st_dev, info.st_ino)
    finally:
        os.close(fd)


def open_directory(absolute, *, outside_checkout=False):
    """Open an absolute directory path component by component with no symlink anywhere on it."""
    if type(absolute) is not str or not absolute.startswith("/"):
        raise PathError("bad-directory")
    names = [part for part in absolute.split("/") if part]
    if any(part in (".", "..") for part in names):
        raise PathError("bad-directory")
    cur = os.open("/", _DIR & ~os.O_NOFOLLOW)
    try:
        for part in [*names, None]:
            if outside_checkout:
                try:
                    os.stat(".git", dir_fd=cur, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise OSError("record path inside checkout")
            if part is None:
                break
            nxt = os.open(part, _DIR, dir_fd=cur)
            os.close(cur)
            cur = nxt
    except OSError:
        os.close(cur)
        raise PathError("bad-directory") from None
    return cur


class Walk:
    """Identities of the existing components of a path, the missing tail and the pinned handles.

    With pin: `dir_fd` is the parent directory and `name` the last component. When the last
    component exists it is also held open in `fd` (a read-only identity handle). Act through
    `fd`, `reopen` (checks the inode is still the pinned one) or `create` (O_EXCL, new file
    only); never by path name.
    """

    __slots__ = ("dir_fd", "fd", "ids", "name", "relative", "tail")

    def __init__(self, ids, tail, relative, dir_fd, name, fd=None):
        self.ids, self.tail = tuple(ids), tuple(tail)
        self.relative, self.dir_fd, self.name, self.fd = relative, dir_fd, name, fd

    def same_as(self, other):
        return self.ids == other.ids and self.tail == other.tail

    def reopen(self, flags):
        """Open the existing target again; refuse if it is no longer the pinned inode.

        Only an access mode (O_RDONLY, O_WRONLY, O_RDWR), optionally with O_APPEND, is accepted.
        Anything else (O_TRUNC, O_CREAT, O_EXCL, O_DIRECTORY, unknown bits) is refused before
        opening, so the open has no side effect on a file swapped in after classification.
        Truncate through `truncate`, which works on the verified descriptor.
        """
        if self.fd is None or self.dir_fd is None:
            raise PathError("no-target")
        if type(flags) is not int or flags not in _REOPEN_FLAGS:
            raise PathError("bad-flags")
        fd = os.open(
            self.name,
            flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=self.dir_fd,
        )
        try:
            self._verify(fd)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _verify(self, fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != self.ids[-1] or not _plain_mode(info.st_mode):
            raise PathError("changed")

    def truncate(self, fd, length=0):
        """Truncate the pinned regular file through a descriptor, after checking it is that inode."""
        if type(length) is not int or length < 0:
            raise PathError("bad-length")
        self._verify(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PathError("not-a-file")
        os.ftruncate(fd, length)

    def create(self, flags=os.O_WRONLY, mode=0o600):
        """Create the missing target exclusively in the pinned parent directory."""
        if self.fd is not None or self.dir_fd is None or not self.tail:
            raise PathError("no-target")
        return os.open(
            self.name,
            flags | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
            dir_fd=self.dir_fd,
        )

    def close(self):
        fd, dir_fd, self.fd, self.dir_fd = self.fd, self.dir_fd, None, None
        for item in (fd, dir_fd):
            if item is not None:
                os.close(item)


def _plain_mode(mode):
    return stat.S_ISREG(mode) or stat.S_ISDIR(mode)


def walk(root, parts, *, pin, root_id=None):
    """Walk parts (already normalized, non-empty) below root without following symlinks.

    The root itself is opened without following a symlink and, when root_id is given, must still
    have that identity. With pin, the parent directory of the last component stays open in
    `dir_fd`, an existing last component is opened into `fd` (only a regular file or directory is
    allowed) and a missing parent is refused; without pin nothing is kept open and any number of
    names may be missing.
    """
    try:
        root_fd = os.open(os.fspath(root), _DIR)
    except (OSError, TypeError, ValueError):
        raise PathError("bad-root") from None
    cur, final_fd, keep = root_fd, None, False
    try:
        info = os.fstat(cur)
        ids = [(info.st_dev, info.st_ino)]
        if root_id is not None and ids[0] != root_id:
            raise PathError("root-changed")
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
                if pin:
                    if not _plain_mode(st.st_mode):
                        raise PathError("special")
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                    final_fd = os.open(name, flags, dir_fd=cur)
                    held = os.fstat(final_fd)
                    if (held.st_dev, held.st_ino) != ids[-1] or not _plain_mode(
                        held.st_mode
                    ):
                        raise PathError("changed")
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
            final_fd,
        )
        keep = pin
        return result
    except OSError:
        raise PathError("unresolvable") from None
    finally:
        if not keep:
            os.close(cur)
            if final_fd is not None:
                os.close(final_fd)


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
