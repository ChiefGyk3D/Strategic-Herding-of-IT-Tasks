"""Confined project storage under `<repo>/.shit/` (docs/threat-model.md, file confinement).

Every access walks the path one component at a time from a directory descriptor with O_NOFOLLOW,
then re-checks the opened descriptor with fstat. A symlink, a hard link, a FIFO, a socket or a
device is refused with exit code 5. Writes replace the file atomically in the same directory.
"""

import contextlib
import errno
import fcntl
import json
import os
import secrets
import stat
import time
from pathlib import Path

from .errors import (
    CONFINEMENT,
    INPUT_LIMIT,
    INTERNAL,
    PRECONDITION,
    ShitError,
)
from .trust import unsafe_write

STORE_NAME = ".shit"
SUBDIRS = ("tasks",)
DEFAULT_LIMIT = 65536
DIR_MODE = 0o700
FILE_MODE = 0o600
LOCK_NAME = "lock"
# Bounded work (issue 54). A directory listing wider than this is refused with exit code 7 instead of being read in full.
MAX_DIR_ENTRIES = 10000
# While the store lock is held, every confined store operation checks this deadline; past it the operation stops
# with exit code 7. A stopped commit is the same state as a crash, which queue recovery already handles.
MAX_HOLD_SECONDS = 60.0

_NOFOLLOW = os.O_NOFOLLOW
_CLOEXEC = os.O_CLOEXEC


PRUNE_MARKER = ".prune-in-progress"


def valid_prune_marker(body):
    """Validate the complete marker format shared by its reader and writer."""
    if not isinstance(body, dict) or not {"pid", "start_utc"} <= body.keys():
        return False
    if body.keys() - {
        "pid",
        "start_utc",
        "boot_id",
        "save_id",
        "outcome",
        "manifest_sha256",
    }:
        return False
    if type(body["pid"]) is not int or body["pid"] <= 0:
        return False
    if not isinstance(body["start_utc"], str) or not body["start_utc"]:
        return False
    if any(not isinstance(body[k], str) for k in ("boot_id", "save_id") if k in body):
        return False
    if "save_id" in body and (
        not body["save_id"]
        or body["save_id"] in (".", "..")
        or "/" in body["save_id"]
        or "\x00" in body["save_id"]
    ):
        return False
    if "manifest_sha256" in body and (
        "save_id" not in body
        or not isinstance(body["manifest_sha256"], str)
        or len(body["manifest_sha256"]) != 64
        or any(c not in "0123456789abcdef" for c in body["manifest_sha256"])
    ):
        return False
    return "outcome" not in body or (body["outcome"] == "partial" and "save_id" in body)


def prune_marker_status(directory, *, locked=False, marker_body=None):
    """Return the marker classification and its pinned identity, without following links."""
    try:
        named = os.stat(PRUNE_MARKER, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return "absent", None
    if (
        not stat.S_ISREG(named.st_mode)
        or named.st_uid != os.getuid()
        or named.st_nlink != 1
        or named.st_size > 4096
    ):
        return "unknown", None
    try:
        fd = os.open(
            PRUNE_MARKER,
            os.O_RDONLY | os.O_NONBLOCK | _NOFOLLOW | _CLOEXEC,
            dir_fd=directory,
        )
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino, info.st_uid, info.st_nlink) != (
                named.st_dev,
                named.st_ino,
                os.getuid(),
                1,
            ) or not stat.S_ISREG(info.st_mode):
                return "unknown", None
            data = os.read(fd, 4097)
        finally:
            os.close(fd)
        if len(data) > 4096:
            return "unknown", None

        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("duplicate key")
                result[key] = value
            return result

        body = json.loads(data, object_pairs_hook=pairs)
        if not valid_prune_marker(body):
            return "unknown", None
        if marker_body is not None:
            marker_body.update(body)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return "unknown", None
    if locked:
        return "stale", (info.st_dev, info.st_ino)
    try:
        lock_fd = os.open(
            ".", os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC, dir_fd=directory
        )
        try:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return "active", None
                return "unknown", None
        finally:
            os.close(lock_fd)
    except OSError:
        return "unknown", None
    return "stale", (info.st_dev, info.st_ino)


def prune_marker_refusal(status, root):
    path = os.path.join(root, PRUNE_MARKER)
    if status == "active":
        message = f"active prune marker: {path} (prune in progress)"
    elif status == "stale":
        message = f"stale prune marker: {path}; recover with shit prune --clear-marker"
    else:
        message = f"unknown prune marker: {path}; inspect and remove manually; shit prune --clear-marker only removes valid stale markers"
    error = ShitError(PRECONDITION)
    error.message = message
    return error


def refuse_prune_marker(directory, root, *, allow=False):
    """Refuse mutations while a prune marker is present on the pinned directory."""
    if not allow:
        status, _ = prune_marker_status(directory)
        if status != "absent":
            raise prune_marker_refusal(status, root)


def _trusted_git_entry(info):
    return info.st_uid == os.getuid() and not unsafe_write(info)


def _open_git_path(path, dirfd=None, *, require_owner=True):
    """Walk a Git directory path from the filesystem root or a pinned admin directory."""
    flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC
    path = Path(path)
    fd = os.open(path.anchor or ".", flags, dir_fd=dirfd)
    try:
        root_uid = os.stat("/").st_uid
        for part in path.parts[int(path.is_absolute()) :]:
            parent = os.fstat(fd)
            sticky = parent.st_uid in (0, root_uid) and parent.st_mode & stat.S_ISVTX
            if parent.st_uid not in (0, root_uid, os.getuid()) or (
                not sticky and unsafe_write(parent)
            ):
                raise ShitError(CONFINEMENT)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if require_owner and not _trusted_git_entry(os.fstat(fd)):
            raise ShitError(CONFINEMENT)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _trusted_head(fd):
    head = os.stat("HEAD", dir_fd=fd, follow_symlinks=False)
    return stat.S_ISREG(head.st_mode) and _trusted_git_entry(head)


def _read_admin_file(name, dirfd):
    """Return the text of a worktree admin file (`gitdir`, `commondir`), read once from one descriptor; ShitError(5) on any problem.

    The file is opened relative to the admin directory descriptor `dirfd`, without following a link and without
    blocking, checked with fstat (regular, user-owned, at most 4096 bytes), and read for at most one byte more
    than the cap. No second pathname lookup follows.
    """
    try:
        fd = os.open(
            name, os.O_RDONLY | _NOFOLLOW | _CLOEXEC | os.O_NONBLOCK, dir_fd=dirfd
        )
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or not _trusted_git_entry(st)
                or st.st_size > 4096
            ):
                raise ShitError(CONFINEMENT)
            data = os.read(fd, 4097)
        finally:
            os.close(fd)
        if len(data) > 4096:
            raise ShitError(CONFINEMENT)
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError, MemoryError):
        raise ShitError(CONFINEMENT) from None


def _is_repo_dir(path, dotgit):
    """True for a real repository or a linked worktree's git directory with HEAD, a `commondir` naming a real repository,
    and a `gitdir` back-pointer naming `dotgit`, the `.git` file that led here.

    The admin directory is opened once; HEAD, `gitdir` and `commondir` are all read through that one descriptor,
    so every check is about the same directory."""
    try:
        afd = _open_git_path(path)
    except (OSError, ValueError):
        return False
    try:
        if _is_git_dir_fd(afd):
            return True
        if not _trusted_head(afd):
            return False
        back = _read_admin_file("gitdir", afd)
        if (
            not back.endswith("\n")
            or back.count("\n") != 1
            or chr(0) in back
            or os.path.realpath(back[:-1]) != os.path.realpath(dotgit)
        ):
            return False
        text = _read_admin_file("commondir", afd)
        if not text.endswith("\n") or text.count("\n") != 1 or chr(0) in text:
            return False
        # A relative commondir is looked up from the admin descriptor, not from a pathname that may have been swapped.
        cfd = _open_git_path(text[:-1], afd)
        try:
            return _is_git_dir_fd(cfd)
        finally:
            os.close(cfd)
    except (OSError, UnicodeDecodeError, RuntimeError, ValueError):
        return False
    finally:
        os.close(afd)


def _gitdir_pointer(candidate, dirfd):
    """Read a `.git` file that must hold exactly one `gitdir: <path>` line naming a regular, user-owned file.

    The file is opened relative to the root descriptor `dirfd`, without following a link."""
    try:
        fd = os.open(
            ".git", os.O_RDONLY | _NOFOLLOW | _CLOEXEC | os.O_NONBLOCK, dir_fd=dirfd
        )
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or not _trusted_git_entry(st)
                or st.st_size > 4096
            ):
                raise ShitError(CONFINEMENT)
            text = os.read(fd, 4097).decode("utf-8")
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError):
        raise ShitError(CONFINEMENT) from None
    if (
        chr(0) in text
        or len(text) > 4096
        or not text.endswith("\n")
        or text.count("\n") != 1
        or not text.startswith("gitdir: ")
    ):
        raise ShitError(CONFINEMENT)
    target = text[len("gitdir: ") : -1]
    if not os.path.isabs(target):
        target = os.path.join(candidate, target)
    return os.path.normpath(target)


def _is_git_dir_fd(gfd):
    """True when the directory descriptor `gfd` is a user-owned git directory (HEAD, objects, refs)."""
    try:
        if not _trusted_git_entry(os.fstat(gfd)):
            return False
        return _trusted_head(gfd) and all(
            stat.S_ISDIR(os.stat(name, dir_fd=gfd, follow_symlinks=False).st_mode)
            for name in ("objects", "refs")
        )
    except OSError:
        return False


def _is_main_git_dir_at(dirfd):
    """True when `.git` below the root descriptor is a real, user-owned git directory (HEAD, objects, refs)."""
    try:
        gfd = os.open(
            ".git", os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC, dir_fd=dirfd
        )
    except OSError:
        return False
    try:
        return _is_git_dir_fd(gfd)
    finally:
        os.close(gfd)


def _repo_marker(candidate, dirfd=None):
    """Return False when the root has no `.git` entry, True for a real repository, else ShitError(5).

    Every lookup of `.git` goes through the root descriptor `dirfd` (opened here from `candidate` when not given),
    so the answer is about the directory that descriptor names. A planted file, empty directory, symlink,
    foreign-owned entry or a gitdir pointer to a non-repository fails closed instead of being walked past.
    The target of a gitdir pointer lies outside the root and is checked by path.
    """
    own = dirfd is None
    if own:
        dirfd = _open_path(candidate)
    try:
        try:
            st = os.stat(".git", dir_fd=dirfd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        except OSError:
            raise ShitError(CONFINEMENT) from None
        if not _trusted_git_entry(os.fstat(dirfd)):
            raise ShitError(CONFINEMENT)
        if stat.S_ISLNK(st.st_mode) or not _trusted_git_entry(st):
            raise ShitError(CONFINEMENT)
        if stat.S_ISDIR(st.st_mode):
            ok = _is_main_git_dir_at(dirfd)
        elif stat.S_ISREG(st.st_mode):
            ok = _is_repo_dir(
                _gitdir_pointer(candidate, dirfd),
                os.path.join(os.path.realpath(candidate), ".git"),
            )
        else:
            raise ShitError(CONFINEMENT)
        if not ok:
            raise ShitError(CONFINEMENT)
        return True
    finally:
        if own:
            os.close(dirfd)


def _open_path(path):
    """Open a directory without following a link, as a handle for descriptor-relative lookups.

    O_PATH needs no read permission, so a search-only ancestor still works."""
    try:
        return _open_git_path(path, require_owner=False)
    except OSError:
        raise ShitError(CONFINEMENT) from None


def open_root(root, identity):
    """Open `root` without following a link and return the descriptor, or ShitError(5) when it is no longer
    the directory discovery validated (a swap between check and use)."""
    try:
        checked = _open_git_path(root, require_owner=False)
        try:
            fd = os.open(
                ".", os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC, dir_fd=checked
            )
        finally:
            os.close(checked)
    except FileNotFoundError:
        raise ShitError(PRECONDITION) from None
    except OSError:
        raise ShitError(CONFINEMENT) from None
    st = os.fstat(fd)
    if identity is not None and (st.st_dev, st.st_ino) != tuple(identity):
        os.close(fd)
        raise ShitError(CONFINEMENT)
    return fd


def discover_root_identity(start, ceiling=None):
    """Return (root, (st_dev, st_ino)): the nearest directory at or above `start` holding a real repository
    marker, with the identity recorded at discovery so a later open can detect a swap.

    The walk never goes above `ceiling` when one is given.
    """
    here = Path(os.path.realpath(start))
    top = Path(os.path.realpath(ceiling)) if ceiling is not None else None
    for candidate in (here, *here.parents):
        fd = _open_path(
            str(candidate)
        )  # one descriptor: the identity and the marker are about the same inode
        try:
            if _repo_marker(str(candidate), fd):
                st = os.fstat(fd)
                return candidate, (st.st_dev, st.st_ino)
        finally:
            os.close(fd)
        if candidate == top:
            break
    raise ShitError(PRECONDITION)


def discover_root(start, ceiling=None):
    """Return the nearest directory at or above `start` that holds a real repository marker."""
    return discover_root_identity(start, ceiling)[0]


def _os_error(exc):
    """Map an OSError to a stable code without carrying its text."""
    if exc.errno in (
        errno.ELOOP,
        errno.ENOTDIR,
        errno.EISDIR,
        errno.ENXIO,
        errno.EMLINK,
    ):
        return ShitError(CONFINEMENT)
    if exc.errno == errno.ENOENT:
        return ShitError(PRECONDITION)
    return ShitError(INTERNAL)


def bounded_names(fd, limit=None):
    """Return the entry names of the directory descriptor `fd`, read lazily; more than `limit` is exit code 7.

    The listing stops at the first name past the limit, so a hostile wide directory costs `limit + 1` entries."""
    limit = MAX_DIR_ENTRIES if limit is None else limit
    names = []
    try:
        with os.scandir(fd) as it:
            for entry in it:
                if len(names) >= limit:
                    raise ShitError(INPUT_LIMIT)
                names.append(entry.name)
    except OSError:
        raise ShitError(INTERNAL) from None
    return names


class Project:
    def __init__(self, repo_path, store_fd, root_fd=None):
        # `_root_fd` is the one validated root handle of the command: opened once (no link followed, identity
        # compared with discovery's) and used for everything under the root. `repo` is a label, never reopened.
        self.repo = repo_path
        self._root_fd = root_fd
        self._root = os.path.realpath(os.path.join(repo_path, STORE_NAME))
        self._fd = store_fd
        self._lock_fd = None
        self._deadline = None

    # -- creation and opening -------------------------------------------------

    @classmethod
    def _open_store(cls, repo, create, identity=None):
        repo = Path(os.path.realpath(repo))
        repo_fd = open_root(
            repo, identity
        )  # no link followed; with `identity`, a swapped root is exit code 5
        try:
            # The marker is checked again on this handle, so `.shit` is never created in a directory
            # that stopped being a repository after discovery.
            if not _repo_marker(str(repo), repo_fd):
                raise ShitError(PRECONDITION)
            if create:
                try:
                    os.mkdir(STORE_NAME, DIR_MODE, dir_fd=repo_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise _os_error(exc) from None
            try:
                fd = os.open(
                    STORE_NAME,
                    os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC,
                    dir_fd=repo_fd,
                )
            except OSError as exc:
                raise _os_error(exc) from None
        except BaseException:
            os.close(repo_fd)
            raise
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            os.close(fd)
            os.close(repo_fd)
            raise ShitError(CONFINEMENT)
        return cls(repo, fd, repo_fd)

    @classmethod
    def init(cls, repo, identity=None):
        """Create `.shit/` and its subdirectories, forcing mode 0700 on each (existing ones too)."""
        proj = cls._open_store(repo, create=True, identity=identity)
        try:
            refuse_prune_marker(proj._fd, proj._root)
            os.fchmod(proj._fd, stat.S_IRWXU)  # == DIR_MODE (0o700)
            for sub in SUBDIRS:
                try:
                    os.mkdir(sub, DIR_MODE, dir_fd=proj._fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise _os_error(exc) from None
                fd = proj._walk((sub,))
                try:
                    os.fchmod(fd, stat.S_IRWXU)
                except OSError as exc:
                    raise _os_error(exc) from None
                finally:
                    proj._close(fd)
            lock = os.open(
                LOCK_NAME,
                os.O_WRONLY | os.O_CREAT | _NOFOLLOW | _CLOEXEC,
                FILE_MODE,
                dir_fd=proj._fd,
            )
            os.close(
                lock
            )  # created here so that locking never has to create it (see `locked`)
        except OSError as exc:
            proj.close()
            raise _os_error(exc) from None
        except BaseException:
            proj.close()
            raise
        return proj

    @classmethod
    def open(cls, repo, identity=None):
        return cls._open_store(repo, create=False, identity=identity)

    def close(self):
        if self._lock_fd is not None:
            self._close(self._lock_fd)
            self._lock_fd = None
        if self._fd is not None:
            self._close(self._fd)
            self._fd = None
        if self._root_fd is not None:
            self._close(self._root_fd)
            self._root_fd = None

    def dup_root(self):
        """A new descriptor for the validated root; the caller closes it."""
        return os.dup(self._root_fd)

    def root_read(self, rel, limit):
        """Read a regular, single-link file below the validated root (at most `limit` + 1 bytes), or None if absent.

        Every component is opened from the root handle with O_NOFOLLOW; the final file is checked with fstat."""
        parts = rel.split("/")
        if chr(0) in rel or any(part in ("", ".", "..") for part in parts):
            raise ShitError(CONFINEMENT)
        fd = os.dup(self._root_fd)
        try:
            for part in parts[:-1]:
                nxt = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC, dir_fd=fd
                )
                os.close(fd)
                fd = nxt
            leaf = os.open(
                parts[-1], os.O_RDONLY | os.O_NONBLOCK | _NOFOLLOW | _CLOEXEC, dir_fd=fd
            )
        except FileNotFoundError:
            return None
        except OSError:
            raise ShitError(CONFINEMENT) from None
        finally:
            os.close(fd)
        try:
            st = os.fstat(leaf)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid != os.getuid()
            ):
                raise ShitError(CONFINEMENT)
            data = b""
            while len(data) <= limit:
                more = os.read(leaf, limit + 1 - len(data))
                if not more:
                    break
                data += more
            return data
        except (OSError, MemoryError):
            raise ShitError(CONFINEMENT) from None
        finally:
            os.close(leaf)

    @staticmethod
    def _close(fd):
        with contextlib.suppress(OSError):
            os.close(fd)

    # -- path handling --------------------------------------------------------

    def _split(self, rel):
        """Split a store-relative path into safe components, or raise ShitError(5)."""
        if (
            not isinstance(rel, str)
            or rel == ""
            or "\x00" in rel
            or rel.startswith("/")
        ):
            raise ShitError(CONFINEMENT)
        parts = rel.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ShitError(CONFINEMENT)
        # Defense in depth: the lexical path must also resolve inside the real store root.
        resolved = os.path.realpath(os.path.join(self._root, *parts))
        if os.path.commonpath([self._root, resolved]) != self._root:
            raise ShitError(CONFINEMENT)
        return parts

    def check_deadline(self):
        """Exit code 7 when the lock-hold deadline has passed. Free of effect while no lock is held."""
        if self._deadline is not None and time.monotonic() >= self._deadline:
            raise ShitError(INPUT_LIMIT)

    def _walk(self, dir_parts):
        """Open the directory named by `dir_parts` below the store, refusing symlinks. Caller closes."""
        self.check_deadline()
        fd = os.dup(self._fd)
        try:
            for part in dir_parts:
                try:
                    nxt = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC,
                        dir_fd=fd,
                    )
                except OSError as exc:
                    raise _os_error(exc) from None
                os.close(fd)
                fd = nxt
            return fd
        except BaseException:
            os.close(fd)
            raise

    def check_repo_target(self, parts):
        """Refuse an apply target whose existing repository path is aliased or not a plain path.

        Existing directory positions must be real directories. An existing final file must be regular and have one
        link. A missing component ends the walk: every later component is necessarily a non-existing tail.
        """
        fd = os.dup(self._root_fd)
        try:
            for index, part in enumerate(parts):
                self.check_deadline()
                try:
                    st = os.stat(part, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    return
                except OSError as exc:
                    raise _os_error(exc) from None
                final = index == len(parts) - 1
                if final:
                    if stat.S_ISREG(st.st_mode):
                        if st.st_nlink != 1:
                            raise ShitError(CONFINEMENT)
                    elif not stat.S_ISDIR(st.st_mode):
                        raise ShitError(CONFINEMENT)
                    return
                if not stat.S_ISDIR(st.st_mode):
                    raise ShitError(CONFINEMENT)
                try:
                    nxt = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC,
                        dir_fd=fd,
                    )
                except OSError as exc:
                    raise _os_error(exc) from None
                os.close(fd)
                fd = nxt
        finally:
            self._close(fd)

    def _stat_leaf(self, dirfd, name, links=1):
        """lstat the leaf: None when absent, else its stat result after type and link checks."""
        try:
            st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise _os_error(exc) from None
        self._check_regular(st, links)
        return st

    @staticmethod
    def _check_regular(st, links=1):
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != links:
            raise ShitError(CONFINEMENT)

    # -- reading and writing --------------------------------------------------

    def read(self, rel, limit=DEFAULT_LIMIT, links=1):
        """Read a regular file. `links` is the link count it must have: 2 only for a proven publication pair."""
        parts = self._split(rel)
        dirfd = self._walk(parts[:-1])
        try:
            before = (
                self._stat_leaf(dirfd, parts[-1])
                if links == 1
                else self._stat_leaf(dirfd, parts[-1], links)
            )
            if before is None:
                raise ShitError(PRECONDITION)
            try:
                fd = os.open(
                    parts[-1],
                    os.O_RDONLY | os.O_NONBLOCK | _NOFOLLOW | _CLOEXEC,
                    dir_fd=dirfd,
                )
            except OSError as exc:
                raise _os_error(exc) from None
        finally:
            self._close(dirfd)
        try:
            after = os.fstat(fd)
            self._check_regular(after, links)
            if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                raise ShitError(CONFINEMENT)
            chunks, total = [], 0
            while True:
                chunk = os.read(fd, min(65536, limit + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise ShitError(INPUT_LIMIT)
            return b"".join(chunks)
        except OSError:
            raise ShitError(INTERNAL) from None
        finally:
            self._close(fd)

    def write_atomic(self, rel, data, limit=DEFAULT_LIMIT):
        """Replace `rel` with `data` via a temp file in the same directory (fsync then rename)."""
        refuse_prune_marker(self._fd, self._root)
        parts = self._split(rel)
        if len(data) > limit:
            raise ShitError(INPUT_LIMIT)
        dirfd = self._walk(parts[:-1])
        tmp = f".tmp-{secrets.token_hex(8)}"
        created = False
        try:
            self._stat_leaf(dirfd, parts[-1])
            try:
                fd = os.open(
                    tmp,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC,
                    FILE_MODE,
                    dir_fd=dirfd,
                )
            except OSError as exc:
                raise _os_error(exc) from None
            created = True
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view) :]
                os.fsync(fd)
            finally:
                self._close(fd)
            os.rename(tmp, parts[-1], src_dir_fd=dirfd, dst_dir_fd=dirfd)
            created = False
            os.fsync(dirfd)
        except ShitError:
            raise
        except OSError:
            raise ShitError(INTERNAL) from None
        finally:
            if created:
                with contextlib.suppress(OSError):
                    os.unlink(tmp, dir_fd=dirfd)
            self._close(dirfd)

    def size(self, rel):
        """Byte size of the regular single-link file `rel`, or 0 when it does not exist."""
        parts = self._split(rel)
        dirfd = self._walk(parts[:-1])
        try:
            st = self._stat_leaf(dirfd, parts[-1])
            return 0 if st is None else st.st_size
        finally:
            self._close(dirfd)

    def append(self, rel, data, limit=None, owner_only=False):
        """Append `data` to a regular single-link file, creating it with mode 0600.

        With `limit`, an append that would make the file longer than `limit` is refused before any byte is written."""
        refuse_prune_marker(self._fd, self._root)
        parts = self._split(rel)
        dirfd = self._walk(parts[:-1])
        try:
            self._stat_leaf(dirfd, parts[-1])
            try:
                fd = os.open(
                    parts[-1],
                    os.O_WRONLY
                    | os.O_APPEND
                    | os.O_CREAT
                    | os.O_NONBLOCK
                    | _NOFOLLOW
                    | _CLOEXEC,
                    FILE_MODE,
                    dir_fd=dirfd,
                )
            except OSError as exc:
                raise _os_error(exc) from None
            try:
                after = os.fstat(fd)
                self._check_regular(after)
                if owner_only and after.st_mode & 0o077:
                    raise ShitError(CONFINEMENT)
                if limit is not None and after.st_size + len(data) > limit:
                    raise ShitError(INPUT_LIMIT)
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view) :]
                os.fsync(fd)
            except OSError:
                raise ShitError(INTERNAL) from None
            finally:
                self._close(fd)
        finally:
            self._close(dirfd)

    def ensure_dir(self, name):
        """Create the single-component directory `name` below the store (mode 0700) if it is absent."""
        refuse_prune_marker(self._fd, self._root)
        parts = self._split(name)
        if len(parts) != 1:
            raise ShitError(CONFINEMENT)
        try:
            os.mkdir(name, DIR_MODE, dir_fd=self._fd)
        except FileExistsError:
            pass
        except OSError as exc:
            raise _os_error(exc) from None
        self._close(self._walk(parts))

    def list_dir(self, name):
        """Return the sorted entry names of the single-component directory `name` below the store."""
        parts = self._split(name)
        if len(parts) != 1:
            raise ShitError(CONFINEMENT)
        fd = self._walk(parts)
        try:
            return sorted(bounded_names(fd))
        except OSError:
            raise ShitError(INTERNAL) from None
        finally:
            self._close(fd)

    def create_exclusive(self, rel, data, limit=DEFAULT_LIMIT):
        """Create `rel` with `data` only if it does not exist; return False when something is already there.

        The content is written to a temp file and hard-linked into place, so the file appears complete or
        not at all, and an existing entry (even a symlink) is never opened or followed.
        """
        refuse_prune_marker(self._fd, self._root)
        parts = self._split(rel)
        if len(data) > limit:
            raise ShitError(INPUT_LIMIT)
        dirfd = self._walk(parts[:-1])
        tmp = f".tmp-{secrets.token_hex(8)}"
        created = False
        try:
            try:
                fd = os.open(
                    tmp,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC,
                    FILE_MODE,
                    dir_fd=dirfd,
                )
            except OSError as exc:
                raise _os_error(exc) from None
            created = True
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view) :]
                os.fsync(fd)
            finally:
                self._close(fd)
            try:
                os.link(
                    tmp,
                    parts[-1],
                    src_dir_fd=dirfd,
                    dst_dir_fd=dirfd,
                    follow_symlinks=False,
                )
            except FileExistsError:
                return False
            os.unlink(tmp, dir_fd=dirfd)
            created = False
            os.fsync(dirfd)
            return True
        except ShitError:
            raise
        except OSError:
            raise ShitError(INTERNAL) from None
        finally:
            if created:
                with contextlib.suppress(OSError):
                    os.unlink(tmp, dir_fd=dirfd)
            self._close(dirfd)

    def publication_pairs(self, name):
        """Read-only: the `(temp name, sibling name)` pairs an interrupted exclusive publication left in `name`.

        An exact pair is a `.tmp-` regular file with two links whose other link is one non-temp sibling in the same
        directory. Returns [] when the directory is absent. Nothing is written."""
        parts = self._split(name)
        if len(parts) != 1:
            raise ShitError(CONFINEMENT)
        try:
            fd = self._walk(parts)
        except ShitError as exc:
            if exc.code == PRECONDITION:
                return []
            raise
        try:
            names = bounded_names(fd)
            seen, temps = {}, []
            for entry in names:
                try:
                    st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 2:
                    seen.setdefault((st.st_dev, st.st_ino), []).append(entry)
                    if entry.startswith(".tmp-"):
                        temps.append((entry, (st.st_dev, st.st_ino)))
            out = []
            for tmp, key in temps:
                group = seen[key]
                other = [n for n in group if n != tmp]
                if (
                    len(group) == 2
                    and len(other) == 1
                    and not other[0].startswith(".tmp-")
                ):
                    out.append((tmp, other[0]))
            return sorted(out)
        except OSError:
            raise ShitError(INTERNAL) from None
        finally:
            self._close(fd)

    def finish_publications(self, name):
        """Remove the temp name of each exact pair (`publication_pairs`). Caller holds the lock."""
        refuse_prune_marker(self._fd, self._root)
        pairs = self.publication_pairs(name)
        if not pairs:
            return
        fd = self._walk(self._split(name))
        try:
            for tmp, _sibling in pairs:
                os.unlink(tmp, dir_fd=fd)
            os.fsync(fd)
        except OSError:
            raise ShitError(INTERNAL) from None
        finally:
            self._close(fd)

    def exists(self, rel):
        parts = self._split(rel)
        dirfd = self._walk(parts[:-1])
        try:
            return self._stat_leaf(dirfd, parts[-1]) is not None
        finally:
            self._close(dirfd)

    def remove(self, rel):
        refuse_prune_marker(self._fd, self._root)
        parts = self._split(rel)
        dirfd = self._walk(parts[:-1])
        try:
            if self._stat_leaf(dirfd, parts[-1]) is None:
                return
            try:
                os.unlink(parts[-1], dir_fd=dirfd)
                os.fsync(dirfd)
            except OSError:
                raise ShitError(INTERNAL) from None
        finally:
            self._close(dirfd)

    # -- locking --------------------------------------------------------------

    @property
    def holds_lock(self):
        return self._lock_fd is not None

    @contextlib.contextmanager
    def locked(self, timeout=5.0, create=False, hold=None):
        """Hold the store's exclusive advisory lock. Contention past `timeout` is exit code 1.

        `create` lets a write-capable caller create a missing `lock` file (a content-free file, a state-independent
        step; `init` normally created it already). A read-only caller leaves a missing file missing.

        The lock is taken on a fresh descriptor of the store directory itself: a descriptor, not a pathname, so
        unlinking or replacing the `lock` file cannot admit a second holder. The `lock` file is still opened and
        checked (a special file there is refused) but exclusion does not depend on it.

        `hold` (default `MAX_HOLD_SECONDS`) bounds how long the lock may be used: past it, every confined store
        operation raises exit code 7 (`check_deadline`), so a slow or hostile tree cannot pin the lock forever.
        """
        if create:
            refuse_prune_marker(self._fd, self._root)
        if self._lock_fd is not None:
            raise ShitError(INTERNAL)
        flags = (
            os.O_RDWR
            | os.O_NONBLOCK
            | _NOFOLLOW
            | _CLOEXEC
            | (os.O_CREAT if create else 0)
        )
        try:
            check = os.open(LOCK_NAME, flags, FILE_MODE, dir_fd=self._fd)
        except FileNotFoundError:
            check = None
        except OSError as exc:
            raise _os_error(exc) from None
        if check is not None:
            try:
                self._check_regular(os.fstat(check))
            finally:
                self._close(check)
        try:
            fd = os.open(
                ".",
                os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC,
                dir_fd=self._fd,
            )
        except OSError as exc:
            raise _os_error(exc) from None
        try:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if (
                        exc.errno not in (errno.EWOULDBLOCK, errno.EAGAIN)
                        or time.monotonic() >= deadline
                    ):
                        raise ShitError(INTERNAL) from None
                    time.sleep(0.02)
            try:
                attached = os.stat(
                    STORE_NAME, dir_fd=self._root_fd, follow_symlinks=False
                )
                pinned = os.fstat(fd)
            except OSError:
                raise ShitError(PRECONDITION) from None
            if not stat.S_ISDIR(attached.st_mode) or (
                attached.st_dev,
                attached.st_ino,
            ) != (pinned.st_dev, pinned.st_ino):
                raise ShitError(PRECONDITION)
        except BaseException:
            self._close(fd)
            raise
        self._lock_fd = fd
        self._deadline = time.monotonic() + (MAX_HOLD_SECONDS if hold is None else hold)
        try:
            yield
        finally:
            self._deadline = None
            self._lock_fd = None
            self._close(fd)
