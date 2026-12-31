"""Build a confined, read-only inventory of a project store."""

import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from . import project, store
from .trust import unsafe_write


@dataclass(frozen=True)
class Entry:
    path: str
    size: int
    directory: bool
    device: int
    inode: int


class UnsafeEntry(Exception):
    """A store entry cannot safely be included in a prune plan."""


MAX_ENTRIES = 200_000
MAX_DEPTH = 64
MAX_SOURCE_BYTES = 8 * 1024**3
MAX_SNAPSHOT_BYTES = 8 * 1024**3
SPACE_MARGIN = 64 * 1024**2
MAX_DELETE_OPERATIONS = 3 * MAX_ENTRIES + 2
MARKER = ".prune-in-progress"


@contextlib.contextmanager
def _prune_marker(directory):
    fd = os.open(
        MARKER,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=directory,
    )
    marker = {
        "fd": fd,
        "present": True,
        "deletion_started": False,
        "removal_succeeded": False,
        "store_removed": False,
    }
    try:
        body = {
            "pid": int(os.readlink("/proc/self")),
            "start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
                body["boot_id"] = stream.read(128).strip()
        except OSError:
            pass
        marker["body"] = body
        _write_marker(marker, directory)
        yield marker
    finally:
        try:
            if marker["deletion_started"] and not marker["store_removed"]:
                if marker["present"]:
                    try:
                        _check_marker(marker, directory)
                        marker["body"]["outcome"] = "partial"
                        _write_marker(marker, directory)
                    except (OSError, ValueError):
                        pass
                print(
                    f"shit: saved copy: {_escape(marker.get('saved', 'unknown'))}; "
                    "inspect the remainder before running shit prune --clear-marker",
                    file=sys.stderr,
                )
            else:
                _remove_marker(marker, directory)
        finally:
            os.close(marker["fd"])


def _write_marker(marker, directory):
    if not project.valid_prune_marker(marker["body"]):
        raise ValueError("invalid prune marker")
    data = json.dumps(marker["body"], sort_keys=True).encode() + b"\n"
    os.lseek(marker["fd"], 0, os.SEEK_SET)
    os.ftruncate(marker["fd"], 0)
    while data:
        written = os.write(marker["fd"], data)
        if not written:
            raise OSError("marker write failed")
        data = data[written:]
    os.fsync(marker["fd"])
    os.fsync(directory)


def _remove_marker(marker, directory):
    if marker["present"]:
        _check_marker(marker, directory)
        os.unlink(MARKER, dir_fd=directory)
        marker["present"] = False
        os.fsync(directory)


def _check_marker(marker, directory):
    pinned = os.fstat(marker["fd"])
    current = os.stat(MARKER, dir_fd=directory, follow_symlinks=False)
    if (pinned.st_dev, pinned.st_ino) != (current.st_dev, current.st_ino):
        raise ValueError("prune marker changed")


MOUNTINFO_PATH = "/proc/self/mountinfo"
MAX_MOUNTINFO_BYTES = 8 * 1024 * 1024


def _check_mountinfo(text, root, store_path):
    """Refuse nested mounts and changes in mount identity below the root."""
    mounts = []
    ids = set()
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) < 10 or "-" not in fields[6:]:
            raise ValueError("invalid mountinfo")
        separator = fields.index("-", 6)
        if (
            separator + 3 >= len(fields)
            or not fields[0].isdigit()
            or not fields[1].isdigit()
        ):
            raise ValueError("invalid mountinfo")
        if fields[0] in ids or not re.fullmatch(r"[0-9]+:[0-9]+", fields[2]):
            raise ValueError("invalid mountinfo")
        ids.add(fields[0])

        def decode(value):
            if re.search(r"\\(?![0-7]{3})", value):
                raise ValueError("invalid mountinfo escape")
            return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)

        mount = decode(fields[4])
        if not mount.startswith("/") or os.path.normpath(mount) != mount:
            raise ValueError("invalid mount point")
        mounts.append((fields[0], mount))
    if not mounts:
        raise ValueError("empty mountinfo")

    def covering(path):
        candidates = [
            (len(point), mid)
            for mid, point in mounts
            if path == point or path.startswith(point.rstrip("/") + "/")
        ]
        if not candidates:
            raise ValueError("mountinfo does not cover project")
        return max(candidates)[1]

    if any(
        point == store_path or point.startswith(store_path + "/") for _, point in mounts
    ):
        raise ValueError("mount in project store")
    if covering(root) != covering(store_path):
        raise ValueError("store mount differs from project root")


def _check_mounts(root, store_path):
    fd = os.open(MOUNTINFO_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("mountinfo is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_MOUNTINFO_BYTES + 1)
        if len(data) > MAX_MOUNTINFO_BYTES:
            raise ValueError("mountinfo exceeds limit")
        _check_mountinfo(
            data.decode(sys.getfilesystemencoding(), sys.getfilesystemencodeerrors()),
            root,
            store_path,
        )
    finally:
        os.close(fd)


def plan(root_fd, check=None, deadline=None, *, exclude_marker=False):
    """Inventory iteratively without following links, subject to global limits."""
    os.lseek(root_fd, 0, os.SEEK_SET)
    entries = Plan(root_fd)
    root_device = os.fstat(root_fd).st_dev
    total = 0
    stack = [(os.dup(root_fd), "", 0)]
    try:
        while stack:
            if deadline is not None:
                deadline()
            fd, prefix, depth = stack.pop()
            try:
                if check is not None:
                    check(fd, prefix)
                for name in sorted(project.bounded_names(fd), reverse=True):
                    if exclude_marker and not prefix and name == MARKER:
                        continue
                    if deadline is not None:
                        deadline()
                    path = f"{prefix}/{name}" if prefix else name
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if info.st_dev != root_device:
                        raise UnsafeEntry(path)
                    if len(entries) >= MAX_ENTRIES:
                        raise ValueError("inventory exceeds entry limit")
                    if depth + 1 > MAX_DEPTH:
                        raise ValueError("inventory exceeds depth limit")
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(
                            name,
                            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=fd,
                        )
                        try:
                            current = os.fstat(child)
                            if (current.st_dev, current.st_ino) != (
                                info.st_dev,
                                info.st_ino,
                            ):
                                raise UnsafeEntry(path)
                            stack.append((child, path, depth + 1))
                        except BaseException:
                            os.close(child)
                            raise
                        entries.append(Entry(path, 0, True, info.st_dev, info.st_ino))
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        total += info.st_size
                        if total > MAX_SOURCE_BYTES:
                            raise ValueError("inventory exceeds source byte limit")
                        entries.append(
                            Entry(path, info.st_size, False, info.st_dev, info.st_ino)
                        )
                    else:
                        raise UnsafeEntry(path)
            finally:
                os.close(fd)
    finally:
        for fd, _, _ in stack:
            os.close(fd)
    # Parents must precede children when saving.
    entries.sort(key=lambda entry: (entry.path.count("/"), entry.path))
    return entries


# Bound each copied file and SQLite snapshot to 1 GiB.
MAX_FILE_BYTES = 1024 * 1024 * 1024


class Plan(list):
    """Inventory tied to an open source directory descriptor."""

    def __init__(self, root_fd):
        super().__init__()
        self.root_fd = root_fd


def _escape(value):
    return json.dumps(str(value), ensure_ascii=True)


def state_directory():
    return (
        Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        / "shit/prune"
    )


def _state_fd(path, project_path=None):
    path = Path(path).absolute()
    home = Path(
        os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state"
    ).absolute()
    try:
        relative = path.relative_to(home)
    except ValueError:
        raise ValueError("state directory outside state home") from None
    if ".." in home.parts or ".." in relative.parts:
        raise ValueError("unsafe state path")

    def check_creation(parent_fd, part):
        if project_path is not None:
            parent = Path(os.path.realpath(f"/proc/self/fd/{parent_fd}"))
            candidate = parent / part
            common = os.path.commonpath((project_path, candidate))
            if common in (str(project_path), str(candidate)):
                raise ValueError("state directory overlaps project")

    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in home.parts[1:]:
            try:
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
            except FileNotFoundError:
                parent = os.fstat(fd)
                if parent.st_uid != os.getuid() or unsafe_write(parent):
                    raise ValueError("unsafe state home parent") from None
                check_creation(fd, part)
                os.mkdir(part, mode=0o700, dir_fd=fd)
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
                created = os.fstat(child)
                if created.st_uid != os.getuid() or created.st_mode & 0o077:
                    os.close(child)
                    raise ValueError("unsafe state home")
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("unsafe state home")
        for part in relative.parts:
            try:
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
            except FileNotFoundError:
                check_creation(fd, part)
                os.mkdir(part, mode=0o700, dir_fd=fd)
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("unsafe state directory")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _state(path):
    fd = _state_fd(path)
    os.close(fd)
    return Path(path).absolute()


def _open_entry(root_fd, entry):
    parts = entry.path.split("/")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
            )
            os.close(fd)
            fd = child
        source = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd
        )
        info = os.fstat(source)
        if (
            not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (entry.device, entry.inode)
            or info.st_size != entry.size
            or info.st_nlink != 1
        ):
            os.close(source)
            raise ValueError("source changed")
        return source
    finally:
        os.close(fd)


def _copy_file(source, dest, check=None):
    with os.fdopen(os.dup(source), "rb") as src, os.fdopen(os.dup(dest), "wb") as out:
        count = 0
        digest = hashlib.sha256()
        while chunk := src.read(1024 * 1024):
            if check is not None:
                check()
            count += len(chunk)
            if count > MAX_FILE_BYTES:
                raise ValueError("file exceeds save limit")
            digest.update(chunk)
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
        return count, digest.hexdigest()


def _digest(fd, check=None):
    digest = hashlib.sha256()
    size = 0
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            if check is not None:
                check()
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise ValueError("file exceeds save limit")
            digest.update(chunk)
    return size, digest.hexdigest()


def _open_save_dir(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        os.close(fd)
        raise ValueError("unsafe save directory")
    return fd


def _save_parent(root, path, check=None):
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("unsafe save path")
    fd = os.dup(root)
    try:
        prefix = ""
        if check is not None:
            check(fd, prefix)
        for part in parts[:-1]:
            child = _open_save_dir(fd, part)
            os.close(fd)
            fd = child
            prefix = f"{prefix}/{part}" if prefix else part
            if check is not None:
                check(fd, prefix)
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def _save_file(parent, name, flags):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        os.close(fd)
        raise ValueError("unsafe save file")
    return fd


def _sqlite_identity(fd):
    info = os.fstat(fd)
    header = os.pread(fd, 4, 24)
    if len(header) != 4:
        raise ValueError("invalid database header")
    version = store.prune_user_version(fd)
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "size": info.st_size,
        "change_counter": int.from_bytes(header, "big"),
        "user_version": version,
    }


def _manifest_path(entry):
    return bytes.fromhex(entry["path_hex"]).decode(
        sys.getfilesystemencoding(), sys.getfilesystemencodeerrors()
    )


def _cleanup_unicode_save(state_fd, name, saved_fd, created):
    """Remove only pinned objects created by this save."""
    try:
        current = os.stat(name, dir_fd=state_fd, follow_symlinks=False)
        pinned = os.fstat(saved_fd)
        if (current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino):
            return False
        directories = {"": (pinned.st_dev, pinned.st_ino)}
        directories.update(
            {path: identity for path, identity, is_dir in created if is_dir}
        )

        def check(fd, path):
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != directories.get(path):
                raise ValueError("save directory changed")

        for path, identity, is_dir in reversed(created):
            parent, leaf = _save_parent(saved_fd, path, check)
            try:
                info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                if (info.st_dev, info.st_ino) != identity:
                    return False
                if is_dir:
                    os.rmdir(leaf, dir_fd=parent)
                else:
                    os.unlink(leaf, dir_fd=parent)
            finally:
                os.close(parent)
        os.rmdir(name, dir_fd=state_fd)
        return True
    except (OSError, ValueError):
        return False


def _remember_created(created, parent, name, path, directory):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    created.append((path, (info.st_dev, info.st_ino), directory))


def save_project(plan, state_dir):
    """Save an inventory outside its source, then verify the manifest."""
    check = getattr(plan, "deadline", None)
    state = Path(state_dir).absolute()
    source_path = Path(os.path.realpath(f"/proc/self/fd/{plan.root_fd}"))
    state_fd = _state_fd(state, source_path.parent)
    try:
        state_path = Path(os.path.realpath(f"/proc/self/fd/{state_fd}"))
        project_path = source_path.parent
        common = os.path.commonpath((project_path, state_path))
        if common in (str(project_path), str(state_path)):
            raise ValueError("state directory overlaps project")
        if any(entry.size > MAX_FILE_BYTES for entry in plan if not entry.directory):
            raise ValueError("file exceeds save limit")
        snapshot_bytes = sum(entry.size for entry in plan if not entry.directory)
        for entry in plan:
            if check is not None:
                check()
            if entry.path == store.DB_NAME and not entry.directory:
                source = _open_entry(plan.root_fd, entry)
                try:
                    snapshot_bytes += max(
                        0, store.prune_database_size(source) - entry.size
                    )
                finally:
                    os.close(source)
        if snapshot_bytes > MAX_SNAPSHOT_BYTES:
            raise ValueError("snapshot exceeds total byte limit")
        space = os.statvfs(state_fd)
        if space.f_bavail * space.f_frsize < snapshot_bytes + SPACE_MARGIN:
            raise ValueError("insufficient free space for snapshot and margin")
        name = f"{source_path.name}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(16)}"
        os.mkdir(name, 0o700, dir_fd=state_fd)
        saved_fd = _open_save_dir(state_fd, name)
        created = []
        try:
            os.mkdir("payload", 0o700, dir_fd=saved_fd)
            _remember_created(created, saved_fd, "payload", "payload", True)
            payload_fd = _open_save_dir(saved_fd, "payload")
            manifest = []
            try:
                for entry in plan:
                    if check is not None:
                        check()
                    parent, leaf = _save_parent(payload_fd, entry.path)
                    try:
                        if entry.directory:
                            os.mkdir(leaf, 0o700, dir_fd=parent)
                            _remember_created(
                                created, parent, leaf, "payload/" + entry.path, True
                            )
                            child = _open_save_dir(parent, leaf)
                            os.close(child)
                            os.fsync(parent)
                            continue
                        if entry.size > MAX_FILE_BYTES:
                            raise ValueError("file exceeds save limit")
                        source = _open_entry(plan.root_fd, entry)
                        try:
                            before = os.fstat(source)
                            source_identity = (
                                _sqlite_identity(source)
                                if entry.path == store.DB_NAME
                                else None
                            )
                            if (
                                entry.path == store.DB_NAME
                                and store.prune_database_size(source) > MAX_FILE_BYTES
                            ):
                                raise ValueError("snapshot exceeds save limit")
                            dest = _save_file(
                                parent, leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL
                            )
                            _remember_created(
                                created, parent, leaf, "payload/" + entry.path, False
                            )
                            try:
                                if entry.path == store.DB_NAME:
                                    store.backup_database_fd(source, dest, check)
                                    if (
                                        snapshot_bytes
                                        - entry.size
                                        + os.fstat(dest).st_size
                                        > MAX_SNAPSHOT_BYTES
                                    ):
                                        raise ValueError(
                                            "snapshot exceeds total byte limit"
                                        )
                                    if os.fstat(dest).st_size > MAX_FILE_BYTES:
                                        raise ValueError("snapshot exceeds save limit")
                                    os.fsync(dest)
                                    source_digest = _digest(source, check)
                                else:
                                    source_digest = (
                                        _copy_file(source, dest, check)
                                        if check
                                        else _copy_file(source, dest)
                                    )
                                size, digest = _digest(dest, check)
                                after = os.fstat(source)
                                fields = lambda st: (
                                    st.st_size,
                                    st.st_mtime_ns,
                                    st.st_ctime_ns,
                                    st.st_ino,
                                )
                                if (
                                    fields(before) != fields(after)
                                    or (
                                        source_identity is not None
                                        and _sqlite_identity(source) != source_identity
                                    )
                                    or (
                                        source_identity is None
                                        and source_digest != (size, digest)
                                    )
                                ):
                                    raise ValueError("source changed during save")
                            finally:
                                os.close(dest)
                        finally:
                            os.close(source)
                        manifest.append(
                            {
                                "path_hex": entry.path.encode(
                                    sys.getfilesystemencoding(),
                                    sys.getfilesystemencodeerrors(),
                                ).hex(),
                                "display": _escape(entry.path),
                                "size": size,
                                "sha256": digest,
                                **(
                                    {
                                        "source_identity": source_identity,
                                        "source_sha256": source_digest[1],
                                    }
                                    if source_identity is not None
                                    else {}
                                ),
                            }
                        )
                        os.fsync(parent)
                    finally:
                        os.close(parent)
            finally:
                os.close(payload_fd)
            data = json.dumps(manifest, sort_keys=True).encode() + b"\n"
            fd = _save_file(
                saved_fd, "manifest.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL
            )
            _remember_created(
                created, saved_fd, "manifest.json", "manifest.json", False
            )
            try:
                with os.fdopen(fd, "wb", closefd=False) as out:
                    out.write(data)
                    out.flush()
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(saved_fd)
            os.fsync(state_fd)
            _verify_save_fd(saved_fd, check)
            current = os.stat(name, dir_fd=state_fd, follow_symlinks=False)
            pinned = os.fstat(saved_fd)
            if (current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino):
                raise ValueError("save directory changed")
        except UnicodeError as exc:
            clean = _cleanup_unicode_save(state_fd, name, saved_fd, created)
            created = []
            suffix = "" if clean else f"; partial save: {_escape(state / name)}"
            raise ValueError(f"Unicode error during save{suffix}") from exc
        finally:
            os.close(saved_fd)
        return state / name
    finally:
        os.close(state_fd)


def _manifest_bytes(saved_fd):
    fd = _save_file(saved_fd, "manifest.json", os.O_RDONLY)
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def _verify_save_fd(saved_fd, check=None, manifest=None):
    if manifest is None:
        manifest = json.loads(_manifest_bytes(saved_fd))
    payload_fd = _open_save_dir(saved_fd, "payload")
    try:
        for entry in manifest:
            if check is not None:
                check()
            parent, leaf = _save_parent(payload_fd, _manifest_path(entry))
            try:
                fd = _save_file(parent, leaf, os.O_RDONLY)
                try:
                    if _digest(fd, check) != (entry["size"], entry["sha256"]):
                        raise ValueError("save verification failed")
                finally:
                    os.close(fd)
            finally:
                os.close(parent)
    finally:
        os.close(payload_fd)
    return True


def verify_save(save_dir, check=None):
    if isinstance(save_dir, int):
        return _verify_save_fd(save_dir, check)
    saved = Path(save_dir).absolute()
    state_fd = _state_fd(saved.parent)
    try:
        fd = _open_save_dir(state_fd, saved.name)
        try:
            return _verify_save_fd(fd, check)
        finally:
            os.close(fd)
    finally:
        os.close(state_fd)


def append_audit(state_dir, record):
    state_fd = _state_fd(state_dir)
    try:
        _append_audit_fd(state_fd, record)
    finally:
        os.close(state_fd)


def _append_audit_fd(state_fd, record):
    data = (json.dumps(record, sort_keys=True) + "\n").encode()
    fd = os.open(
        "prune-audit.log",
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
        0o600,
        dir_fd=state_fd,
    )
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise ValueError("unsafe audit file")
        with os.fdopen(fd, "ab", closefd=False) as output:
            output.write(data)
            output.flush()
        os.fsync(fd)
        os.fsync(state_fd)
    finally:
        os.close(fd)


def _has_open_tasks(entries):
    """Read the pinned database without changing the store; refuse WAL state."""
    if any(
        e.path in (store.DB_NAME + "-wal", store.DB_NAME + "-journal") for e in entries
    ):
        raise ValueError("database has pending journal")
    database = next(e for e in entries if e.path == store.DB_NAME and not e.directory)
    fd = _open_entry(entries.root_fd, database)
    try:
        return store.prune_has_open_tasks(fd)
    finally:
        os.close(fd)


def _confirmation_error(args, name, entries):
    import sys

    if not args.yes_prune:
        return "--yes-prune is required"
    if args.confirm_name is not None and not args.non_interactive:
        return "--confirm-name requires --non-interactive"
    if args.non_interactive:
        confirmed = args.confirm_name
    else:
        if not sys.stdin.isatty():
            return "a terminal or --non-interactive is required"
        try:
            confirmed = input(
                f"Type {json.dumps(name, ensure_ascii=True)} to confirm: "
            )
        except (EOFError, KeyboardInterrupt):
            return "name confirmation was cancelled"
    if confirmed == ".shit" or confirmed != name:
        return "project directory name confirmation does not match"
    if _has_open_tasks(entries) and args.force < 2:
        return "open tasks require --force --force"
    return None


class DeletionSyncError(OSError):
    """Directory removal durability could not be verified."""


class DeletionIncomplete(ValueError):
    def __init__(self, names, prefix):
        self.list_size = len(names)
        self.first_unexpected_entry = (
            _escape(os.path.join(prefix, min(names))) if names else None
        )
        super().__init__("project contents changed or unexpected entry found")


def _deletion_failure_reason(exc):
    """Return a bounded audit reason without including exception text."""
    if isinstance(exc, DeletionSyncError):
        return "sync"
    if isinstance(exc, DeletionIncomplete):
        return "incomplete"
    message = str(exc)
    reasons = {
        "source changed since save": "hash-mismatch",
        "database changed since save": "database-identity",
        "project directory moved or changed": "directory-moved",
        "project parent moved or changed": "directory-moved",
        "project directory deleted": "directory-moved",
        "deletion operation budget exceeded": "budget",
        "prune marker changed": "marker",
    }
    if message in reasons:
        return reasons[message]
    if "mount" in message:
        return "mount"
    if getattr(exc, "code", None) == 7:
        return "deadline-or-limit"
    return "other"


def _sync_deletion_directory(fd, directory, store_root_removed=False):
    try:
        os.fsync(fd)
    except OSError as exc:
        error = DeletionSyncError(str(exc))
        error.failed_directory = directory
        error.store_root_removed = store_root_removed
        raise error from exc


def delete_project(proj, entries, manifest, before_first_removal=None, marker=None):
    """Remove only pinned inventory entries, stopping on any tree change."""
    pinned = os.fstat(proj._fd)
    root_pin = os.fstat(proj._root_fd)
    pinned_path = os.path.abspath(proj._root)
    digests = {_manifest_path(e): (e["size"], e["sha256"]) for e in manifest}
    source_databases = {
        _manifest_path(e): e for e in manifest if "source_identity" in e
    }
    identities = {e.path: (e.device, e.inode) for e in entries if e.directory}
    identities[""] = (pinned.st_dev, pinned.st_ino)

    def verify_before_removal():
        nonlocal before_first_removal
        if before_first_removal is not None:
            before_first_removal()
            before_first_removal = None

    def check(fd, prefix):
        proj.check_deadline()
        info = os.fstat(fd)
        path = os.readlink(f"/proc/self/fd/{fd}")
        expected = os.path.join(pinned_path, prefix) if prefix else pinned_path
        if (info.st_dev, info.st_ino) != identities.get(prefix) or path != expected:
            raise ValueError("project directory moved or changed")
        if path.endswith(" (deleted)"):
            raise ValueError("project directory deleted")

    def check_root():
        proj.check_deadline()
        info = os.fstat(proj._root_fd)
        path = os.readlink(f"/proc/self/fd/{proj._root_fd}")
        if (
            (info.st_dev, info.st_ino) != (root_pin.st_dev, root_pin.st_ino)
            or path != os.path.dirname(pinned_path)
            or path.endswith(" (deleted)")
        ):
            raise ValueError("project parent moved or changed")

    check_root()
    _check_mounts(os.path.dirname(pinned_path), pinned_path)
    check(proj._fd, "")
    fd = os.open(
        project.STORE_NAME,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        dir_fd=proj._root_fd,
    )
    try:
        current = os.fstat(fd)
        if (current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise ValueError("project directory changed")
        children = {}
        for entry in entries:
            parent_path, _, leaf = entry.path.rpartition("/")
            children.setdefault(parent_path, {})[leaf] = entry
        operations = 0

        def budget():
            nonlocal operations
            proj.check_deadline()
            operations += 1
            if operations > MAX_DELETE_OPERATIONS:
                raise ValueError("deletion operation budget exceeded")

        def remove_directory(directory, prefix):
            budget()
            check(directory, prefix)
            expected_children = children.get(prefix, {})
            names = set(project.bounded_names(directory))
            if not prefix and marker is not None:
                _check_marker(marker, directory)
                names.discard(MARKER)
            if names != set(expected_children):
                raise DeletionIncomplete(names - set(expected_children), prefix)
            for leaf, entry in sorted(expected_children.items(), reverse=True):
                budget()
                _check_mounts(os.path.dirname(pinned_path), pinned_path)
                check(directory, prefix)
                info = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
                if (info.st_dev, info.st_ino) != (entry.device, entry.inode):
                    raise ValueError("project entry changed")
                if entry.directory:
                    child = os.open(
                        leaf,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=directory,
                    )
                    try:
                        remove_directory(child, entry.path)
                        check(child, entry.path)
                        check(directory, prefix)
                        verify_before_removal()
                        if marker is not None:
                            marker["deletion_started"] = True
                        os.rmdir(leaf, dir_fd=directory)
                        if marker is not None:
                            marker["removal_succeeded"] = True
                    finally:
                        os.close(child)
                else:
                    source = _open_entry(fd, entry)
                    try:
                        db_entry = source_databases.get(entry.path)
                        expected = (
                            (
                                db_entry["source_identity"]["size"],
                                db_entry["source_sha256"],
                            )
                            if db_entry
                            else digests.get(entry.path)
                        )
                        if _digest(source, proj.check_deadline) != expected:
                            raise ValueError("source changed since save")
                        check(directory, prefix)
                        verify_before_removal()
                        if (
                            db_entry
                            and _sqlite_identity(source) != db_entry["source_identity"]
                        ):
                            raise ValueError("database changed since save")
                        if marker is not None:
                            marker["deletion_started"] = True
                        os.unlink(leaf, dir_fd=directory)
                        if marker is not None:
                            marker["removal_succeeded"] = True
                    finally:
                        os.close(source)
            budget()
            check(directory, prefix)
            os.lseek(directory, 0, os.SEEK_SET)
            names = set(project.bounded_names(directory))
            if not prefix and marker is not None:
                _check_marker(marker, directory)
                names.discard(MARKER)
            if names:
                raise DeletionIncomplete(names, prefix)
            _sync_deletion_directory(directory, _escape(prefix or "."))

        remove_directory(fd, "")
        info = os.stat(project.STORE_NAME, dir_fd=proj._root_fd, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise ValueError("project directory changed")
        check(fd, "")
        check_root()
        verify_before_removal()
        if marker is not None:
            marker["deletion_started"] = True
        try:
            if marker is not None:
                _remove_marker(marker, fd)
            os.rmdir(project.STORE_NAME, dir_fd=proj._root_fd)
        except BaseException:
            if marker is not None and not marker["present"]:
                new_fd = os.open(
                    MARKER,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=fd,
                )
                os.close(marker["fd"])
                marker["fd"] = new_fd
                marker["present"] = True
            raise
        if marker is not None:
            marker["store_removed"] = True
            marker["removal_succeeded"] = True
        _sync_deletion_directory(proj._root_fd, "<project root>", True)
    finally:
        os.close(fd)


PRINT_LIMIT = 1000


def main(argv=None, *, cwd=None):
    """Show an inventory or save and prune a confirmed project."""
    import argparse
    import sys

    from .errors import CONFINEMENT, HUMAN_APPROVAL, INTERNAL, ShitError

    parser = argparse.ArgumentParser(
        prog="shit prune",
        description="Preview the project store in a dry run, or save and delete it.",
        epilog="Open tasks require --force --force.",
    )
    parser.add_argument(
        "--clear-marker", action="store_true", help="clear a valid stale prune marker"
    )
    parser.add_argument(
        "--yes-clear", action="store_true", help="confirm stale marker removal"
    )
    parser.add_argument("--yes-prune", action="store_true", help="confirm deletion")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="use a supplied confirmation name",
    )
    parser.add_argument(
        "--confirm-name", help="project directory name; requires --non-interactive"
    )
    parser.add_argument(
        "--force", action="count", default=0, help="repeat twice to allow open tasks"
    )
    parser.add_argument(
        "--lock-hold-seconds",
        type=float,
        default=300,
        help="maximum lock hold time in seconds (default: 300)",
    )
    args = parser.parse_args(argv)
    if not 0 < args.lock_hold_seconds <= 3600:
        parser.error("--lock-hold-seconds must be greater than 0 and at most 3600")
    destructive = (
        args.yes_prune
        or args.non_interactive
        or args.confirm_name is not None
        or args.force
    )
    if args.clear_marker and destructive:
        parser.error("--clear-marker cannot be combined with deletion options")
    if args.yes_clear and not args.clear_marker:
        parser.error("--yes-clear requires --clear-marker")
    proj = None
    saved = None
    deleting = False
    deletion_completed = False
    try:
        root, identity = project.discover_root_identity(cwd or os.getcwd())
        proj = project.Project.open(root, identity)
        if args.clear_marker:
            with proj.locked(hold=args.lock_hold_seconds):
                body = {}
                status, identity = project.prune_marker_status(
                    proj._fd, locked=True, marker_body=body
                )
                if status != "stale":
                    raise project.prune_marker_refusal(status, proj._root)
                saved_path = (
                    state_directory() / body["save_id"]
                    if "save_id" in body
                    else "unknown"
                )
                print(f"Saved copy: {_escape(saved_path)}")
                if not args.yes_clear:
                    print("shit: --yes-clear required to clear marker", file=sys.stderr)
                    return HUMAN_APPROVAL
                if "save_id" in body:
                    if "manifest_sha256" not in body:
                        raise ValueError("saved copy has no pinned manifest hash")
                    state_fd = _state_fd(state_directory())
                    try:
                        saved_fd = _open_save_dir(state_fd, body["save_id"])
                        try:
                            manifest_bytes = _manifest_bytes(saved_fd)
                            if (
                                hashlib.sha256(manifest_bytes).hexdigest()
                                != body["manifest_sha256"]
                            ):
                                raise ValueError("saved manifest hash mismatch")
                            _verify_save_fd(
                                saved_fd,
                                proj.check_deadline,
                                json.loads(manifest_bytes),
                            )
                        finally:
                            os.close(saved_fd)
                    finally:
                        os.close(state_fd)
                current = os.stat(MARKER, dir_fd=proj._fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != identity:
                    raise project.prune_marker_refusal("unknown", proj._root)
                os.unlink(MARKER, dir_fd=proj._fd)
                os.fsync(proj._fd)
                print("Cleared stale prune marker")
                return 0
        status, _ = project.prune_marker_status(proj._fd)
        if status != "absent":
            raise project.prune_marker_refusal(status, proj._root)
        with (
            proj.locked(hold=args.lock_hold_seconds),
            _prune_marker(proj._fd) as marker,
        ):
            entries = plan(proj._fd, deadline=proj.check_deadline, exclude_marker=True)
            entries.deadline = proj.check_deadline
            _check_mounts(os.path.dirname(proj._root), proj._root)
            if destructive:
                error = _confirmation_error(args, Path(proj._root).parent.name, entries)
                if error:
                    print(f"shit: {_escape(error)}", file=sys.stderr)
                    return HUMAN_APPROVAL
                state = state_directory()
                saved = save_project(entries, state)
                marker["saved"] = saved
                marker["body"]["save_id"] = saved.name
                _write_marker(marker, proj._fd)
                state_fd = _state_fd(saved.parent)
                try:
                    saved_fd = _open_save_dir(state_fd, saved.name)
                finally:
                    os.close(state_fd)
                try:
                    verify_save(saved_fd, proj.check_deadline)
                    manifest_bytes = _manifest_bytes(saved_fd)
                    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
                    manifest = json.loads(manifest_bytes)
                    marker["body"]["manifest_sha256"] = manifest_hash
                    _write_marker(marker, proj._fd)
                    info = os.fstat(proj._fd)
                    record = {
                        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "device": info.st_dev,
                        "inode": info.st_ino,
                        "entries": len(entries),
                        "bytes": sum(e.size for e in entries),
                        "manifest_sha256": manifest_hash,
                        "save_id": saved.name,
                        "save_display": _escape(saved.name),
                        "outcome": "saved",
                    }
                    proj.check_deadline()
                    append_audit(state, record)

                    def verify_before_removal():
                        if _manifest_bytes(saved_fd) != manifest_bytes:
                            raise ValueError("save manifest changed")
                        _verify_save_fd(saved_fd, proj.check_deadline, manifest)

                    record["outcome"] = "intent"
                    append_audit(state, record)
                    deleting = True
                    try:
                        delete_project(
                            proj, entries, manifest, verify_before_removal, marker
                        )
                        deletion_completed = True
                        record["outcome"] = "deleted"
                        record["store_present"] = False
                        append_audit(state, record)
                    except Exception as exc:
                        if record["outcome"] == "deleted":
                            record["outcome"] = "deleted-audit-failed"
                            record["store_removed"] = True
                            try:
                                append_audit(state, record)
                            except Exception:  # noqa: BLE001 - preserve original error
                                print(
                                    "shit: failed to append fallback audit record",
                                    file=sys.stderr,
                                )
                            print(
                                f"shit: deletion completed; audit incomplete; saved copy: {_escape(saved)}",
                                file=sys.stderr,
                            )
                            raise
                        record["outcome"] = "deletion-failed"
                        record["reason"] = _deletion_failure_reason(exc)
                        record["may_be_partial"] = marker["removal_succeeded"]
                        record["store_present"] = not marker["store_removed"]
                        if isinstance(exc, DeletionSyncError):
                            record["store_root_removed"] = exc.store_root_removed
                            record["failed_directory"] = exc.failed_directory
                        if isinstance(exc, DeletionIncomplete):
                            record["list_size"] = exc.list_size
                            record["first_unexpected_entry"] = (
                                exc.first_unexpected_entry
                            )
                        try:
                            append_audit(state, record)
                        except Exception:  # noqa: BLE001 - preserve the deletion error
                            print(
                                "shit: failed to append deletion failure audit record",
                                file=sys.stderr,
                            )
                        raise
                finally:
                    os.close(saved_fd)
                print(f"Saved copy: {_escape(saved)}")
                return 0
            print("Dry run: no files will be deleted")
            for entry in entries[:PRINT_LIMIT]:
                print(f"{_escape(entry.path)} {entry.size}")
            print(f"{len(entries)} entries, {sum(e.size for e in entries)} bytes")
            if len(entries) > PRINT_LIMIT:
                print(f"listing limited to {PRINT_LIMIT} entries")
            return 0
    except UnsafeEntry as exc:
        print(
            f"shit: unsafe entry {_escape(exc)}",
            file=sys.stderr,
        )
        return CONFINEMENT
    except ShitError as exc:
        print(f"shit: {_escape(exc.message)}", file=sys.stderr)
        if saved is not None and not deletion_completed:
            print(
                f"shit: saved copy: {_escape(saved)}; deletion {'may be partial' if deleting else 'has not started'}",
                file=sys.stderr,
            )
        return exc.code
    except (
        OSError,
        UnicodeError,
        ValueError,
        StopIteration,
        MemoryError,
        RecursionError,
    ) as exc:
        print(f"shit: prune failed: {_escape(exc)}", file=sys.stderr)
        if saved is not None and not deletion_completed:
            print(
                f"shit: saved copy: {_escape(saved)}; deletion {'may be partial' if deleting else 'has not started'}",
                file=sys.stderr,
            )
        return INTERNAL
    finally:
        if proj is not None:
            proj.close()
