"""Build a confined, read-only inventory of a project store."""

import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from . import project, store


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
    os.lseek(root_fd, 0, os.SEEK_SET)
    entries = Plan(root_fd)
    root_device = os.fstat(root_fd).st_dev

    def walk(fd, prefix):
        for name in sorted(project.bounded_names(fd)):
            path = f"{prefix}/{name}" if prefix else name
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if info.st_dev != root_device:
                raise UnsafeEntry(path)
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


# Bound each copied file and SQLite snapshot to 1 GiB.
MAX_FILE_BYTES = 1024 * 1024 * 1024


class Plan(list):
    """Inventory tied to an open source directory descriptor."""

    def __init__(self, root_fd):
        super().__init__()
        self.root_fd = root_fd


def state_directory():
    return (
        Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        / "shit/prune"
    )


def _state_fd(path):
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
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in home.parts[1:]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
            )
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


def _copy_file(source, dest):
    with os.fdopen(os.dup(source), "rb") as src, open(dest, "xb") as out:
        os.chmod(dest, 0o600)
        count = 0
        while chunk := src.read(1024 * 1024):
            count += len(chunk)
            if count > MAX_FILE_BYTES:
                raise ValueError("file exceeds save limit")
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())


def _digest(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise ValueError("file exceeds save limit")
            digest.update(chunk)
    return size, digest.hexdigest()


def _sqlite_size(source):
    connection = sqlite3.connect(f"file:/proc/self/fd/{source}?mode=ro", uri=True)
    try:
        pages = connection.execute("PRAGMA page_count").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        return pages * page_size
    finally:
        connection.close()


def save_project(plan, state_dir):
    """Save an inventory outside its source, then verify the manifest."""
    state = _state(state_dir)
    source_path = Path(os.path.realpath(f"/proc/self/fd/{plan.root_fd}"))
    if os.path.commonpath((source_path, state.resolve())) == str(source_path):
        raise ValueError("state directory inside project")
    name = f"{source_path.name}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(16)}"
    saved = state / name
    saved.mkdir(mode=0o700)
    manifest = []
    for entry in plan:
        target = saved / entry.path
        if entry.directory:
            target.mkdir(mode=0o700)
            continue
        if entry.size > MAX_FILE_BYTES:
            raise ValueError("file exceeds save limit")
        source = _open_entry(plan.root_fd, entry)
        try:
            if entry.path == store.DB_NAME:
                if _sqlite_size(source) > MAX_FILE_BYTES:
                    raise ValueError("snapshot exceeds save limit")
                # The open descriptor pins the database identity while SQLite snapshots it.
                target_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(target_fd)
                store.backup_for_prune(f"/proc/self/fd/{source}", str(target))
                os.chmod(target, 0o600)
                with open(target, "rb") as output:
                    os.fsync(output.fileno())
            else:
                _copy_file(source, target)
        finally:
            os.close(source)
        size, digest = _digest(target)
        manifest.append({"path": entry.path, "size": size, "sha256": digest})
    data = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    with open(saved / "manifest.json", "xb") as out:
        os.chmod(saved / "manifest.json", 0o600)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    for directory, _, _ in os.walk(saved, topdown=False):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    verify_save(saved)
    return saved


def verify_save(save_dir):
    saved = Path(save_dir)
    for directory, dirs, files in os.walk(saved, followlinks=False):
        for name in dirs + files:
            if (Path(directory) / name).is_symlink():
                raise ValueError("symlink in save")
    manifest = json.loads((saved / "manifest.json").read_text())
    for entry in manifest:
        path = Path(entry["path"])
        if (
            path.is_absolute()
            or not path.parts
            or ".." in path.parts
            or any(
                (saved / Path(*path.parts[:i])).is_symlink()
                for i in range(1, len(path.parts) + 1)
            )
        ):
            raise ValueError("unsafe manifest path")
        if _digest(saved / path) != (entry["size"], entry["sha256"]):
            raise ValueError("save verification failed")
    return True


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
    finally:
        os.close(fd)


PRINT_LIMIT = 1000


def main(argv=None, *, cwd=None):
    """Show a bounded inventory; destructive operation is not yet available."""
    import argparse
    import sys

    from .errors import CONFINEMENT, HUMAN_APPROVAL, INTERNAL, ShitError

    parser = argparse.ArgumentParser(
        prog="shit prune", description="Inventory the project store before pruning."
    )
    parser.add_argument("--yes-prune", action="store_true")
    parser.add_argument("--non-interactive", action="store_true")
    parser.add_argument("--confirm-name")
    parser.add_argument("--force", action="count", default=0)
    args = parser.parse_args(argv)
    if args.yes_prune or args.non_interactive or args.confirm_name or args.force:
        print("shit: pruning is not available", file=sys.stderr)
        return HUMAN_APPROVAL
    proj = None
    try:
        root, identity = project.discover_root_identity(cwd or os.getcwd())
        proj = project.Project.open(root, identity)
        entries = plan(proj._fd)
        for entry in entries[:PRINT_LIMIT]:
            print(f"{json.dumps(entry.path, ensure_ascii=True)} {entry.size}")
        print(f"{len(entries)} entries, {sum(e.size for e in entries)} bytes")
        if len(entries) > PRINT_LIMIT:
            print(f"listing limited to {PRINT_LIMIT} entries")
        return 0
    except UnsafeEntry as exc:
        print(
            f"shit: unsafe entry {json.dumps(str(exc), ensure_ascii=True)}",
            file=sys.stderr,
        )
        return CONFINEMENT
    except ShitError as exc:
        print(f"shit: {exc.message}", file=sys.stderr)
        return exc.code
    except (OSError, ValueError):
        print("shit: internal error", file=sys.stderr)
        return INTERNAL
    finally:
        if proj is not None:
            proj.close()
