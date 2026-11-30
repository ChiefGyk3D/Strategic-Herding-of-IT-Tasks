"""Find and export the role, pack, prompt and template files that ship with the package.

    shit assets list
    shit assets export GROUP DESTINATION

The files are read through package-relative paths from the installed `shit/_data` folder, or from the
repository root when running from a checkout. Export never overwrites, never follows a link, and
writes only inside DESTINATION. Exit codes are in docs/exit-codes.md.
"""

import os
import secrets
import stat
import sys
from pathlib import Path

from . import _cli
from .errors import CONFINEMENT, OK, PRECONDITION, USAGE

# group -> repository-relative trees (the same trees setup.py ships).
GROUPS = {
    "claude": (".claude",),
    "codex": (".codex", ".agents"),
    "copilot": (".github/agents",),
    "prompts": ("prompts",),
    "templates": ("templates",),
}
MAX_FILES = 200
MAX_FILE_BYTES = 1_000_000


def data_root():
    """The folder holding the asset trees: the installed package data, else the checkout root."""
    package = Path(__file__).resolve().parent
    packaged = package / "_data"
    return packaged if _is_real_dir(packaged) else package.parent


def _walk(node, prefix=""):
    """Yield (relative path, path) for regular files under `node`. Links, FIFOs, sockets and devices are
    skipped: nothing is followed, so nothing outside the root is reached and nothing can block."""
    for child in sorted(node.iterdir()):
        mode = os.lstat(child).st_mode
        rel = f"{prefix}{child.name}"
        if stat.S_ISDIR(mode):
            if child.name != "__pycache__":
                yield from _walk(child, rel + "/")
        elif stat.S_ISREG(mode):
            yield rel, child


def _is_real_dir(path):
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def files_of(group):
    """Return [(relative path, path)] for one group; empty when the assets are not there."""
    node0 = data_root()
    out = []
    for tree in GROUPS[group]:
        node = node0
        for part in tree.split("/"):
            node = node / part
        if _is_real_dir(node):
            out.extend(_walk(node, tree + "/"))
    return out


def _read(path):
    """Read one regular file without following a link or blocking on a FIFO; anything else is an OSError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise OSError("file too large")
    return data


def _write(dest_fd, rel, data):
    """Create `rel` under `dest_fd` without replacing anything: write a temporary file next to it, sync it,
    then hard-link it into place (the link fails if the name exists). The temporary file is always removed."""
    parts = rel.split("/")
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.dup(dest_fd)
    tmp = f".shit-tmp-{secrets.token_hex(12)}"
    made = False
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            nxt = os.open(part, flags_dir, dir_fd=fd)
            os.close(fd)
            fd = nxt
        out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
        made = True
        with os.fdopen(out, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp, parts[-1], src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        if made:
            try:
                os.unlink(tmp, dir_fd=fd)
            except OSError:
                pass
        os.close(fd)


def export(group, dest):
    files = files_of(group)
    if not files or len(files) > MAX_FILES:
        return PRECONDITION
    try:
        dest_fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return PRECONDITION
    try:
        if not stat.S_ISDIR(os.fstat(dest_fd).st_mode):
            return PRECONDITION
        # Refuse before writing anything when a target file already exists.
        for rel, _ in files:
            target = Path(dest) / rel
            if target.is_symlink() or target.exists():
                return CONFINEMENT
        for rel, res in files:
            _write(dest_fd, rel, _read(res))
    except OSError:
        return CONFINEMENT
    finally:
        os.close(dest_fd)
    for rel, _ in files:
        print(rel)
    return OK


USAGE_TEXT = "usage: shit assets list | shit assets export {" + ",".join(GROUPS) + "} DESTINATION"


def main(argv):
    args = list(argv)
    if args[:1] == ["assets"]:
        args = args[1:]
    if args in (["--help"], ["-h"]):
        print(USAGE_TEXT)
        return OK
    if args == ["list"]:
        for group in GROUPS:
            print(f"{group}: {len(files_of(group))} files")
        return OK
    if len(args) == 3 and args[0] == "export" and args[1] in GROUPS:
        code = export(args[1], args[2])
        if code != OK:
            print(f"shit: {_cli.ALL_MESSAGES[code]} (exit {code})", file=sys.stderr)
        return code
    print(USAGE_TEXT, file=sys.stderr)
    return USAGE
