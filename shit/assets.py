"""Find and export the role, pack, prompt and template files that ship with the package.

    shit assets list
    shit assets export GROUP DESTINATION

The files are read through `importlib.resources` from the installed `shit/_data` folder, or from the
repository root when running from a checkout. Export never overwrites, never follows a link, and
writes only inside DESTINATION. Exit codes are in docs/exit-codes.md.
"""

import os
import stat
import sys
from importlib import resources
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


def data_root():
    """The folder holding the asset trees: the installed package data, else the checkout root."""
    packaged = resources.files("shit").joinpath("_data")
    if packaged.is_dir():
        return packaged
    return resources.files("shit").joinpath("..")


def _walk(node, prefix=""):
    for child in sorted(node.iterdir(), key=lambda c: c.name):
        rel = f"{prefix}{child.name}"
        if child.is_dir():
            if child.name != "__pycache__":
                yield from _walk(child, rel + "/")
        else:
            yield rel, child


def files_of(group):
    """Return [(relative path, resource)] for one group; empty when the assets are not there."""
    root = data_root()
    out = []
    for tree in GROUPS[group]:
        node = root
        for part in tree.split("/"):
            node = node.joinpath(part)
        if node.is_dir():
            out.extend(_walk(node, tree + "/"))
    return out


def _write(dest_fd, rel, data):
    parts = rel.split("/")
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.dup(dest_fd)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            nxt = os.open(part, flags_dir, dir_fd=fd)
            os.close(fd)
            fd = nxt
        out = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
        with os.fdopen(out, "wb") as fh:
            fh.write(data)
    finally:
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
            if os.path.lexists(Path(dest) / rel):
                return CONFINEMENT
        for rel, res in files:
            _write(dest_fd, rel, res.read_bytes())
    except OSError:
        return CONFINEMENT
    finally:
        os.close(dest_fd)
    for rel, _ in files:
        print(rel)
    return OK


def main(argv):
    args = list(argv)
    if args[:1] == ["assets"]:
        args = args[1:]
    if args == ["list"]:
        for group in GROUPS:
            print(f"{group}: {len(files_of(group))} files")
        return OK
    if len(args) == 3 and args[0] == "export" and args[1] in GROUPS:
        code = export(args[1], args[2])
        if code != OK:
            print(f"shit: {_cli.ALL_MESSAGES[code]} (exit {code})", file=sys.stderr)
        return code
    print("usage: shit assets list | shit assets export {" + ",".join(GROUPS) + "} DESTINATION", file=sys.stderr)
    return USAGE
