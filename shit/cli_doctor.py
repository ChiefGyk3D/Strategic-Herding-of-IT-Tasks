"""Read-only local installation diagnostics."""

import os
import re
import shutil
import stat
import sys

from . import adapters, store, store_migrate
from . import project as project_module
from .errors import FAILED_CLOSED, USAGE
from .privacy import repo_root_identity
from .project import Project


def _branch(root, identity):
    rootfd = project_module.open_root(root, identity)
    try:
        st = os.stat(".git", dir_fd=rootfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            gitfd = os.open(".git", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=rootfd)
        else:
            path = project_module._gitdir_pointer(root, rootfd)
            gitfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            head = project_module._read_admin_file("HEAD", gitfd)
        finally:
            os.close(gitfd)
    finally:
        os.close(rootfd)
    if re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\n", head):
        return "detached"
    match = re.fullmatch(r"ref: refs/heads/([A-Za-z0-9_-]+(?:[/.][A-Za-z0-9_-]+)*)\n", head)
    if not match:
        raise ValueError("invalid HEAD")
    return match.group(1)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["--help"], ["-h"]):
        print("usage: shit doctor")
        return 0
    if args:
        print("shit: usage error", file=sys.stderr)
        return USAGE
    ok = sys.version_info >= (3, 11)
    print(f"python: {sys.version_info.major}.{sys.version_info.minor} " + ("supported" if ok else "unsupported"))
    try:
        root, identity = repo_root_identity(None)
        branch = _branch(root, identity)
        print(f"git: branch {branch}; dirty working-tree state: not checked (doctor does not launch git)")
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print("git: unavailable; dirty working-tree state: not checked (doctor does not launch git)")
        root = None
        identity = None
    project = None
    try:
        if root is None:
            raise ValueError("no project")
        rootfd = project_module.open_root(root, identity)
        try:
            try:
                os.stat(project_module.STORE_NAME, dir_fd=rootfd, follow_symlinks=False)
            except FileNotFoundError:
                print("store: not initialized (run shit init)")
                root = None
        finally:
            os.close(rootfd)
        if root is None:
            raise StopIteration
        project = Project.open(root, identity)
        try:
            info = os.fstat(project._fd)
            named = os.lstat(project._root)
            if (info.st_uid != os.geteuid() or info.st_mode & 0o066
                    or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
                raise ValueError("unsafe store folder")
            print("store folder: owner-only")
        except Exception:  # noqa: BLE001  # fixed diagnostic only
            print("store folder: too open or inaccessible")
            ok = False
        if not project.exists(store.DB_NAME):
            print("store: unreadable or unsupported")
            ok = False
        else:
            print("store: present")
            try:
                if project.exists(store.DB_NAME + "-wal"):
                    raise ValueError("active WAL")
                conn = store.connect_for_migration(os.path.join(project._root, store.DB_NAME), readonly=True, immutable=True)
                try:
                    version = store_migrate.schema_version(conn)
                    print(f"store schema: {version}")
                    if version != store.SCHEMA_VERSION:
                        raise ValueError("unsupported schema")
                    store._check_header(conn)
                    if store.fingerprint(conn) != store.PINNED_FINGERPRINT:
                        raise ValueError
                    print("store: readable")
                finally:
                    store.close_database(conn)
            except Exception:  # noqa: BLE001  # fixed diagnostic only
                print("store: unreadable or unsupported")
                ok = False
    except StopIteration:
        pass
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print("store folder: missing or inaccessible")
        print("store: missing or inaccessible")
        ok = False
    finally:
        if project is not None:
            project.close()
    for description in adapters.doctor():
        name = description["name"]
        # The prompt adapter has no executable; the others describe a command named after the adapter.
        if name == "prompt":
            print("adapter prompt: no command required")
        else:
            found = shutil.which(name) is not None
            print(f"adapter {name}: " + ("found" if found else "missing"))
    return 0 if ok else FAILED_CLOSED
