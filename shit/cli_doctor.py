"""Read-only local installation diagnostics."""

import os
import re
import shutil
import stat
import sys
import tomllib
import unicodedata

from . import adapters, store, store_migrate
from . import project as project_module
from .errors import FAILED_CLOSED, USAGE
from .privacy import repo_root_identity
from .project import Project


def _escape_repo_text(value):
    return "".join(ch if 32 <= ord(ch) < 127 else ascii(ch)[1:-1] for ch in str(value))


def _branch(root, identity):
    rootfd = project_module.open_root(root, identity)
    try:
        st = os.stat(".git", dir_fd=rootfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            gitfd = os.open(
                ".git",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=rootfd,
            )
        else:
            path = project_module._gitdir_pointer(root, rootfd)
            gitfd = os.open(
                path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        try:
            head = project_module._read_admin_file("HEAD", gitfd)
        finally:
            os.close(gitfd)
    finally:
        os.close(rootfd)
    if re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\n", head):
        return "detached"
    match = re.fullmatch(r"ref: refs/heads/([^\n]+)\n", head)
    if not match:
        raise ValueError("invalid HEAD")
    name = match.group(1)
    if (
        name == "@"
        or ".." in name
        or "@{" in name
        or name.endswith(".")
        or any(
            not part or part.startswith(".") or part.endswith(".lock")
            for part in name.split("/")
        )
        or any(
            ord(ch) <= 32
            or ord(ch) == 127
            or ch in "~^:?*[\\"
            or unicodedata.category(ch)
            in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"}
            for ch in name
        )
    ):
        raise ValueError("invalid HEAD")
    return name


def _sidecars(project):
    state = []
    for suffix in ("-wal", "-shm"):
        try:
            info = os.stat(
                store.DB_NAME + suffix, dir_fd=project._fd, follow_symlinks=False
            )
        except FileNotFoundError:
            state.append(None)
            continue
        store._check_file(info)
        if suffix == "-wal" and info.st_size:
            raise ValueError("active WAL")
        state.append(
            (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        )
    return tuple(state)


def _configured_adapters(root, identity):
    if root is None:
        return set()
    fd = project_module.open_root(root, identity)
    try:
        try:
            config_fd = os.open(
                "config.toml",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=fd,
            )
        except FileNotFoundError:
            return set()
        try:
            info = os.fstat(config_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 8192:
                raise ValueError("invalid config")
            data = os.read(config_fd, 8193)
            if len(data) > 8192:
                raise ValueError("invalid config")
        finally:
            os.close(config_fd)
    finally:
        os.close(fd)
    raw = tomllib.loads(data.decode("utf-8"))
    providers = raw.get("providers", {})
    if not isinstance(providers, dict):
        raise TypeError("invalid providers")
    names = set()
    for provider in providers.values():
        if not isinstance(provider, dict):
            raise TypeError("invalid provider")
        name = provider.get("adapter")
        if name is not None:
            if not isinstance(name, str) or name not in adapters.names():
                raise ValueError("invalid adapter")
            names.add(name)
    return names


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["--help"], ["-h"]):
        print("usage: shit doctor")
        return 0
    if args:
        print("shit: usage error", file=sys.stderr)
        return USAGE
    ok = sys.version_info >= store.MIN_PYTHON
    print(
        f"python: {sys.version_info.major}.{sys.version_info.minor} "
        + ("supported" if ok else "unsupported")
    )
    try:
        root, identity = repo_root_identity(None)
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        root = None
        identity = None
    try:
        if root is None:
            raise ValueError("no project")
        branch = _branch(root, identity)
        print(
            f"git: branch {_escape_repo_text(branch)}; dirty working-tree state: not checked (doctor does not launch git)"
        )
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print(
            "git: unavailable; dirty working-tree state: not checked (doctor does not launch git)"
        )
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
                raise StopIteration
        finally:
            os.close(rootfd)
        project = Project.open(root, identity)
        try:
            store._check_directory(project)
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
                before_sidecars = _sidecars(project)
                conn = store.connect_for_migration(
                    os.path.join(project._root, store.DB_NAME),
                    readonly=True,
                    immutable=True,
                )
                try:
                    store._check_directory(project)
                    if _sidecars(project) != before_sidecars:
                        raise ValueError("sidecars changed")
                    version = store_migrate.schema_version(conn)
                    print(f"store schema: {_escape_repo_text(version)}")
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
    try:
        configured = _configured_adapters(root, identity)
        if not configured:
            print(
                "adapters optional: "
                + ", ".join(_escape_repo_text(name) for name in adapters.names())
            )
        for name in sorted(configured):
            cmd = adapters.get(name).executable if name in adapters.names() else name
            if cmd is None:
                print(f"adapter {_escape_repo_text(name)}: no command required")
            else:
                found = shutil.which(cmd) is not None
                print(
                    f"adapter {_escape_repo_text(name)}: "
                    + ("found" if found else "missing")
                )
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print("adapters: configuration unreadable or invalid")
        ok = False
    return 0 if ok else FAILED_CLOSED
