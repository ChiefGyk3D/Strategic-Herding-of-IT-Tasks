"""Install the opt-in privacy hook within a repository."""

import configparser
import os
import re
import secrets
import stat

from .errors import CONFINEMENT, PRECONDITION, ShitError
from .project import open_root

MARKER = b"# managed by shit init --hooks\n"
SCRIPT = b"""#!/bin/sh
# managed by shit init --hooks
# version 1
if ! command -v shit >/dev/null 2>&1; then
    echo 'shit: privacy scanner unavailable' >&2
    [ "${SHIT_HOOK_STRICT:-0}" = 1 ] && exit 1
    exit 0
fi
shit privacy-scan --hook
status=$?
case "$status" in
    0) exit 0 ;;
    6) exit 6 ;;
    *) echo 'shit: privacy scanner failed' >&2
       [ "${SHIT_HOOK_STRICT:-0}" = 1 ] && exit "$status"
       exit 0 ;;
esac
"""
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _refuse(message, code=CONFINEMENT):
    raise ShitError(code, message)


def _read_file(fd, name, with_stat=False):
    try:
        f = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd
        )
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 65536:
            _refuse("unsafe hook or repository configuration")
        data = os.read(f, 65537)
        if len(data) > 65536:
            _refuse("unsafe hook or repository configuration")
        return (data, st) if with_stat else data
    finally:
        os.close(f)


def _path(gitfd):
    data = _read_file(gitfd, "config")
    if data is None:
        return [".git", "hooks"]
    try:
        parser = configparser.RawConfigParser(strict=True, interpolation=None)
        parser.read_string(data.decode("utf-8"))
        if any(s.lower().startswith("include") for s in parser.sections()):
            _refuse(
                "repository config includes are not supported for hook installation"
            )
        sections = [s for s in parser.sections() if s.lower() == "core"]
        if len(sections) > 1:
            _refuse("ambiguous repository hook configuration")
        value = (
            parser.get(sections[0], "hookspath", fallback=None) if sections else None
        )
    except (configparser.Error, UnicodeError, ValueError):
        _refuse("cannot safely read repository hook configuration")
    if value is None:
        return [".git", "hooks"]
    if any(char in value for char in ('"', "'", "\\", ";", "#", "\n", "\r")):
        _refuse(
            "unsupported core.hooksPath form: quotes, escapes and comments are not supported"
        )
    if (
        not value
        or os.path.isabs(value)
        or any(p in ("", ".", "..") for p in value.split("/"))
    ):
        _refuse("core.hooksPath must be a relative path inside the repository")
    return value.split("/")


def _remove_managed(fd, original, directory):
    """Move the inspected hook aside and verify the moved inode before removal."""
    name = ".shit-removing-" + secrets.token_hex(12)
    os.rename("pre-commit", name, src_dir_fd=fd, dst_dir_fd=fd)
    try:
        try:
            moved = _read_file(fd, name, with_stat=True)
            valid = (
                moved is not None
                and MARKER in moved[0].splitlines(keepends=True)
                and (moved[1].st_dev, moved[1].st_ino)
                == (original.st_dev, original.st_ino)
            )
        except (OSError, ShitError):
            valid = False
        if not valid:
            try:
                os.link(
                    name,
                    "pre-commit",
                    src_dir_fd=fd,
                    dst_dir_fd=fd,
                    follow_symlinks=False,
                )
            except OSError:
                _refuse(
                    f"hook changed during inspection; preserved at {os.path.join(directory, name)}"
                )
            os.unlink(name, dir_fd=fd)
            _refuse("hook changed during inspection; foreign hook preserved")
        os.unlink(name, dir_fd=fd)
    except FileNotFoundError:
        _refuse("hook changed during inspection")


def manage(root, identity, uninstall=False):
    rootfd = open_root(root, identity)
    fds = [rootfd]
    try:
        try:
            gitfd = os.open(".git", FLAGS, dir_fd=rootfd)
        except OSError:
            _refuse("hook installation requires a repository-local .git directory")
        fds.append(gitfd)
        parts = _path(gitfd)
        current = rootfd
        for part in parts:
            try:
                child = os.open(part, FLAGS, dir_fd=current)
            except FileNotFoundError:
                if uninstall:
                    return
                os.mkdir(part, 0o700, dir_fd=current)
                try:
                    child = os.open(part, FLAGS, dir_fd=current)
                except OSError:
                    _refuse(
                        "created hook directory is inaccessible; owner cannot run the hook"
                    )
                fds.append(child)
                created = os.fstat(child)
                if (
                    not stat.S_ISDIR(created.st_mode)
                    or created.st_uid != os.geteuid()
                    or stat.S_IMODE(created.st_mode) != 0o700
                ):
                    _refuse(
                        "unsafe hook directory permissions; owner cannot run the hook"
                    )
                current = child
                continue
            fds.append(child)
            current = child
        result = _read_file(current, "pre-commit", with_stat=True)
        existing, original = result if result is not None else (None, None)
        if original is not None:
            now = os.stat("pre-commit", dir_fd=current, follow_symlinks=False)
            if (now.st_dev, now.st_ino) != (original.st_dev, original.st_ino):
                _refuse("hook changed during inspection")
        if existing is not None and MARKER not in existing.splitlines(keepends=True):
            _refuse(
                "foreign pre-commit hook; add this line manually: shit privacy-scan --hook",
                PRECONDITION,
            )
        if uninstall:
            if existing is not None:
                _remove_managed(current, original, os.path.join(root, *parts))
            return
        if existing == SCRIPT and stat.S_IMODE(original.st_mode) == 0o700:
            return
        if existing is not None and existing != SCRIPT:
            versions = re.findall(rb"(?m)^# version ([0-9]+)$", existing)
            if len(versions) != 1 or versions[0] != b"0":
                _refuse(
                    "managed hook has unexpected content; remove it manually first",
                    PRECONDITION,
                )
        name = ".shit-hook-" + secrets.token_hex(12)
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o700,
            dir_fd=current,
        )
        try:
            with os.fdopen(fd, "wb") as stream:
                temp_stat = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(temp_stat.st_mode)
                    or temp_stat.st_uid != os.geteuid()
                    or stat.S_IMODE(temp_stat.st_mode) != 0o700
                ):
                    _refuse("unsafe hook permissions; owner cannot run the hook")
                stream.write(SCRIPT)
                stream.flush()
                os.fsync(stream.fileno())
            if existing is None:
                try:
                    os.link(name, "pre-commit", src_dir_fd=current, dst_dir_fd=current)
                except FileExistsError:
                    _refuse(
                        "foreign pre-commit hook appeared during installation",
                        PRECONDITION,
                    )
            else:
                _remove_managed(current, original, os.path.join(root, *parts))
                try:
                    os.link(name, "pre-commit", src_dir_fd=current, dst_dir_fd=current)
                except FileExistsError:
                    _refuse(
                        "foreign pre-commit hook appeared during installation",
                        PRECONDITION,
                    )
            installed = os.stat("pre-commit", dir_fd=current, follow_symlinks=False)
            if not stat.S_ISREG(installed.st_mode) or (
                installed.st_dev,
                installed.st_ino,
            ) != (temp_stat.st_dev, temp_stat.st_ino):
                _refuse("hook changed during installation")
        finally:
            try:
                os.unlink(name, dir_fd=current)
            except FileNotFoundError:
                pass
    except OSError:
        _refuse("unsafe or inaccessible hook path")
    finally:
        for fd in reversed(fds):
            os.close(fd)
