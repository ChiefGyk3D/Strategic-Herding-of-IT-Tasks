#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated runner for `shit revert-proof` (issue #433).

Executes revert-proof verification in a detached throwaway git worktree outside
the target repository, never mutating the caller's checkout:

  1. Resolves --head and either merge-base(--base, --head) or --commit^.
  2. Selects production files to revert (or explicit --target files) while
     keeping test files intact.
  3. Creates a detached throwaway worktree and private 0o700 synthetic HOME
     under a verified 0o700 --worktree-root outside the repository.
  4. Runs a baseline test pass at --head (unless --skip-baseline) with an
     allowlisted child environment (zero ambient tokens) and PYTHONPATH pinned
     to the throwaway worktree.
  5. Reverts ONLY the selected production files inside the throwaway worktree
     and confirms `git diff` is non-empty.
  6. Runs the exact same test command without the fix and proves it fails with
     a valid test failure exit code (rejecting exit 0, 3, 4, 5, and timeouts).
  7. Unconditionally removes and prunes the throwaway worktree and synthetic
     HOME in `finally`, exiting 14 if cleanup fails.

Usage:
    python3 scripts/revert_proof_run.py --plan PLAN.json [--repo DIR] [--worktree-root DIR] [--json]
    python3 scripts/revert_proof_run.py [--repo DIR] [--base REF] [--head REF] [--commit SHA]
        [--target PATH ...] --test TARGET [--test TARGET ...]
        [--runner pytest|unittest] [--skip-baseline] [--timeout SECONDS]
        [--worktree-root DIR] [--test-glob GLOB ...] [--json]
"""

from __future__ import annotations

import os
import sys


def _sanitize_sys_path(
    repo_root: str,
    raw_sys_path: list[str] | None = None,
    raw_pythonpath: str | None = None,
) -> list[str]:
    """Keep repo_root first plus stdlib-only prefixes (excluding site/dist-packages, cwd, script-dir, PYTHONPATH)."""
    trusted_prefixes: list[str] = []
    for raw in (sys.base_prefix, sys.base_exec_prefix):
        if raw:
            real = os.path.realpath(raw)
            if real not in trusted_prefixes:
                trusted_prefixes.append(real)
    pypath_str = (
        os.environ.get("PYTHONPATH", "") if raw_pythonpath is None else raw_pythonpath
    )
    pypath_entries = {
        os.path.realpath(item) for item in pypath_str.split(os.pathsep) if item
    }
    script_dir = os.path.dirname(os.path.realpath(__file__))
    source_paths = sys.path if raw_sys_path is None else raw_sys_path
    real_root = os.path.realpath(repo_root)
    excluded_parts = frozenset(
        {"site-packages", "dist-packages", "vendor-packages", "local-packages"}
    )
    cleaned: list[str] = [real_root]
    for entry in source_paths:
        if not entry or not os.path.isabs(entry):
            continue
        real_entry = os.path.realpath(entry)
        if real_entry == script_dir or real_entry in pypath_entries:
            continue
        if any(part in excluded_parts for part in real_entry.split(os.sep)):
            continue
        for prefix in trusted_prefixes:
            try:
                if os.path.commonpath([real_entry, prefix]) == prefix:
                    if real_entry not in cleaned:
                        cleaned.append(real_entry)
                    break
            except ValueError:
                continue
    return cleaned


_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
if __name__ == "__main__":
    sys.path[:] = _sanitize_sys_path(_REPO_ROOT)
elif _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import argparse
import contextlib
import datetime as dt
import pwd
import secrets
import selectors
import shutil
import stat
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from scripts._process_group import (
    kill_and_reap,
    manage,
    prepare_sigchld,
    wait_unreaped,
)
from shit import revert_proof as rp
from shit import trust
from shit._text import read_bounded
from shit.errors import ShitError

GIT_TIMEOUT_S = 60.0
GIT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_GIT_BIN = "/usr/bin/git"
SAFE_GIT_ARGS = (
    "--no-pager",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.sshCommand=/bin/false",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
    "-c",
    "core.attributesFile=/dev/null",
)
SAFE_GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_TERMINAL_PROMPT": "0",
    "LC_ALL": "C",
}

TestRunner = Callable[[Sequence[str], Path, Mapping[str, str], float], rp.CommandRun]


def account_home() -> Path:
    """Return the effective user's home directory from the password database."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def default_worktree_root() -> Path:
    return account_home() / ".local" / "share" / "shit-dev" / "revert-proof"


def _owner_ok(path: Path, uid: int, owners: set[int]) -> bool:
    if uid in owners:
        return True
    if uid == 65534 and bool(os.statvfs(path).f_flag & os.ST_RDONLY):
        return True
    return path == Path("/") and (path.lstat().st_mode & 0o222) == 0


def verify_git_executable(git_path: str = DEFAULT_GIT_BIN) -> str:
    """Verify an absolute regular git executable with safe ownership and ancestor permissions."""
    if (
        not isinstance(git_path, str)
        or not os.path.isabs(git_path)
        or "\x00" in git_path
    ):
        raise rp.RevertProofError("git executable must be an absolute path")
    binary = Path(git_path)
    if ".." in binary.parts or binary.anchor != "/":
        raise rp.RevertProofError("git executable path is not allowed")
    owners = {0}
    try:
        for component in (*reversed(binary.parents), binary):
            info = component.lstat()
            expected = stat.S_ISREG if component == binary else stat.S_ISDIR
            if (
                not expected(info.st_mode)
                or not _owner_ok(component, info.st_uid, owners)
                or (info.st_mode & 0o022)
            ):
                raise rp.RevertProofError(
                    "untrusted git executable ownership or permissions"
                )
        if binary.resolve(strict=True) != binary or not os.access(binary, os.X_OK):
            raise rp.RevertProofError("git executable is symlinked or not executable")
    except OSError:
        raise rp.RevertProofError("git executable is unavailable") from None
    return str(binary)


def _has_proc_fd() -> bool:
    return os.path.isdir("/proc/self/fd")


def _check_executable_ancestors(path: Path, owners: set[int]) -> None:
    """Verify every ancestor component of `path` (allowing trusted symlinks) has strict ownership and mode."""
    for anc in reversed(path.parents):
        info = anc.lstat()
        if stat.S_ISLNK(info.st_mode):
            if not _owner_ok(anc, info.st_uid, owners):
                raise rp.RevertProofError(
                    "python executable has an untrusted symlink ancestor"
                )
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise rp.RevertProofError("python executable has a non-directory ancestor")
        sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
        if not _owner_ok(anc, info.st_uid, owners):
            raise rp.RevertProofError(
                "python executable has an ancestor owned by another user"
            )
        if trust.unsafe_write(info) and not sticky_root:
            raise rp.RevertProofError(
                "python executable has a group- or world-writable ancestor directory"
            )


def open_python_executable(py_path: str | None) -> tuple[str, str, int]:
    """Open and return `(argv0, exec_path, fd)` for descriptor-pinned Python execution.

    When `py_path is None`, pins the already-running interpreter inode via `/proc/self/exe`
    while keeping `argv0 = sys.executable` (preserving virtualenv `pyvenv.cfg` discovery).
    Because the caller is already executing this exact mapped kernel ELF inode, Linux
    `ETXTBSY` blocks in-place modification, and `/proc/self/fd/<fd>` prevents path/rename
    TOCTOU even under world-writable or image-builder-owned toolchains (such as GitHub
    Actions `/opt/hostedtoolcache` where `configure-system.sh` runs `chmod -R 777 /opt`),
    the default branch checks only `S_ISREG` and executable mode (`0o111`). When an explicit
    `--python PATH` is supplied, enforces strict `st_uid in {0, euid}` and `(st_mode & 0o022) == 0`
    on the binary. Ancestors allow verified private-group writes and root-owned sticky directories.
    Execution pins the verified `O_NOFOLLOW` descriptor via `/proc/self/fd/<fd>`.
    """
    if not _has_proc_fd():
        raise rp.RevertProofError(
            "/proc/self/fd is required for descriptor-pinned Python execution"
        )
    if py_path is None:
        argv0 = sys.executable
        if not isinstance(argv0, str) or not os.path.isabs(argv0) or "\x00" in argv0:
            raise rp.RevertProofError("sys.executable is not a valid absolute path")
        fd = -1
        try:
            fd = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not (
                info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            ):
                raise rp.RevertProofError(
                    "running python interpreter failed regular-executable checks"
                )
        except rp.RevertProofError:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise
        except OSError:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise rp.RevertProofError(
                "could not pin running python interpreter via /proc/self/exe"
            ) from None
        return argv0, f"/proc/self/fd/{fd}", fd

    uid = os.geteuid()
    owners = {0, uid}

    if (
        not isinstance(py_path, str)
        or not py_path
        or not os.path.isabs(py_path)
        or "\x00" in py_path
    ):
        raise rp.RevertProofError("python executable must be an absolute path")
    candidate = Path(py_path)
    if ".." in candidate.parts or candidate.anchor != "/":
        raise rp.RevertProofError("python executable path must not contain '..'")
    fd = -1
    try:
        _check_executable_ancestors(candidate, owners)
        linfo = candidate.lstat()
        if not _owner_ok(candidate, linfo.st_uid, owners):
            raise rp.RevertProofError("python executable is owned by another user")
        if not stat.S_ISLNK(linfo.st_mode) and (linfo.st_mode & 0o022):
            raise rp.RevertProofError(
                "python executable is writable by group or others"
            )
        resolved = Path(os.path.realpath(candidate))
        if not resolved.is_absolute() or ".." in resolved.parts:
            raise rp.RevertProofError("python executable resolved path is invalid")
        _check_executable_ancestors(resolved, owners)
        fd = os.open(str(resolved), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        rinfo = os.fstat(fd)
        if (
            not stat.S_ISREG(rinfo.st_mode)
            or not _owner_ok(resolved, rinfo.st_uid, owners)
            or (rinfo.st_mode & 0o022)
            or not (rinfo.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            or not os.access(str(resolved), os.X_OK)
        ):
            raise rp.RevertProofError(
                "python executable target failed ownership or permission checks"
            )
    except rp.RevertProofError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise rp.RevertProofError("python executable is unavailable") from None
    argv0 = (
        str(candidate)
        if (candidate.parent.parent / "pyvenv.cfg").is_file()
        or (candidate.parent / "pyvenv.cfg").is_file()
        else str(resolved)
    )
    return argv0, f"/proc/self/fd/{fd}", fd


_DANGEROUS_GIT_CONFIG_EXACT = frozenset(
    {
        "core.hookspath",
        "core.fsmonitor",
        "core.sshcommand",
        "core.askpass",
        "core.pager",
        "core.editor",
        "core.gitproxy",
        "core.attributesfile",
        "credential.helper",
        "gpg.program",
        "init.templatedir",
        "protocol.ext.allow",
        "submodule.recurse",
        "fetch.recursesubmodules",
    }
)


def _is_dangerous_git_config_key(key: str) -> bool:
    """True when a repo-local git config key can execute external commands or include hidden config."""
    low = key.lower().strip()
    if not low:
        return False
    if low in _DANGEROUS_GIT_CONFIG_EXACT:
        return True
    if low.startswith(("filter.", "include.", "includeif.")):
        return True
    if low.startswith("diff.") and low.endswith((".command", ".textconv", ".external")):
        return True
    if low.startswith("merge.") and low.endswith(".driver"):
        return True
    if low.startswith("credential.") and low.endswith(".helper"):
        return True
    if low.startswith("gpg.") and low.endswith(".program"):
        return True
    return low.startswith("remote.") and low.endswith(
        (".uploadpack", ".receivepack", ".vcs")
    )


def _audit_repo_git_config(git_bin: str, repo_root: Path) -> None:
    """Inspect repo-local/worktree git config and fail closed if command-executing hooks/filters exist."""
    raw = _git_checked(
        git_bin,
        repo_root,
        "config",
        "--show-scope",
        "--no-includes",
        "--null",
        "--list",
        timeout=30.0,
    )
    if not raw:
        return
    tokens = raw.split(b"\0")
    if tokens[-1] != b"":
        raise rp.RevertProofError("malformed git config audit output")
    tokens.pop()
    if len(tokens) % 2 != 0:
        raise rp.RevertProofError("malformed scoped git config audit output")
    for scope_b, entry_b in zip(tokens[0::2], tokens[1::2], strict=True):
        scope = scope_b.decode("ascii", "replace")
        if scope == "command":
            continue
        key = entry_b.split(b"\n", 1)[0].decode("utf-8", "replace")
        if _is_dangerous_git_config_key(key):
            raise rp.RevertProofError(
                f"refused unsafe {scope} git config key: {rp.sanitize_line(key, limit=120)}"
            )


def _run_bounded_subprocess(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float,
    max_output: int,
    input_bytes: bytes | None = None,
    executable: str | None = None,
    pass_fds: Sequence[int] = (),
) -> tuple[int | None, bytes, bytes, bool, float, bool]:
    """Run one bounded subprocess in its own session with process-group cleanup."""
    exec_target = executable if executable is not None else (argv[0] if argv else "")
    if not argv or not os.path.isabs(exec_target):
        raise rp.RevertProofError("subprocess executable must be an absolute path")
    prepare_sigchld()
    started = time.monotonic()
    deadline = started + timeout
    try:
        proc = subprocess.Popen(
            list(argv),
            executable=executable,
            cwd=str(cwd),
            env=dict(env),
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
            pass_fds=tuple(pass_fds),
        )
    except OSError as exc:
        raise rp.RevertProofError(
            f"could not start subprocess ({type(exc).__name__})"
        ) from None

    manage(proc)
    sel = selectors.DefaultSelector()
    bufs = {"out": bytearray(), "err": bytearray()}
    capped = False
    timed_out = False
    rc: int | None = None
    in_view = memoryview(input_bytes) if input_bytes is not None else None
    in_offset = 0
    try:
        if proc.stdin is not None and in_view is not None:
            os.set_blocking(proc.stdin.fileno(), False)
            if len(in_view) == 0:
                proc.stdin.close()
            else:
                sel.register(proc.stdin, selectors.EVENT_WRITE, "in")
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "out")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "err")

        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            for key, _ in sel.select(left):
                tag = str(key.data)
                if tag == "in":
                    assert proc.stdin is not None and in_view is not None
                    try:
                        written = os.write(
                            proc.stdin.fileno(), in_view[in_offset : in_offset + 65536]
                        )
                        in_offset += written
                    except BrokenPipeError:
                        sel.unregister(proc.stdin)
                        with contextlib.suppress(OSError):
                            proc.stdin.close()
                    except BlockingIOError:
                        continue
                    else:
                        if in_offset >= len(in_view):
                            sel.unregister(proc.stdin)
                            with contextlib.suppress(OSError):
                                proc.stdin.close()
                    continue
                stream = proc.stdout if tag == "out" else proc.stderr
                if stream is None:
                    continue
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                if len(bufs[tag]) < max_output:
                    remaining = max_output - len(bufs[tag])
                    bufs[tag].extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        capped = True
                else:
                    capped = True

        if not timed_out:
            left = max(0.0, deadline - time.monotonic())
            try:
                wait_unreaped(proc, left)
            except TimeoutError:
                timed_out = True
    finally:
        sel.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        kill_and_reap(proc)
        rc = proc.returncode
    duration = time.monotonic() - started
    return (
        None if timed_out else rc,
        bytes(bufs["out"]),
        bytes(bufs["err"]),
        timed_out,
        duration,
        capped,
    )


def run_test_command(
    argv: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    timeout: float,
    *,
    executable: str | None = None,
    pass_fds: Sequence[int] = (),
) -> rp.CommandRun:
    """Run one bounded test command in an isolated process group with capped output."""
    rc, out_b, err_b, timed_out, duration, capped = _run_bounded_subprocess(
        argv,
        cwd=cwd,
        env=env,
        timeout=timeout,
        max_output=rp.MAX_OUTPUT_BYTES,
        executable=executable,
        pass_fds=pass_fds,
    )
    return rp.CommandRun(
        rc=rc,
        stdout=out_b.decode("utf-8", "replace"),
        stderr=err_b.decode("utf-8", "replace"),
        timed_out=timed_out,
        duration_s=duration,
        capped=capped,
    )


def _run_git(
    git_bin: str,
    cwd: Path,
    *args: str,
    timeout: float = GIT_TIMEOUT_S,
    input_bytes: bytes | None = None,
) -> tuple[int, bytes, bytes]:
    argv = [git_bin, *SAFE_GIT_ARGS, *args]
    rc, out_b, err_b, timed_out, _dur, capped = _run_bounded_subprocess(
        argv,
        cwd=cwd,
        env=SAFE_GIT_ENV,
        timeout=timeout,
        max_output=GIT_MAX_OUTPUT_BYTES,
        input_bytes=input_bytes,
    )
    if timed_out:
        raise rp.RevertProofError(f"git {args[0]} timed out after {timeout:.0f}s")
    if capped:
        raise rp.RevertProofError(f"git {args[0]} output exceeded size cap")
    assert rc is not None
    return rc, out_b, err_b


def _git_checked(
    git_bin: str,
    cwd: Path,
    *args: str,
    timeout: float = GIT_TIMEOUT_S,
    input_bytes: bytes | None = None,
) -> bytes:
    rc, out_b, err_b = _run_git(
        git_bin, cwd, *args, timeout=timeout, input_bytes=input_bytes
    )
    if rc != 0:
        snippet = rp.sanitize_line(err_b.decode("utf-8", "replace"), limit=200)
        raise rp.RevertProofError(f"git {args[0]} failed (exit {rc}): {snippet}")
    return out_b


def ensure_private_root(root: Path, repo_root: Path) -> Path:
    """Ensure `root` is a caller-owned 0o700 directory outside `repo_root`, without following links."""
    abs_root = Path(os.path.abspath(root))
    if not abs_root.is_absolute() or ".." in abs_root.parts:
        raise rp.RevertProofError("worktree root must be an absolute path without '..'")
    parts = abs_root.parts
    if len(parts) < 2:
        raise rp.RevertProofError("worktree root must not be the filesystem root '/'")
    uid = os.geteuid()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(parts[0], flags)
    try:
        for idx, part in enumerate(parts[1:], start=1):
            try:
                nxt = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(part, stat.S_IRWXU, dir_fd=fd)
                nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise rp.RevertProofError(
                    "worktree root contains a non-directory component"
                )
            is_last = idx == len(parts) - 1
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, uid):
                raise rp.RevertProofError(
                    "worktree root has a parent owned by another user"
                )
            if is_last:
                if info.st_uid != uid:
                    raise rp.RevertProofError(
                        "worktree root must be owned by the current user"
                    )
                if stat.S_IMODE(info.st_mode) != stat.S_IRWXU:
                    raise rp.RevertProofError(
                        "worktree root must have exact 0o700 permissions"
                    )
            elif trust.unsafe_write(info) and not sticky_root:
                raise rp.RevertProofError(
                    "worktree root has a parent directory writable by group or others"
                )
    except OSError as exc:
        raise rp.RevertProofError(
            f"cannot prepare worktree root ({type(exc).__name__})"
        ) from None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    real_root = Path(os.path.realpath(abs_root))
    if (
        real_root == repo_root
        or real_root.is_relative_to(repo_root)
        or repo_root.is_relative_to(real_root)
    ):
        raise rp.RevertProofError("worktree root must be outside the target repository")
    return real_root


def _safe_child_env(
    base_env: Mapping[str, str],
    worktree: Path,
    synthetic_home: Path,
) -> dict[str, str]:
    """Allowlisted child environment with synthetic HOME and PYTHONPATH pinned to throwaway worktree."""
    env = {
        k: v
        for k, v in base_env.items()
        if k in rp.ALLOWED_CHILD_ENV or rp.SAFE_LC_RE.fullmatch(k)
    }
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["HOME"] = str(synthetic_home)
    env["XDG_CONFIG_HOME"] = str(synthetic_home / ".config")
    env["XDG_STATE_HOME"] = str(synthetic_home / ".local" / "state")
    env["XDG_CACHE_HOME"] = str(synthetic_home / ".cache")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    py_entries: list[str] = []
    src_dir = worktree / "src"
    if src_dir.is_dir():
        py_entries.append(str(src_dir))
    py_entries.append(str(worktree))
    tests_dir = worktree / "tests"
    if tests_dir.is_dir():
        py_entries.append(str(tests_dir))
    env["PYTHONPATH"] = os.pathsep.join(py_entries)
    return env


def _create_synthetic_home(root_real: Path) -> Path:
    home_dir = root_real / f"rp-home-{secrets.token_hex(12)}"
    os.mkdir(home_dir, stat.S_IRWXU)
    try:
        for rel in (
            Path(".config"),
            Path(".local"),
            Path(".local/state"),
            Path(".cache"),
        ):
            os.mkdir(home_dir / rel, stat.S_IRWXU)
    except BaseException:
        shutil.rmtree(home_dir, ignore_errors=True)
        raise
    return home_dir


def _cleanup_synthetic_home(root_real: Path, home_dir: Path | None) -> bool:
    if home_dir is None:
        return True
    if not home_dir.exists() and not home_dir.is_symlink():
        return True
    if (
        home_dir.parent != root_real
        or not home_dir.name.startswith("rp-home-")
        or home_dir.is_symlink()
    ):
        return False
    try:
        shutil.rmtree(home_dir)
    except OSError:
        return False
    return not home_dir.exists() and not home_dir.is_symlink()


def _cleanup_worktree(
    git_bin: str,
    repo_root: Path,
    root_real: Path,
    wt_dir: Path,
) -> bool:
    removed_via_git = False
    try:
        rc, _, _ = _run_git(
            git_bin,
            repo_root,
            "worktree",
            "remove",
            "--force",
            str(wt_dir),
            timeout=60.0,
        )
        if rc == 0 and not wt_dir.exists() and not wt_dir.is_symlink():
            removed_via_git = True
    except rp.RevertProofError:
        removed_via_git = False

    dir_removed = removed_via_git
    if wt_dir.exists() or wt_dir.is_symlink():
        if (
            wt_dir.parent == root_real
            and wt_dir.name.startswith("rp-")
            and not wt_dir.is_symlink()
        ):
            try:
                shutil.rmtree(wt_dir)
                dir_removed = True
            except OSError:
                dir_removed = False
        else:
            dir_removed = False

    prune_ok = False
    try:
        prune_rc, _, _ = _run_git(git_bin, repo_root, "worktree", "prune", timeout=30.0)
        prune_ok = prune_rc == 0
    except rp.RevertProofError:
        prune_ok = False

    if not dir_removed or wt_dir.exists() or wt_dir.is_symlink():
        return False
    # If git worktree remove failed and we fell back to rmtree, prune MUST succeed so metadata never leaks.
    return prune_ok


def _rev_parse_commit(git_bin: str, repo_root: Path, ref: str, label: str) -> str:
    raw = _git_checked(
        git_bin,
        repo_root,
        "rev-parse",
        "--verify",
        "--end-of-options",
        f"{ref}^{{commit}}",
    )
    return rp.validate_sha40(raw.decode("ascii", "replace").strip(), label=label)


def _revert_files_in_worktree(
    git_bin: str,
    wt_dir: Path,
    *,
    restore_sha: str,
    commit_sha: str,
    head_sha: str,
    selected: Mapping[str, str],
) -> None:
    if commit_sha and commit_sha != head_sha:
        patch = _git_checked(
            git_bin,
            wt_dir,
            "diff",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
            commit_sha,
            restore_sha,
            "--",
            *sorted(selected),
        )
        if not patch:
            raise rp.RevertProofError(
                "no diff bytes produced when reverting selected files from commit"
            )
        _git_checked(
            git_bin, wt_dir, "apply", "--check", "--index", "-", input_bytes=patch
        )
        _git_checked(git_bin, wt_dir, "apply", "--index", "-", input_bytes=patch)
        return

    added = sorted(p for p, status in selected.items() if status == "A")
    existing = sorted(p for p, status in selected.items() if status != "A")
    if added:
        _git_checked(git_bin, wt_dir, "rm", "-f", "--", *added)
    if existing:
        _git_checked(git_bin, wt_dir, "checkout", restore_sha, "--", *existing)


def run_revert_proof(
    repo: Path,
    *,
    base_ref: str = "origin/main",
    head_ref: str = "HEAD",
    commit_ref: str = "",
    targets: Sequence[str] = (),
    test_targets: Sequence[str],
    runner: str = "pytest",
    skip_baseline: bool = False,
    timeout: int = rp.DEFAULT_TIMEOUT,
    test_globs: Sequence[str] = (),
    worktree_root: Path,
    env: Mapping[str, str],
    git_path: str = DEFAULT_GIT_BIN,
    python_exe: str | None = None,
    test_runner: TestRunner = run_test_command,
    now: dt.datetime | None = None,
) -> rp.RevertProofReport:
    """Execute a full revert proof inside an isolated throwaway worktree."""
    stamp = rp.utc_now_iso(now)
    plan = rp.build_plan(
        base_ref=base_ref,
        head_ref=head_ref,
        commit_ref=commit_ref,
        targets=targets,
        test_targets=test_targets,
        runner=runner,
        skip_baseline=skip_baseline,
        timeout=timeout,
        test_globs=test_globs,
    )
    git_bin = verify_git_executable(git_path)

    if not repo.exists() or not repo.is_dir():
        raise rp.RevertProofError(
            "repository path does not exist or is not a directory"
        )
    repo_real = Path(os.path.realpath(repo))
    top_raw = _git_checked(git_bin, repo_real, "rev-parse", "--show-toplevel")
    repo_root = Path(os.path.realpath(top_raw.decode("utf-8", "strict").strip()))
    _audit_repo_git_config(git_bin, repo_root)
    root_real = ensure_private_root(worktree_root, repo_root)

    py_argv0, py_exec, py_fd = open_python_executable(python_exe)
    try:
        head_sha = _rev_parse_commit(git_bin, repo_root, plan["head_ref"], "--head")
        commit_sha = ""
        if plan["commit_ref"]:
            commit_sha = _rev_parse_commit(
                git_bin, repo_root, plan["commit_ref"], "--commit"
            )
            base_sha = _rev_parse_commit(
                git_bin, repo_root, f"{commit_sha}^", "--commit parent"
            )
            diff_raw = _git_checked(
                git_bin,
                repo_root,
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--name-status",
                "-z",
                base_sha,
                commit_sha,
                "--",
            )
        else:
            resolved_base = _rev_parse_commit(
                git_bin, repo_root, plan["base_ref"], "--base"
            )
            mb_raw = _git_checked(
                git_bin, repo_root, "merge-base", resolved_base, head_sha
            )
            base_sha = rp.validate_sha40(
                mb_raw.decode("ascii", "replace").strip(), label="merge-base"
            )
            diff_raw = _git_checked(
                git_bin,
                repo_root,
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--name-status",
                "-z",
                base_sha,
                head_sha,
                "--",
            )

        changes = rp.parse_diff_name_status(diff_raw)
        selected, kept_tests = rp.select_revert_files(
            changes,
            targets=plan["targets"],
            extra_test_globs=plan["test_globs"],
        )
        reverted_files = tuple(sorted(selected))
        wt_dir = root_real / f"rp-{secrets.token_hex(12)}"
        home_dir: Path | None = None

        baseline_run: rp.CommandRun | None = None
        reverted_run: rp.CommandRun | None = None
        code = rp.EXIT_ERROR
        result = "error"
        reason = "revert-failed"
        detail = ""
        cleaned_up = False

        def _invoke_tests(
            argv: Sequence[str],
            cwd: Path,
            child_env: Mapping[str, str],
            run_timeout: float,
        ) -> rp.CommandRun:
            if test_runner is run_test_command:
                return run_test_command(
                    argv,
                    cwd,
                    child_env,
                    run_timeout,
                    executable=py_exec,
                    pass_fds=(py_fd,),
                )
            return test_runner(argv, cwd, child_env, run_timeout)

        try:
            home_dir = _create_synthetic_home(root_real)
            _git_checked(
                git_bin, repo_root, "worktree", "add", "--detach", str(wt_dir), head_sha
            )
            child_env = _safe_child_env(env, wt_dir, home_dir)
            argv = rp.build_test_argv(
                py_argv0, plan["runner"], plan["test_targets"], wt_dir
            )

            baseline_passed = False
            if not plan["skip_baseline"]:
                baseline_run = _invoke_tests(
                    argv, wt_dir, child_env, float(plan["timeout"])
                )
                if baseline_run.timed_out:
                    code = rp.EXIT_TIMEOUT
                    result = "error"
                    reason = "baseline-timeout"
                    detail = f"baseline test run timed out after {plan['timeout']}s"
                elif baseline_run.rc != 0:
                    code = rp.EXIT_BASELINE_FAILED
                    result = "failed"
                    reason = "baseline-failed"
                    detail = f"baseline tests failed with exit {baseline_run.rc} before reverting the fix"
                else:
                    baseline_passed = True

            if plan["skip_baseline"] or baseline_passed:
                try:
                    _revert_files_in_worktree(
                        git_bin,
                        wt_dir,
                        restore_sha=base_sha,
                        commit_sha=commit_sha,
                        head_sha=head_sha,
                        selected=selected,
                    )
                except rp.RevertProofError as exc:
                    code = rp.EXIT_REVERT_ERROR
                    result = "error"
                    reason = "revert-failed"
                    detail = str(exc)
                else:
                    diff_rc, _, _ = _run_git(
                        git_bin, wt_dir, "diff", "--quiet", head_sha, "--", timeout=30.0
                    )
                    if diff_rc == 0:
                        code = rp.EXIT_REVERT_ERROR
                        result = "error"
                        reason = "no-revert-diff"
                        detail = (
                            "reverting selected files produced no difference from HEAD"
                        )
                    elif diff_rc != 1:
                        code = rp.EXIT_REVERT_ERROR
                        result = "error"
                        reason = "revert-diff-check-failed"
                        detail = (
                            f"could not verify revert diff (git diff exit {diff_rc})"
                        )
                    else:
                        reverted_run = _invoke_tests(
                            argv, wt_dir, child_env, float(plan["timeout"])
                        )
                        valid_fail, why = rp.judge_reverted_exit(
                            reverted_run,
                            runner=plan["runner"],
                            baseline_passed=baseline_passed,
                        )
                        if valid_fail:
                            code = rp.EXIT_VERIFIED
                            result = "verified"
                            reason = why
                            detail = (
                                f"tests failed as expected after reverting {len(reverted_files)} file(s) "
                                f"(exit {reverted_run.rc})"
                            )
                        elif why == "still-passed":
                            code = rp.EXIT_STILL_PASSED
                            result = "failed"
                            reason = "still-passed"
                            detail = "tests still passed (exit 0) after reverting the production fix"
                        elif why == "timeout":
                            code = rp.EXIT_TIMEOUT
                            result = "error"
                            reason = "reverted-timeout"
                            detail = (
                                f"reverted test run timed out after {plan['timeout']}s"
                            )
                        else:
                            code = rp.EXIT_REVERT_ERROR
                            result = "error"
                            reason = "invalid-reverted-exit"
                            detail = (
                                f"reverted test run exited with {reverted_run.rc}, "
                                "which is not a valid test failure proof"
                            )
        finally:
            wt_cleaned = _cleanup_worktree(git_bin, repo_root, root_real, wt_dir)
            home_cleaned = _cleanup_synthetic_home(root_real, home_dir)
            cleaned_up = wt_cleaned and home_cleaned
    finally:
        with contextlib.suppress(OSError):
            os.close(py_fd)

    if not cleaned_up:
        code = rp.EXIT_CLEANUP_FAILED
        result = "error"
        reason = "cleanup-failed"
        detail = f"throwaway worktree cleanup failed for {wt_dir.name}"

    return rp.RevertProofReport(
        code=code,
        result=result,
        reason=reason,
        detail=detail,
        repo=repo_root.name,
        base_ref=plan["base_ref"],
        base_sha=base_sha,
        head_ref=plan["head_ref"],
        head_sha=head_sha,
        commit_sha=commit_sha,
        reverted_files=reverted_files,
        kept_test_files=kept_tests,
        test_targets=tuple(plan["test_targets"]),
        runner=plan["runner"],
        baseline_skipped=plan["skip_baseline"],
        baseline_exit=None if baseline_run is None else baseline_run.rc,
        baseline_timed_out=False if baseline_run is None else baseline_run.timed_out,
        baseline_duration_s=0.0 if baseline_run is None else baseline_run.duration_s,
        baseline_excerpt=(
            ""
            if baseline_run is None
            else rp.clean_excerpt(baseline_run.stdout, baseline_run.stderr)
        ),
        reverted_exit=None if reverted_run is None else reverted_run.rc,
        reverted_timed_out=False if reverted_run is None else reverted_run.timed_out,
        reverted_duration_s=0.0 if reverted_run is None else reverted_run.duration_s,
        reverted_excerpt=(
            ""
            if reverted_run is None
            else rp.clean_excerpt(reverted_run.stdout, reverted_run.stderr)
        ),
        cleaned_up=cleaned_up,
        timestamp=stamp,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="revert_proof_run.py",
        allow_abbrev=False,
        description=(
            "Run isolated revert-proof verification in a detached throwaway worktree "
            "(never mutating the caller's checkout). See docs/revert-proof.md."
        ),
    )
    parser.add_argument(
        "--plan",
        default="",
        help="path to a strict JSON plan produced by `shit revert-proof` (below cwd)",
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="path to the git repository or worktree to verify (default: current directory)",
    )
    parser.add_argument(
        "--base", default="origin/main", help="base git ref (default: origin/main)"
    )
    parser.add_argument("--head", default="HEAD", help="head git ref (default: HEAD)")
    parser.add_argument(
        "--commit", default="", help="optional single commit SHA to revert"
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="relative production file path to revert (repeatable)",
    )
    parser.add_argument(
        "--test",
        "--pytest",
        dest="test_targets",
        action="append",
        default=[],
        help="test file or pytest nodeid to run (repeatable; required unless --plan is used)",
    )
    parser.add_argument(
        "--runner",
        choices=rp.TEST_RUNNERS,
        default="pytest",
        help="test runner module (default: pytest)",
    )
    parser.add_argument(
        "--skip-baseline", action="store_true", help="skip baseline pass"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=rp.DEFAULT_TIMEOUT,
        help=f"per-run timeout in seconds ({rp.MIN_TIMEOUT} to {rp.MAX_TIMEOUT})",
    )
    parser.add_argument(
        "--test-glob",
        action="append",
        default=[],
        help="extra relative POSIX glob classifying test files (repeatable)",
    )
    parser.add_argument(
        "--worktree-root",
        default="",
        help="private 0o700 directory for throwaway worktrees (outside target repo)",
    )
    parser.add_argument(
        "--git",
        default=DEFAULT_GIT_BIN,
        help=f"absolute path to trusted git binary (default: {DEFAULT_GIT_BIN})",
    )
    parser.add_argument(
        "--python",
        default="",
        help="absolute path to Python interpreter used to run tests (default: current interpreter)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit one structured JSON receipt line instead of human-readable output",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    test_runner: TestRunner = run_test_command,
    out=None,
    err=None,
) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else rp.EXIT_ERROR

    run_env = os.environ if env is None else env
    base_dir = Path.cwd() if cwd is None else cwd
    try:
        if args.plan:
            if (
                args.target
                or args.test_targets
                or args.commit
                or args.skip_baseline
                or args.test_glob
                or args.base != "origin/main"
                or args.head != "HEAD"
                or args.runner != "pytest"
                or args.timeout != rp.DEFAULT_TIMEOUT
            ):
                raise rp.RevertProofError(
                    "pass either --plan or direct proof options, not both"
                )
            plan_bytes = read_bounded(base_dir / args.plan, rp.PLAN_LIMIT, base_dir)
            plan = rp.parse_plan(plan_bytes)
        else:
            plan = rp.build_plan(
                base_ref=args.base,
                head_ref=args.head,
                commit_ref=args.commit,
                targets=tuple(args.target),
                test_targets=tuple(args.test_targets),
                runner=args.runner,
                skip_baseline=bool(args.skip_baseline),
                timeout=args.timeout,
                test_globs=tuple(args.test_glob),
            )
        wt_root = (
            Path(args.worktree_root) if args.worktree_root else default_worktree_root()
        )
        report = run_revert_proof(
            Path(args.repo),
            base_ref=plan["base_ref"],
            head_ref=plan["head_ref"],
            commit_ref=plan["commit_ref"],
            targets=plan["targets"],
            test_targets=plan["test_targets"],
            runner=plan["runner"],
            skip_baseline=plan["skip_baseline"],
            timeout=plan["timeout"],
            test_globs=plan["test_globs"],
            worktree_root=wt_root,
            env=run_env,
            git_path=args.git,
            python_exe=args.python or None,
            test_runner=test_runner,
        )
    except ShitError as exc:
        print(f"revert-proof: {exc.message} (exit {exc.code})", file=err)
        return exc.code
    except rp.RevertProofError as exc:
        print(f"revert-proof: {rp.sanitize_line(str(exc))}", file=err)
        return exc.code

    if args.json:
        print(rp.format_json_line(report.to_dict()), file=out)
    else:
        for line in report.lines():
            print(line, file=out)
    return report.code


if __name__ == "__main__":
    raise SystemExit(main())
