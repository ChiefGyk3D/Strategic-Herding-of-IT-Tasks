#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the clone policy probes and optional isolated repository scan."""

from __future__ import annotations

import argparse
import os
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shit import clone_guard as policy
from shit.clone_guard import (
    TRUSTED_SYSTEM_PATH,
    CloneDecision,
    CloneGuardConfig,
    CloneGuardError,
)
from shit.trust import unsafe_write


def _owner_ok(path: Path, uid: int, owners: set[int]) -> bool:
    if uid in owners:
        return True
    # Read-only system mounts inside an unprivileged user namespace expose uid 65534 (overflowuid),
    # and bwrap root "/" can be owned by the outer user with mode 0555 (no write bits).
    if uid == 65534 and bool(os.statvfs(path).f_flag & os.ST_RDONLY):
        return True
    return path == Path("/") and (path.lstat().st_mode & 0o222) == 0


def verify_executable(path: str, *, allow_user_owned: bool = False) -> str:
    """Verify an absolute regular executable owned by root (or euid only if explicitly opted in) with safe ancestors."""
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
        raise CloneGuardError("executable must be an absolute path")
    binary = Path(path)
    if ".." in binary.parts or binary.anchor != "/" or binary.parts[1:2] == ("tmp",):
        raise CloneGuardError("executable path not allowed")
    owners = {0, os.geteuid()} if allow_user_owned else {0}
    try:
        for component in (*reversed(binary.parents), binary):
            info = component.lstat()
            expected = stat.S_ISREG if component == binary else stat.S_ISDIR
            if (
                not expected(info.st_mode)
                or not _owner_ok(component, info.st_uid, owners)
                or (info.st_mode & 0o022)
            ):
                raise CloneGuardError("untrusted executable ownership or permissions")
        if binary.resolve(strict=True) != binary or not os.access(binary, os.X_OK):
            raise CloneGuardError("executable is symlinked or not executable")
    except OSError as exc:
        raise CloneGuardError("executable unavailable") from exc
    return str(binary)


def _is_trusted_path_dir(entry: str, *, allow_user_owned: bool) -> bool:
    if (
        not entry
        or not entry.startswith("/")
        or entry == "/tmp"
        or entry.startswith("/tmp/")
    ):
        return False
    p = Path(entry)
    if ".." in p.parts:
        return False
    owners = {0, os.geteuid()} if allow_user_owned else {0}
    try:
        for component in (*reversed(p.parents), p):
            info = component.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or not _owner_ok(component, info.st_uid, owners)
                or (info.st_mode & 0o022)
            ):
                return False
        return p.resolve(strict=True) == p
    except OSError:
        return False


def _read_fd_bounded(fd: int, deadline: float, limit: int = 65536) -> bytes:
    """Non-blocking deadline- and size-bounded pipe reader."""
    data = bytearray()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        with selectors.PollSelector() as poll:
            poll.register(fd, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not poll.select(left):
                    raise TimeoutError("child read timed out")
                try:
                    chunk = os.read(fd, min(16384, limit + 1 - len(data)))
                except BlockingIOError:
                    continue
                if not chunk:
                    return bytes(data)
                data.extend(chunk)
                if len(data) > limit:
                    raise CloneGuardError("child output exceeded limit")
    finally:
        os.set_blocking(fd, blocking)


def _has_git_insteadof(
    cfg: CloneGuardConfig,
    cwd: Path | None,
    caller_env: Mapping[str, str] | None = None,
) -> bool:
    """Return True (or fail-closed True on error) if local Git config contains url insteadOf or helper overrides."""
    try:
        git_bin = verify_executable(
            cfg.git_path, allow_user_owned=cfg.allow_user_owned_binaries
        )
        if cwd is not None and not cwd.is_dir():
            return True
        cmd = [
            git_bin,
            "config",
            "--null",
            "--get-regexp",
            (
                r"^(url\..*\.(insteadof|pushinsteadof)|remote\..*\.(vcs|uploadpack)|"
                r"core\.(sshcommand|gitproxy|fsmonitor|hookspath|pager|askpass|editor)|"
                r"fetch\.recursesubmodules|submodule\.recurse|"
                r"http\.(.*\.)?(sslverify|sslcainfo|sslcapath)|init\.templatedir|pager\.|filter\.|diff\.|difftool\.|merge\.|mergetool\.|gpg\.|uploadpack\.|"
                r"credential\..*helper)$"
            ),
        ]
        src_env = os.environ if caller_env is None else caller_env
        env = {"PATH": TRUSTED_SYSTEM_PATH, "LC_ALL": "C"}
        for key in ("HOME", "XDG_CONFIG_HOME"):
            if key in src_env:
                env[key] = src_env[key]
        rc, data = _capture(cmd, env, cwd, timeout=5, limit=65536)
        for binary in policy.parse_git_config(cfg, rc, data):
            verify_executable(binary, allow_user_owned=cfg.allow_user_owned_binaries)
        return False
    except (OSError, subprocess.SubprocessError, TimeoutError, CloneGuardError):
        return True


def _capture(
    cmd: list[str],
    env: Mapping[str, str],
    cwd: Path | None,
    *,
    timeout: float,
    limit: int,
) -> tuple[int, bytes]:
    """Close the pipe even on timeout or overflow, and reap the child."""
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    assert proc.stdout is not None
    with proc.stdout:
        try:
            data = _read_fd_bounded(proc.stdout.fileno(), deadline, limit)
            return proc.wait(timeout=max(0, deadline - time.monotonic())), data
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=2)
            raise


def check_command(
    command: str,
    cfg: CloneGuardConfig,
    *,
    cwd: Path | None = None,
    environ: Mapping[str, str] | None = None,
    check_insteadof: bool = True,
) -> CloneDecision:
    """Answer policy probes. The CLI always checks Git configuration."""
    policy.validate_config(cfg)
    env = os.environ if environ is None else environ
    path = env.get("PATH", "")
    unsafe_path = "PATH" in env and any(
        not _is_trusted_path_dir(entry, allow_user_owned=cfg.allow_user_owned_binaries)
        for entry in path.split(":")
    )
    checks = policy.check_command(
        command, cfg, cwd=cwd, environ=env, unsafe_path=unsafe_path
    )
    try:
        request = next(checks)
        while True:
            if isinstance(request, policy.GitConfigCheck):
                ok = not check_insteadof or not _has_git_insteadof(
                    cfg, request.cwd, env
                )
            elif isinstance(request, policy.ExecutableCheck):
                program = request.program
                binary = (
                    program
                    if "/" in program
                    else shutil.which(program, path=path)
                    if path
                    else None
                )
                try:
                    ok = binary is not None and bool(
                        verify_executable(
                            binary, allow_user_owned=cfg.allow_user_owned_binaries
                        )
                    )
                except CloneGuardError:
                    ok = False
            else:
                raise CloneGuardError("unknown policy check")
            request = checks.send(ok)
    except StopIteration as result:
        return result.value


def build_scanner_argv(
    cfg: CloneGuardConfig, url: str, *, ref: str | None = None
) -> list[str]:
    argv = policy.build_scanner_argv(cfg, url, ref=ref)
    argv[0] = verify_executable(
        argv[0],
        allow_user_owned=cfg.allow_user_owned_binary or cfg.allow_user_owned_binaries,
    )
    token = os.environ.get("SNYK_TOKEN")
    if token and any(token in arg for arg in argv):
        raise CloneGuardError("scanner credential in arguments")
    return argv


def _check_policy_access(path: Path, info: os.stat_result) -> None:
    # Even a read-only file can be chmod'd by its owner or replaced via a parent.
    if (
        info.st_uid == os.geteuid()
        or info.st_mode & 0o022
        or os.access(path, os.W_OK, effective_ids=True)
    ):
        raise CloneGuardError("untrusted config ownership or permissions")


def _load_config(
    path: Path, *, allow_user_owned_config: bool = False
) -> CloneGuardConfig:
    path = path.absolute()
    if ".." in path.parts or path.anchor != "/":
        raise CloneGuardError("invalid config path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise CloneGuardError("invalid config directory")
        if not allow_user_owned_config:
            _check_policy_access(parent, info)
        elif unsafe_write(info) and not info.st_mode & stat.S_ISVTX:
            raise CloneGuardError("unsafe config directory")

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CloneGuardError("invalid config file")
        if allow_user_owned_config and info.st_uid == os.geteuid():
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise CloneGuardError("user-owned config requires mode 0600")
        else:
            _check_policy_access(path, info)
        data = stream.read(65537)
        if len(data) > 65536:
            raise CloneGuardError("config too large")
    return policy.parse_config(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument(
        "--allow-user-owned-config",
        action="store_true",
        help="Allow a private 0600 policy under user control for local testing only",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--command")
    action.add_argument("--scan")
    action.add_argument("--hook", action="store_true")
    parser.add_argument("--ref")
    args = parser.parse_args(argv)
    try:
        cfg = _load_config(
            args.config, allow_user_owned_config=args.allow_user_owned_config
        )
        if args.hook:
            data = _read_fd_bounded(sys.stdin.fileno(), time.monotonic() + 5, 1048576)
            args.command = policy.hook_command(data, Path.cwd())
        if args.scan is not None:
            cmd = build_scanner_argv(cfg, args.scan, ref=args.ref)
            rc, data = _capture(
                cmd,
                policy.build_scanner_env(cfg, os.environ),
                None,
                timeout=300,
                limit=1048576,
            )
            if rc == 0 and policy.scanner_passed(data, args.scan, args.ref):
                print("scan passed")
                return 0
        elif args.ref is None and args.command.strip() and "\0" not in args.command:
            decision = check_command(args.command, cfg, cwd=Path.cwd())
            if decision.allow:
                if not args.hook:
                    print(decision.reason)
                return 0
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        print("clone guard: configuration or execution failed", file=sys.stderr)
        return 2
    print("clone guard: denied", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
