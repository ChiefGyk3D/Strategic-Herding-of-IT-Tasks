#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Check rootless Podman or run one command in an isolated worktree.

/usr/bin/python3 -I scripts/podman_run.py --check [--json]
/usr/bin/python3 -I scripts/podman_run.py --image IMAGE --worktree DIR [options] -- CMD [ARGS...]
"""

from __future__ import annotations

import os
import sys

_ISOLATION_ERROR = "podman_run: use /usr/bin/python3 -I scripts/podman_run.py"

if __name__ == "__main__":
    # Only interpreter startup can prevent Python startup hooks from running.
    if not sys.flags.isolated:
        print(_ISOLATION_ERROR, file=sys.stderr)
        sys.exit(2)
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

import argparse
import contextlib
import json
import secrets
import select
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import NoReturn

from scripts._process_group import (
    kill_and_reap,
    leader_exited,
    manage,
    prepare_sigchld,
    wait_unreaped,
)
from shit import podman

MAX_OUTPUT_BYTES = 1_048_576
_MAX_INFO_BYTES = 1024 * 1024
_CLEANUP_TIMEOUT_S = 5
_INSPECT_TIMEOUT_S = 30.0


def _remaining_timeout(deadline: float, args: Sequence[str], timeout_s: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(args, timeout_s)
    return remaining


class _CliError(Exception):
    """A fixed diagnostic from this script."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse includes raw argument values in its diagnostics.
        raise _CliError("invalid arguments, see --help")


def _read_bounded(
    proc: subprocess.Popen[bytes],
    limit: int,
    timeout_s: float,
    check_signal: Callable[[], None],
    *,
    label: str = "Podman info",
    deadline: float | None = None,
) -> bytes:
    """Read stdout up to `limit` bytes within `timeout_s` or `deadline`, checking signals."""
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    if deadline is None:
        deadline = time.monotonic() + timeout_s
    chunks: list[bytes] = []
    total = 0

    def interval() -> float:
        check_signal()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(proc.args, timeout_s)
        return min(remaining, 0.1)

    with selectors.PollSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while True:
            events = sel.select(timeout=interval())
            if not events:
                check_signal()
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(proc.args, timeout_s)
                if leader_exited(proc, timeout=min(left, 0.1)):
                    break
                continue
            try:
                chunk = os.read(fd, min(65536, limit + 1 - total))
            except BlockingIOError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise _CliError(f"{label} output exceeded size limit")
            chunks.append(chunk)
    while True:
        wait_slice = interval()
        try:
            wait_unreaped(proc, wait_slice)
            break
        except TimeoutError:
            continue
    return b"".join(chunks)


def _parse(argv: list[str]) -> tuple[bool, podman.PodmanConfig | None, list[str]]:
    parser = _Parser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
        argument_default=argparse.SUPPRESS,
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--json", action="store_true", help="format --check as JSON")
    parser.add_argument("--image")
    parser.add_argument("--worktree", type=Path)
    parser.add_argument("--network")
    parser.add_argument("--allow-network", action="store_true")
    parser.add_argument("--allow-latest", action="store_true")
    parser.add_argument("--require-digest", action="store_true")
    parser.add_argument("--container-workdir")
    parser.add_argument("--cpus", type=float)
    parser.add_argument("--memory-mb", type=int)
    parser.add_argument("--pids-limit", type=int)
    parser.add_argument("--tmpfs-mb", type=int)
    parser.add_argument("--timeout", dest="timeout_s", type=int, metavar="SECONDS")
    parser.add_argument("--env", action="append", metavar="KEY=VAL")

    split = argv.index("--") if "--" in argv else len(argv)
    options = vars(parser.parse_args(argv[:split]))
    as_json = options.pop("json", False)
    if options.pop("check", False):
        if options or split != len(argv):
            raise _CliError("--check accepts only --json")
        return as_json, None, []
    if as_json or not {"image", "worktree"} <= options.keys() or split + 1 >= len(argv):
        raise _CliError("expected --image IMAGE --worktree DIR -- CMD [ARGS...]")
    env: dict[str, str] = {}
    for item in options.pop("env", []):
        name, sep, value = item.partition("=")
        if not name or not sep or name in env:
            raise _CliError("expected distinct --env KEY=VAL entries")
        env[name] = value
    return False, podman.PodmanConfig(env=env, **options), argv[split + 1 :]


def _podman_binary() -> str:
    """Check each component from the root down. Never follow a symlink."""
    for directory in ("/usr/local/bin", "/usr/bin", "/bin"):
        binary = Path(directory) / "podman"
        try:
            for path in (*reversed(binary.parents), binary):
                info = path.lstat()
                mode = info.st_mode
                expected = stat.S_ISREG if path == binary else stat.S_ISDIR
                if (
                    not expected(mode)
                    or info.st_uid != 0
                    or mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
                    or not mode & 0o111
                    or not os.access(path, os.X_OK)
                ):
                    raise _CliError("untrusted Podman installation")
        except FileNotFoundError:
            continue
        except OSError:
            raise _CliError("cannot verify Podman installation") from None
        return str(binary)
    raise _CliError("Podman missing from system directories")


@contextlib.contextmanager
def _defer_signals() -> Iterator[Callable[[], None]]:
    interrupted = 0

    def remember(signum: int, frame: object) -> None:
        nonlocal interrupted
        interrupted = interrupted or signum

    def check_signal() -> None:
        if interrupted:
            raise _Interrupted(interrupted)

    with contextlib.ExitStack() as stack:
        # Never raise inside Popen, file creation, or cleanup.
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(sig, remember)
            stack.callback(signal.signal, sig, previous)
        yield check_signal
    check_signal()


def _check(env: dict[str, str]) -> podman.PodmanStatus:
    if not hasattr(os, "getuid") or os.getuid() == 0 or os.geteuid() == 0:
        raise _CliError("a non-root user is required")
    binary = _podman_binary()
    try:
        prepare_sigchld()
    except RuntimeError:
        raise _CliError("Podman invocation failed") from None
    with _defer_signals() as check_signal:
        check_signal()
        proc = subprocess.Popen(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            [binary, "info", "--format", "json"],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
        manage(proc)
        try:
            raw = _read_bounded(proc, _MAX_INFO_BYTES, 10.0, check_signal)
            check_signal()
        finally:
            try:
                kill_and_reap(proc)
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
    if proc.returncode:
        raise _CliError("Podman info failed")
    status = podman.parse_info_json(raw, binary=binary)
    if not status.rootless:
        raise _CliError("rootless Podman is required")
    return status


@contextlib.contextmanager
def _environment_file(config: podman.PodmanConfig) -> Iterator[Path | None]:
    if not config.env:
        yield None
        return
    # Keep this outside the bind mount even when TMPDIR points into the checkout.
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        path = Path(directory) / "env"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                for key, value in config.env.items():
                    stream.write(f"{key}={value}\n")
            yield path
        finally:
            path.unlink(missing_ok=True)


class _Interrupted(Exception):
    """A termination request deferred until the child can be cleaned up."""


def _forward(
    proc: subprocess.Popen[bytes],
    timeout: float,
    check_signal: Callable[[], None],
    *,
    deadline: float | None = None,
) -> None:
    assert proc.stdout is not None and proc.stderr is not None
    if deadline is None:
        deadline = time.monotonic() + timeout

    def interval() -> float:
        check_signal()
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        return min(left, 0.1)

    with selectors.PollSelector() as reader, selectors.PollSelector() as writer:
        remaining = {}
        for source, target in ((proc.stdout, sys.stdout), (proc.stderr, sys.stderr)):
            fd = source.fileno()
            os.set_blocking(fd, False)
            reader.register(fd, selectors.EVENT_READ, target)
            remaining[fd] = MAX_OUTPUT_BYTES
        while reader.get_map():
            for key, _ in reader.select(interval()):
                fd = key.fd
                try:
                    chunk = os.read(fd, min(65536, remaining[fd] + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    reader.unregister(fd)
                    continue
                if len(chunk) > remaining[fd]:
                    raise _CliError("Podman run output exceeded size limit")
                remaining[fd] -= len(chunk)
                # Backpressure from a downstream pipe must not disable the deadline.
                dest = key.data.fileno()
                writer.register(dest, selectors.EVENT_WRITE)
                pending = memoryview(chunk)
                while pending:
                    if writer.select(interval()):
                        try:
                            sent = os.write(dest, pending[: select.PIPE_BUF])
                        except BlockingIOError:
                            continue
                        pending = pending[sent:]
                writer.unregister(dest)
    # Both pipes may close before the client exits.
    while True:
        wait_slice = interval()
        try:
            wait_unreaped(proc, wait_slice)
            return
        except TimeoutError:
            continue


def _run_bounded_command(
    args: list[str],
    env: dict[str, str],
    timeout_s: float,
    limit: int,
    check_signal: Callable[[], None],
    *,
    label: str,
    fail_message: str,
    deadline: float | None = None,
    on_launch: Callable[[], None] | None = None,
) -> bytes:
    if deadline is not None:
        _remaining_timeout(deadline, args, timeout_s)
    proc = subprocess.Popen(
        args,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        start_new_session=True,
    )
    if on_launch is not None:
        on_launch()
    manage(proc)
    try:
        raw = _read_bounded(
            proc, limit, timeout_s, check_signal, label=label, deadline=deadline
        )
        check_signal()
    finally:
        try:
            kill_and_reap(proc)
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
    if proc.returncode:
        raise _CliError(fail_message)
    return raw


def _remove(
    binary: str, name: str, env: dict[str, str], *, abnormal: bool = True
) -> bool:
    """Stop (when abnormal) and remove a container, then confirm with `container exists`."""
    if abnormal:
        try:
            subprocess.run(
                [binary, "kill", name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
                timeout=_CLEANUP_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        subprocess.run(
            [binary, "rm", "-f", "-t", "0", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
            timeout=_CLEANUP_TIMEOUT_S,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        # Podman `container exists`: 0 = exists, 1 = does not exist, 125/other = engine error.
        exists = subprocess.run(
            [binary, "container", "exists", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
            timeout=_CLEANUP_TIMEOUT_S,
            check=False,
        )
        gone = exists.returncode == 1
    except (OSError, subprocess.SubprocessError):
        gone = False
    if not gone:
        print("podman_run: container removal failed", file=sys.stderr)
    return gone


def _run(
    config: podman.PodmanConfig, command: list[str], binary: str, env: dict[str, str]
) -> int:
    try:
        prepare_sigchld()
    except RuntimeError:
        raise _CliError("Podman invocation failed") from None
    name = f"shit-podman-{secrets.token_hex(16)}"
    created = False
    abnormal = True
    cleaned = False

    def mark_created() -> None:
        nonlocal created
        created = True

    with _defer_signals() as check_signal:
        # Share one monotonic wall-clock deadline across create, inspect, and start.
        deadline = time.monotonic() + config.timeout_s
        try:
            with _environment_file(config) as path:
                create_args = podman.build_create_command(
                    config, command, name, binary=binary, env_file=path
                )
                podman.verify_worktree(config)
                check_signal()
                _run_bounded_command(
                    create_args,
                    env,
                    float(config.timeout_s),
                    _MAX_INFO_BYTES,
                    check_signal,
                    label="Podman create",
                    fail_message="Podman create failed",
                    deadline=deadline,
                    on_launch=mark_created,
                )

            podman.verify_worktree(config)
            check_signal()
            inspect_args = [
                binary,
                podman.DEFAULT_MOUNTS_FLAG,
                "inspect",
                "--format",
                "json",
                name,
            ]
            now = time.monotonic()
            inspect_remaining = deadline - now
            if inspect_remaining <= 0:
                raise subprocess.TimeoutExpired(inspect_args, float(config.timeout_s))
            inspect_timeout = min(inspect_remaining, _INSPECT_TIMEOUT_S)
            inspect_deadline = now + inspect_timeout
            inspect_raw = _run_bounded_command(
                inspect_args,
                env,
                inspect_timeout,
                _MAX_INFO_BYTES,
                check_signal,
                label="Podman inspect",
                fail_message="Podman inspect failed",
                deadline=inspect_deadline,
            )
            podman.parse_inspect_mounts(inspect_raw, config)

            podman.verify_worktree(config, scan=True)
            check_signal()
            start_args = podman.build_start_command(name, binary=binary)
            _remaining_timeout(deadline, start_args, float(config.timeout_s))
            proc = subprocess.Popen(
                start_args,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            manage(proc)
            failed = False
            try:
                _forward(proc, float(config.timeout_s), check_signal, deadline=deadline)
                check_signal()
            except BaseException:
                failed = True
                raise
            finally:
                try:
                    if failed:
                        cleaned = True
                        _remove(binary, name, env, abnormal=True)
                finally:
                    try:
                        kill_and_reap(proc)
                    finally:
                        for pipe in (proc.stdout, proc.stderr):
                            if pipe is not None:
                                pipe.close()
            rc = proc.returncode
            if rc is None:
                raise _CliError("Podman exit status unavailable")
            abnormal = False
            return rc if rc >= 0 else 128 - rc
        finally:
            if created and not cleaned:
                gone = _remove(binary, name, env, abnormal=abnormal)
                if not abnormal and not gone:
                    raise _CliError("could not verify container cleanup")


def main(argv: Sequence[str] | None = None) -> int:
    if not sys.flags.isolated:
        print(_ISOLATION_ERROR, file=sys.stderr)
        return 2
    as_json = False
    running = False
    exit_code = 2
    try:
        as_json, config, command = _parse(list(sys.argv[1:] if argv is None else argv))
        env = podman.client_env(os.environ)
        status = _check(env)
        if config is None:
            if as_json:
                print(json.dumps({"ready": True, **asdict(status)}, sort_keys=True))
            else:
                print(
                    f"Rootless Podman {status.version} ready (cgroup {status.cgroup_version})"
                )
            return 0

        running = True
        return _run(config, command, status.binary, env)
    except _Interrupted as exc:
        exit_code = 128 + exc.args[0]
        reason = "Podman run interrupted" if running else "Podman info interrupted"
    except _CliError as exc:
        reason = str(exc)
    except podman.PodmanError as exc:
        reason = exc.reason
    except (TimeoutError, subprocess.TimeoutExpired):
        if running:
            exit_code = 124
        reason = "Podman run timed out" if running else "Podman info timed out"
    except (OSError, ValueError, subprocess.SubprocessError):
        reason = "Podman invocation failed"
    if as_json:
        print(json.dumps({"ready": False, "error": reason}, sort_keys=True))
    else:
        print(f"podman_run: {reason}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
