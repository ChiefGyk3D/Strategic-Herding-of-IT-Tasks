# SPDX-License-Identifier: Apache-2.0
"""Check rootless Podman or run one command in an isolated worktree.

python3 scripts/podman_run.py --check [--json]
python3 scripts/podman_run.py --image IMAGE --worktree DIR [options] -- CMD [ARGS...]
"""

from __future__ import annotations

import os
import sys

if __name__ == "__main__":
    # Exclude the current directory, script directory and PYTHONPATH on direct use.
    _root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    _prefixes = tuple(
        os.path.realpath(p) + os.sep for p in (sys.prefix, sys.base_prefix)
    )
    _excluded = {
        os.path.realpath(p) for p in os.environ.get("PYTHONPATH", "").split(os.pathsep)
    }
    _excluded.add(os.path.dirname(os.path.realpath(__file__)))
    sys.path[:] = [_root] + [
        p
        for p in sys.path
        if os.path.isabs(p)
        and os.path.realpath(p).startswith(_prefixes)
        and os.path.realpath(p) not in _excluded
    ]

import argparse
import json
import selectors
import shutil
import subprocess
import time
from collections.abc import Sequence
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

_MAX_INFO_BYTES = 1024 * 1024


class _CliError(Exception):
    """A fixed diagnostic from this script."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse includes raw argument values in its diagnostics.
        raise _CliError("invalid arguments, see --help")


def _read_bounded(proc: subprocess.Popen[bytes], limit: int, timeout_s: float) -> bytes:
    """Read stdout up to `limit` bytes within `timeout_s`, leaving cleanup to the caller."""
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    deadline = time.monotonic() + timeout_s
    chunks: list[bytes] = []
    total = 0
    with selectors.PollSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(proc.args, timeout_s)
            if not sel.select(timeout=min(remaining, 0.25)):
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(proc.args, timeout_s)
                if leader_exited(proc, timeout=min(left, 1.0)):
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
                raise _CliError("Podman info output exceeded size limit")
            chunks.append(chunk)
    remaining = max(0.05, deadline - time.monotonic())
    wait_unreaped(proc, remaining)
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


def _check(env: dict[str, str]) -> podman.PodmanStatus:
    if not hasattr(os, "getuid") or os.getuid() == 0 or os.geteuid() == 0:
        raise _CliError("a non-root user is required")
    binary = shutil.which("podman")
    if not binary or not os.path.isabs(binary):
        raise _CliError("Podman is missing from absolute PATH entries")
    try:
        prepare_sigchld()
    except RuntimeError:
        raise _CliError("Podman invocation failed") from None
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
        raw = _read_bounded(proc, _MAX_INFO_BYTES, 10.0)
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


def main(argv: Sequence[str] | None = None) -> int:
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

        args = podman.build_command(config, command, binary=status.binary)
        running = True
        # Explicit argv list built by shit.podman.build_command, verified binary, shell=False, sanitized env.
        try:
            prepare_sigchld()
        except RuntimeError:
            raise _CliError("Podman invocation failed") from None
        proc = subprocess.Popen(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            args,  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            shell=False,
            stdin=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
        manage(proc)
        try:
            wait_unreaped(proc, config.timeout_s)
        finally:
            kill_and_reap(proc)
        rc = proc.returncode
        if rc is None:
            raise _CliError("Podman exit status unavailable")
        return rc if rc >= 0 else 128 - rc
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
