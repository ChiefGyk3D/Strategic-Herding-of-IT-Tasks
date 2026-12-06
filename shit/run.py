"""Resolve adapter plans and launch them with bounded output and time."""

import json
import os
import selectors
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Protocol

from . import _cli, adapters, backend, brief, project
from ._text import decode
from .errors import OK, USAGE, ContractError, ShitError

DEFAULT_MAX_OUTPUT = 1024 * 1024
BASE_ENV = ("PATH", "LANG", "LC_ALL", "TERM")


@dataclass(frozen=True)
class Result:
    exit_code: int
    timed_out: bool
    duration: float
    truncated: bool
    stdout: bytes
    stderr: bytes


class Launcher(Protocol):
    def launch(self, argv, env, stdin, cwd, timeout, max_output): ...


def resolve_plan(project, task_id, adapter, overrides):
    worker = adapters.get(adapter)
    if any(flag not in worker.safe_extra_args for flag in overrides):
        raise ContractError(USAGE, "unknown override")
    selected = backend.resolve(project)
    selected.tasks.get_task(project, task_id, busy_timeout_ms=selected.busy_timeout_ms)
    text = decode(project.read(f"briefs/{task_id}.md", limit=brief.MAX_BYTES))
    plan = worker.prepare(text, config={"extra_args": list(overrides)})
    return adapters.Plan(
        plan.adapter,
        plan.prompt,
        plan.argv,
        plan.stdin,
        plan.permissions,
        plan.files,
        plan.env_allow,
        plan.timeout,
        tuple(overrides),
    )


def worker_env(worker):
    return getattr(worker, "env_names", ())


def minimal_env(parent, names):
    return {name: parent[name] for name in (*BASE_ENV, *names) if name in parent}


class SubprocessLauncher:
    def launch(self, argv, env, stdin, cwd, timeout, max_output):
        if (
            type(timeout) is not int
            or not 1 <= timeout <= 86400
            or type(max_output) is not int
            or max_output < 0
        ):
            raise ContractError(USAGE, "invalid limit")
        start = time.monotonic()
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            start_new_session=True,
        )
        if stdin:

            def write_input():
                try:
                    proc.stdin.write(stdin.encode())
                    proc.stdin.close()
                except (BrokenPipeError, OSError):
                    pass

            threading.Thread(target=write_input, daemon=True).start()
        selector = selectors.DefaultSelector()
        streams = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        for stream in streams:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        truncated = False
        timed_out = False
        try:
            while selector.get_map() or proc.poll() is None:
                remaining = start + timeout - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    break
                for key, _ in selector.select(min(remaining, 0.1)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    room = max(0, max_output - sum(map(len, streams.values())))
                    streams[key.fileobj].extend(chunk[:room])
                    truncated |= len(chunk) > room
            proc.wait()
        finally:
            selector.close()
            proc.stdout.close()
            proc.stderr.close()
        return Result(
            proc.returncode,
            timed_out,
            time.monotonic() - start,
            truncated,
            bytes(streams[proc.stdout]),
            bytes(streams[proc.stderr]),
        )


def show_plan(plan, as_json):
    names = list(dict.fromkeys((*BASE_ENV, *plan.env_allow)))
    if as_json:
        print(
            json.dumps(
                {
                    "argv": list(plan.argv) if plan.argv is not None else None,
                    "environment": names,
                    "overrides": list(plan.overrides),
                }
            )
        )
    else:
        print("argv:")
        for arg in plan.argv or ():
            print(json.dumps(arg, ensure_ascii=False))
        print("environment names: " + ", ".join(names))
        for override in plan.overrides:
            print("override: " + override)


def _handle(ns):
    root, identity = project.discover_root_identity(".")
    proj = project.Project.open(root, identity)
    try:
        plan = resolve_plan(proj, ns.task_id, ns.adapter, ns.override)
        if not 1 <= ns.timeout <= 86400:
            raise ShitError(USAGE)
        if ns.dry_run:
            show_plan(plan, ns.json)
            return OK, []
        if plan.argv is None:
            raise ShitError(USAGE)
        try:
            root_fd = proj.dup_root()
        except OSError:
            raise _cli.CodedError(_cli.TOOL_UNAVAILABLE) from None
        try:
            cwd = f"/proc/self/fd/{root_fd}"
            if not os.path.isdir(cwd):
                raise _cli.CodedError(_cli.TOOL_UNAVAILABLE)
            try:
                result = SubprocessLauncher().launch(
                    list(plan.argv),
                    minimal_env(os.environ, plan.env_allow),
                    plan.stdin,
                    cwd,
                    ns.timeout,
                    DEFAULT_MAX_OUTPUT,
                )
            except OSError:
                raise _cli.CodedError(_cli.TOOL_UNAVAILABLE) from None
        finally:
            os.close(root_fd)
        info = {
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "duration": result.duration,
            "truncated": result.truncated,
            "overrides": list(plan.overrides),
        }
        return (
            _cli.TOOL_UNAVAILABLE if result.timed_out else result.exit_code,
            [json.dumps(info) if ns.json else str(info)],
        )
    finally:
        proj.close()


def _parser():
    parser = _cli.SafeParser(
        prog="shit run",
        description="Run a task through an adapter; use --dry-run first.",
    )
    parser.add_argument("task_id")
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--override", action="append", default=[])
    parser.set_defaults(func=_handle)
    return parser


def main(argv=None):
    return _cli.run(_parser, argv)
