#!/usr/bin/env python3
"""Optional, standalone POSIX launcher for a reviewed SHIT plan."""

import argparse
import hashlib
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

PLAN_CAP = 1048576
OUTPUT_CAP = 262144
TIMEOUT_CAP = 86400
GRACE = 0.5


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def read_plan(path):
    if path == "-":
        return sys.stdin.buffer.read(PLAN_CAP + 1)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
        ):
            raise ValueError
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(PLAN_CAP + 1)
    finally:
        os.close(fd)


def validate(raw):
    if len(raw) > PLAN_CAP:
        raise ValueError
    plan = json.loads(raw, object_pairs_hook=reject_duplicates)
    required = {
        "format",
        "adapter",
        "argv",
        "environment",
        "cwd",
        "stdin",
        "stdin_bytes",
        "stdin_text",
        "overrides",
        "timeout",
    }
    if not isinstance(plan, dict) or set(plan) != required:
        raise ValueError
    if type(plan["format"]) is not int or plan["format"] != 1:
        raise ValueError
    if not isinstance(plan["adapter"], str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,64}", plan["adapter"]
    ):
        raise ValueError
    argv = plan["argv"]
    if (
        not isinstance(argv, list)
        or not argv
        or len(argv) > 256
        or any(not isinstance(x, str) or "\0" in x for x in argv)
        or not argv[0]
    ):
        raise ValueError
    env = plan["environment"]
    if (
        not isinstance(env, list)
        or len(env) > 256
        or any(
            not isinstance(x, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", x)
            for x in env
        )
    ):
        raise ValueError
    cwd = plan["cwd"]
    if (
        not isinstance(cwd, str)
        or "\0" in cwd
        or not os.path.isabs(cwd)
        or not os.path.isdir(cwd)
    ):
        raise ValueError
    content = plan["stdin_text"]
    if content is not None and not isinstance(content, str):
        raise ValueError
    if (
        type(plan["stdin"]) is not bool
        or type(plan["stdin_bytes"]) is not int
        or plan["stdin"] != bool(content)
        or plan["stdin_bytes"] != len((content or "").encode())
    ):
        raise ValueError
    if not isinstance(plan["overrides"], list) or any(
        not isinstance(x, str) for x in plan["overrides"]
    ):
        raise ValueError
    if type(plan["timeout"]) is not int or not 1 <= plan["timeout"] <= TIMEOUT_CAP:
        raise ValueError
    return plan


def run(plan):
    start = time.monotonic()
    env = {name: os.environ[name] for name in plan["environment"] if name in os.environ}
    child = subprocess.Popen(
        plan["argv"],
        cwd=plan["cwd"],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    selector = selectors.DefaultSelector()
    streams = {"stdout": child.stdout, "stderr": child.stderr}
    data = {name: bytearray() for name in streams}
    counts = dict.fromkeys(streams, 0)
    for name, stream in streams.items():
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ, name)
    pending = (plan["stdin_text"] or "").encode()
    os.set_blocking(child.stdin.fileno(), False)
    if pending:
        selector.register(child.stdin, selectors.EVENT_WRITE, "stdin")
    else:
        child.stdin.close()
    deadline = start + plan["timeout"]
    timed_out = False
    kill_at = None
    while selector.get_map() or child.poll() is None:
        now = time.monotonic()
        if not timed_out and now >= deadline:
            timed_out = True
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            kill_at = now + GRACE
        if kill_at is not None and now >= kill_at:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            kill_at = None
        if timed_out and now > deadline + GRACE + 2:
            break
        for key, _ in selector.select(0.05):
            stream, name = key.fileobj, key.data
            if name == "stdin":
                try:
                    written = os.write(stream.fileno(), pending[:65536])
                    pending = pending[written:]
                except BrokenPipeError:
                    pending = b""
                if not pending:
                    selector.unregister(stream)
                    stream.close()
            else:
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                else:
                    counts[name] += len(chunk)
                    data[name].extend(chunk[: max(0, OUTPUT_CAP - len(data[name]))])
    child.wait()
    selector.close()
    return child.returncode, timed_out, time.monotonic() - start, counts, data


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main():
    parser = SafeParser()
    parser.add_argument("plan")
    parser.add_argument("--save-output")
    try:
        args = parser.parse_args()
        raw = read_plan(args.plan)
        plan = validate(raw)
        output_fd = None
        if args.save_output:
            output_fd = os.open(
                args.save_output,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
        code, timed_out, duration, counts, data = run(plan)
        if output_fd is not None:
            with os.fdopen(output_fd, "w") as stream:
                json.dump(
                    {
                        name: bytes(value).decode("utf-8", "replace")
                        for name, value in data.items()
                    },
                    stream,
                )
        result = {
            "plan_digest": hashlib.sha256(raw).hexdigest(),
            "adapter": plan["adapter"],
            "exit_status": code if code >= 0 else None,
            "signal": -code if code < 0 else None,
            "timed_out": timed_out,
            "duration_seconds": round(duration, 3),
        }
        for name in ("stdout", "stderr"):
            result[name + "_bytes"] = counts[name]
            result[name + "_truncated"] = counts[name] > OUTPUT_CAP
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        print("launcher refused or failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
