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

REASONS = {
    name: code
    for code, name in enumerate(
        (
            "plan-unreadable",
            "plan-not-regular-or-symlink",
            "plan-wrong-owner",
            "plan-writable-by-others",
            "plan-too-large",
            "plan-malformed-json",
            "plan-schema",
            "plan-format-version",
            "argv-invalid",
            "environment-invalid",
            "cwd-invalid",
            "stdin-invalid",
            "timeout-invalid",
            "save-output-invalid",
            "spawn-failed",
            "internal",
        ),
        14,
    )
}


class Refusal(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Refusal("plan-malformed-json")
        result[key] = value
    return result


def read_plan(path):
    if path == "-":
        return sys.stdin.buffer.read(PLAN_CAP + 1)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == __import__("errno").ELOOP:
            raise Refusal("plan-not-regular-or-symlink") from None
        raise Refusal("plan-unreadable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refusal("plan-not-regular-or-symlink")
        if info.st_uid != os.getuid():
            raise Refusal("plan-wrong-owner")
        if info.st_mode & 0o022:
            raise Refusal("plan-writable-by-others")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(PLAN_CAP + 1)
    except OSError:
        raise Refusal("plan-unreadable") from None
    finally:
        os.close(fd)


def validate(raw):
    if len(raw) > PLAN_CAP:
        raise Refusal("plan-too-large")
    try:
        plan = json.loads(raw, object_pairs_hook=reject_duplicates)
    except (ValueError, UnicodeError, RecursionError):
        raise Refusal("plan-malformed-json") from None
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
        raise Refusal("plan-schema")
    if type(plan["format"]) is not int or plan["format"] != 1:
        raise Refusal("plan-format-version")
    if not isinstance(plan["adapter"], str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,64}", plan["adapter"]
    ):
        raise Refusal("plan-schema")
    argv = plan["argv"]
    if (
        not isinstance(argv, list)
        or not argv
        or len(argv) > 256
        or any(not isinstance(x, str) or "\0" in x for x in argv)
        or not argv[0]
    ):
        raise Refusal("argv-invalid")
    env = plan["environment"]
    if (
        not isinstance(env, list)
        or len(env) > 256
        or any(
            not isinstance(x, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", x)
            for x in env
        )
    ):
        raise Refusal("environment-invalid")
    cwd = plan["cwd"]
    if (
        not isinstance(cwd, str)
        or "\0" in cwd
        or not os.path.isabs(cwd)
        or not os.path.isdir(cwd)
    ):
        raise Refusal("cwd-invalid")
    content = plan["stdin_text"]
    if content is not None and not isinstance(content, str):
        raise Refusal("stdin-invalid")
    if (
        type(plan["stdin"]) is not bool
        or type(plan["stdin_bytes"]) is not int
        or plan["stdin"] != bool(content)
        or plan["stdin_bytes"] != len((content or "").encode())
    ):
        raise Refusal("stdin-invalid")
    if not isinstance(plan["overrides"], list) or any(
        not isinstance(x, str) for x in plan["overrides"]
    ):
        raise Refusal("plan-schema")
    if type(plan["timeout"]) is not int or not 1 <= plan["timeout"] <= TIMEOUT_CAP:
        raise Refusal("timeout-invalid")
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
    group_cleaned = False
    cleanup_started = False
    while True:
        now = time.monotonic()
        exited = child.poll() is not None
        if exited and not timed_out and not cleanup_started:
            cleanup_started = True
            try:
                os.killpg(child.pid, signal.SIGTERM)
                group_cleaned = True
                kill_at = now + GRACE
            except ProcessLookupError:
                pass
        if not exited and not timed_out and now >= deadline:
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
        if (timed_out or cleanup_started) and now > max(deadline, start) + GRACE + 2:
            break
        if not selector.get_map() and exited and kill_at is None:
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
    return (
        child.returncode,
        timed_out,
        group_cleaned,
        time.monotonic() - start,
        counts,
        data,
    )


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
            try:
                output_fd = os.open(
                    args.save_output,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
            except OSError:
                raise Refusal("save-output-invalid") from None
        try:
            code, timed_out, group_cleaned, duration, counts, data = run(plan)
        except OSError:
            raise Refusal("spawn-failed") from None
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
            "group_cleaned": group_cleaned,
            "duration_seconds": round(duration, 3),
        }
        for name in ("stdout", "stderr"):
            result[name + "_bytes"] = counts[name]
            result[name + "_truncated"] = counts[name] > OUTPUT_CAP
        print(json.dumps(result))
        return 0
    except Refusal as exc:
        message = exc.reason
        if message == "plan-writable-by-others":
            message += ": chmod go-w PLAN_FILE"
        print(message, file=sys.stderr)
        return REASONS[exc.reason]
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        print("internal", file=sys.stderr)
        return REASONS["internal"]


if __name__ == "__main__":
    sys.exit(main())
