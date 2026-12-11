#!/usr/bin/env python3
"""Optional, standalone POSIX launcher for a reviewed SHIT plan."""

import argparse
import errno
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
DRAIN_INTERVAL = 2.0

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
            "interrupted",
            "digest-invalid",
            "plan-digest-mismatch",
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


def after_plan_read():
    """Test-only hook between read and fstat; never set from plan or environment."""


def read_plan(path):
    if path == "-":
        return sys.stdin.buffer.read(PLAN_CAP + 1)
    try:
        parent, name = os.path.split(path)
        parent_fd = walk_directories(parent or ".")
        try:
            fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd
            )
        finally:
            os.close(parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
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
            raw = stream.read(PLAN_CAP + 1)
        after_plan_read()
        after = os.fstat(fd)
        if any(
            getattr(info, key) != getattr(after, key)
            for key in ("st_size", "st_mtime_ns", "st_ctime_ns")
        ):
            raise Refusal("plan-unreadable")
        return raw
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
    if not isinstance(cwd, str) or "\0" in cwd or not os.path.isabs(cwd):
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
    if (
        not isinstance(plan["overrides"], list)
        or len(plan["overrides"]) > 64
        or any(not isinstance(x, str) or len(x) > 256 for x in plan["overrides"])
    ):
        raise Refusal("plan-schema")
    if type(plan["timeout"]) is not int or not 1 <= plan["timeout"] <= TIMEOUT_CAP:
        raise Refusal("timeout-invalid")
    return plan


def walk_directories(path):
    """Open each directory component without following symlinks."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/" if os.path.isabs(path) else ".", flags)
    try:
        for component in path.split("/"):
            if component:
                next_fd = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = next_fd
        result, fd = fd, None
        return result
    finally:
        if fd is not None:
            os.close(fd)


def open_cwd(path, executable):
    fd = None
    try:
        fd = walk_directories(path)
        info = os.fstat(fd)
        if info.st_uid not in (0, os.getuid()):
            raise Refusal("cwd-invalid")
        if info.st_mode & stat.S_IWOTH:
            raise Refusal("cwd-writable")
        if info.st_mode & stat.S_IWGRP and not os.path.isabs(executable):
            raise Refusal("cwd-group-relative")
        result, fd = fd, None
        return result
    except OSError:
        raise Refusal("cwd-invalid") from None
    finally:
        if fd is not None:
            os.close(fd)


def after_open_cwd():
    """Test-only hook after the working directory descriptor is opened."""


def after_spawn():
    """Test-only hook immediately after Popen returns; never set from a plan."""


def after_run():
    """Test-only hook after execution; never set from a plan or environment."""


def run(plan):
    interrupted = False

    def terminate(signum, frame):
        nonlocal interrupted
        interrupted = True

    signals = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    previous = {}
    try:
        for sig in signals:
            previous[sig] = signal.signal(sig, terminate)
        result = _run(plan, lambda: interrupted)
        after_run()
    finally:
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        try:
            # Consume signals already pending while our handlers still own them.
            for sig in set(signals) & signal.sigpending() - set(old_mask):
                signal.sigwait({sig})
                interrupted = True
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    if interrupted:
        raise Refusal("interrupted")
    return result


def _run(plan, interrupted_flag):
    start = time.monotonic()
    env = {name: os.environ[name] for name in plan["environment"] if name in os.environ}
    cwd_fd = open_cwd(plan["cwd"], plan["argv"][0])
    child = None
    selector = None
    reaped = False
    try:
        if (
            "/" not in plan["argv"][0]
            and "PATH" in env
            and any(not os.path.isabs(entry) for entry in env["PATH"].split(os.pathsep))
        ):
            raise Refusal("cwd-path-relative")
        after_open_cwd()
        if interrupted_flag():
            raise Refusal("interrupted")

        def enter_cwd():
            os.fchdir(cwd_fd)
            os.close(cwd_fd)

        # Pin relative argv[0] to the opened directory in the child.
        child = subprocess.Popen(
            plan["argv"],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=(cwd_fd,),
            preexec_fn=enter_cwd,  # noqa: PLW1509
        )
        after_spawn()
        os.close(cwd_fd)
        cwd_fd = None
        start = time.monotonic()  # Timeout starts after successful spawn.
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
        group_signaled = False
        reaped = False
        cleanup_at = None
        kill_at = None
        abandoned = set()

        def signal_group(sig):
            if reaped:
                return False
            try:
                os.killpg(child.pid, sig)
                return True
            except (ProcessLookupError, PermissionError):
                return False

        while True:
            interrupted = interrupted_flag()
            now = time.monotonic()
            exited = (
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                is not None
            )
            if cleanup_at is None and (exited or interrupted or now >= deadline):
                timed_out = not exited and not interrupted and now >= deadline
                cleanup_at = now
                group_signaled = signal_group(signal.SIGTERM)
                kill_at = now + GRACE
            if kill_at is not None and now >= kill_at:
                signal_group(signal.SIGKILL)
                kill_at = None
            if cleanup_at is not None and now >= cleanup_at + GRACE + DRAIN_INTERVAL:
                for key in list(selector.get_map().values()):
                    if key.data != "stdin":
                        abandoned.add(key.data)
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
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
        reaped = True

    except BaseException:
        if child is not None and not reaped:
            # Cleanup failures must not replace the original exception.
            for action in (
                lambda: os.killpg(child.pid, signal.SIGTERM),
                lambda: time.sleep(GRACE),
                lambda: os.killpg(child.pid, signal.SIGKILL),
                lambda: child.wait(timeout=GRACE + DRAIN_INTERVAL),
            ):
                try:
                    action()
                except BaseException:  # noqa: BLE001, S110
                    pass
        raise
    finally:
        # Preserve any active exception even if a descriptor close fails.
        active_error = sys.exc_info()[0] is not None
        close_error = None
        for resource in (
            selector,
            *((child.stdin, child.stdout, child.stderr) if child else ()),
        ):
            if resource is not None:
                try:
                    resource.close()
                except BaseException as exc:  # noqa: BLE001
                    if close_error is None:
                        close_error = exc
        if cwd_fd is not None:
            try:
                os.close(cwd_fd)
            except OSError as exc:
                if close_error is None:
                    close_error = exc
        if close_error is not None and not active_error:
            raise close_error
    return (
        child.returncode,
        timed_out,
        group_signaled,
        time.monotonic() - start,
        counts,
        data,
        abandoned,
        interrupted,
    )


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main():
    parser = SafeParser()
    parser.add_argument("plan")
    parser.add_argument("--save-output")
    parser.add_argument("--expect-digest")
    try:
        args = parser.parse_args()
        if args.expect_digest is not None and not re.fullmatch(
            r"[0-9a-f]{64}", args.expect_digest
        ):
            raise Refusal("digest-invalid")
        raw = read_plan(args.plan)
        digest = hashlib.sha256(raw).hexdigest()
        if args.expect_digest is not None and digest != args.expect_digest:
            raise Refusal("plan-digest-mismatch")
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
            (
                code,
                timed_out,
                group_signaled,
                duration,
                counts,
                data,
                abandoned,
                interrupted,
            ) = run(plan)
            if interrupted:
                raise Refusal("interrupted")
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
            "plan_digest": digest,
            "adapter": plan["adapter"],
            "exit_status": code if code >= 0 else None,
            "signal": -code if code < 0 else None,
            "timed_out": timed_out,
            "group_signaled": group_signaled,
            "streams_abandoned": bool(abandoned),
            "duration_seconds": round(duration, 3),
        }
        for name in ("stdout", "stderr"):
            result[name + "_bytes"] = counts[name]
            result[name + "_truncated"] = counts[name] > OUTPUT_CAP or name in abandoned
        print(json.dumps(result))
        return 0
    except Refusal as exc:
        message = exc.reason
        reason = exc.reason
        if reason == "cwd-writable":
            reason = "cwd-invalid"
            message = "cwd-invalid: directory is writable by others (chmod go-w DIR)"
        if reason == "cwd-group-relative":
            reason = "cwd-invalid"
            message = "cwd-invalid: relative executable in a group-writable directory (use an absolute path or chmod g-w DIR)"
        if reason == "cwd-path-relative":
            reason = "cwd-invalid"
            message = "cwd-invalid: PATH is relative; use an absolute executable path"
        if message == "plan-writable-by-others":
            message += ": do not reuse this file; copy the reviewed plan to a new file created owner-only (umask 077) and launch that"
        print(message, file=sys.stderr)
        return REASONS[reason]
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        print("internal", file=sys.stderr)
        return REASONS["internal"]


if __name__ == "__main__":
    sys.exit(main())
