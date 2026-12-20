# SPDX-License-Identifier: Apache-2.0
"""Fail-closed wrapper for guard hooks under AI clients that fail open (#343).

Some AI clients allow a tool call when a hook crashes, exits 1, times out, or prints invalid JSON.
This script sits outside the `shit` package (see tests/test_hostile.py H-29f) and runs a configured
guard command with no shell, bounded input/output, allowlisted environment, process-group cleanup,
and strict fail-closed verdicts for built-in and user-configured client protocols.

Usage:
    python3 scripts/failclosed_run.py --client codex [--timeout SECONDS] [--silent-allow] -- <guard argv...>
    python3 scripts/failclosed_run.py --client antigravity [--timeout SECONDS] [--silent-allow] -- <guard argv...>
    python3 scripts/failclosed_run.py --config /etc/shit/failclosed.toml --client <name> [--deny-protocol PROTO] [-- <guard argv...>]
"""

from __future__ import annotations

import os
import sys

_EMERGENCY_DENY_EXIT = 2
_EMERGENCY_ERR_BYTES = b"shit fail-closed: denied: the wrapper failed to load\n"
_EMERGENCY_AGY_BYTES = b'{"decision": "deny", "reason": "shit fail-closed: denied: the wrapper failed to load"}\n'
_EMERGENCY_CLAUDE_BYTES = (
    b'{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", '
    b'"permissionDecisionReason": "shit fail-closed: denied: the wrapper failed to load"}}\n'
)
_EMERGENCY_PROTOCOLS = ("stderr", "antigravity_json", "claude_json")


def _emergency_write_fd(fd: int, data: bytes) -> bool:
    view = memoryview(data)
    prev_blocking: bool | None = None
    try:
        prev_blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                return False
            view = view[written:]
        return True
    except BaseException:  # noqa: BLE001
        return False
    finally:
        if prev_blocking is not None:
            try:
                os.set_blocking(fd, prev_blocking)
            except OSError:
                pass


def _emergency_detect_protocol(argv: list[str]) -> str:
    limit = argv.index("--") if "--" in argv else len(argv)
    first_client: tuple[int, str] | None = None
    first_protocol: tuple[int, str] | None = None
    i = 0
    while i < limit:
        word = argv[i]
        if word == "--client":
            if i + 1 < limit and not argv[i + 1].startswith("-"):
                if first_client is None:
                    first_client = (i, argv[i + 1])
                i += 2
                continue
            i += 1
            continue
        if word.startswith("--client="):
            if first_client is None:
                first_client = (i, word.split("=", 1)[1])
            i += 1
            continue
        if word == "--deny-protocol":
            if i + 1 < limit and not argv[i + 1].startswith("-"):
                if first_protocol is None:
                    first_protocol = (i, argv[i + 1])
                i += 2
                continue
            i += 1
            continue
        if word.startswith("--deny-protocol="):
            if first_protocol is None:
                first_protocol = (i, word.split("=", 1)[1])
            i += 1
            continue
        if (
            word in ("--config", "--user-config", "--timeout")
            and i + 1 < limit
            and not argv[i + 1].startswith("-")
        ):
            i += 2
            continue
        i += 1

    client_proto: str | None = None
    if first_client is not None:
        if first_client[1] == "antigravity":
            client_proto = "antigravity_json"
        elif first_client[1] == "codex":
            client_proto = "stderr"

    explicit_proto = (
        first_protocol[1]
        if first_protocol is not None and first_protocol[1] in _EMERGENCY_PROTOCOLS
        else None
    )

    if client_proto is not None and explicit_proto is not None:
        if client_proto == explicit_proto:
            return client_proto
        client_pos = first_client[0] if first_client is not None else -1
        proto_pos = first_protocol[0] if first_protocol is not None else -1
        return client_proto if client_pos < proto_pos else explicit_proto
    if client_proto is not None:
        return client_proto
    if explicit_proto is not None:
        return explicit_proto
    return "stderr"


def _emergency_deny(argv: list[str]) -> int:
    _emergency_write_fd(2, _EMERGENCY_ERR_BYTES)
    protocol = _emergency_detect_protocol(argv)
    if protocol == "antigravity_json":
        return (
            0 if _emergency_write_fd(1, _EMERGENCY_AGY_BYTES) else _EMERGENCY_DENY_EXIT
        )
    if protocol == "claude_json":
        return (
            0
            if _emergency_write_fd(1, _EMERGENCY_CLAUDE_BYTES)
            else _EMERGENCY_DENY_EXIT
        )
    return _EMERGENCY_DENY_EXIT


def _sanitize_sys_path(
    repo_root: str,
    raw_sys_path: list[str] | None = None,
    raw_pythonpath: str | None = None,
) -> list[str]:
    """Strip cwd, relative, script-dir, and PYTHONPATH entries; keep stdlib prefixes plus repo_root."""
    trusted_prefixes: list[str] = []
    for raw in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix):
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
    cleaned: list[str] = []
    for entry in source_paths:
        if not entry or not os.path.isabs(entry):
            continue
        real_entry = os.path.realpath(entry)
        if real_entry == script_dir or real_entry in pypath_entries:
            continue
        for prefix in trusted_prefixes:
            try:
                if os.path.commonpath([real_entry, prefix]) == prefix:
                    if real_entry not in cleaned:
                        cleaned.append(real_entry)
                    break
            except ValueError:
                continue
    real_root = os.path.realpath(repo_root)
    if real_root not in cleaned:
        cleaned.append(real_root)
    return cleaned


try:
    _REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    if __name__ == "__main__":
        sys.path[:] = _sanitize_sys_path(_REPO_ROOT)
    elif _REPO_ROOT not in sys.path:
        sys.path.append(_REPO_ROOT)
    import contextlib
    import selectors
    import signal
    import subprocess
    import time
    from collections.abc import Mapping, Sequence
    from typing import IO, Any, cast

    from shit import failclosed
except BaseException:  # noqa: BLE001
    sys.exit(_emergency_deny(sys.argv[1:]))


def kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        with contextlib.suppress(OSError):
            proc.kill()


def _wait_unreaped(pid: int, deadline: float) -> None:
    """Wait for `pid` to exit without reaping it so its process group can be killed before PID reuse."""
    wait_deadline = max(deadline, time.monotonic() + 0.05)
    while True:
        if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
            return
        left = wait_deadline - time.monotonic()
        if left <= 0:
            raise failclosed.Denied("the guard timed out")
        time.sleep(min(left, 0.01))


def run_guard(
    argv: Sequence[str],
    event: bytes,
    timeout: float,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    """Run the guard with `event` on stdin; raise Denied on start failure, early stdin close, timeout, or oversize output."""
    guard_env = failclosed.build_guard_env(os.environ) if env is None else dict(env)
    try:
        proc = subprocess.Popen(  # explicit argv vector, never a shell
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=guard_env,
            start_new_session=True,
        )
    except (OSError, ValueError):
        raise failclosed.Denied("the guard could not be started") from None
    deadline = time.monotonic() + timeout
    selector: selectors.BaseSelector | None = None
    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            raise failclosed.Denied("the guard pipes could not be opened")
        out = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        selector = selectors.DefaultSelector()
        os.set_blocking(proc.stdin.fileno(), False)
        view = memoryview(event)
        if view:
            selector.register(proc.stdin, selectors.EVENT_WRITE)
        else:
            proc.stdin.close()
        for stream in out:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise failclosed.Denied("the guard timed out")
            for key, _ in selector.select(min(left, 0.5)):
                stream = cast("IO[bytes]", key.fileobj)
                if stream is proc.stdin:
                    try:
                        sent = os.write(proc.stdin.fileno(), view[:65536])
                        view = view[sent:]
                    except BlockingIOError:
                        continue
                    except OSError:
                        raise failclosed.Denied(
                            "the guard closed stdin before reading the event"
                        ) from None
                    if not view:
                        selector.unregister(stream)
                        proc.stdin.close()
                    continue
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                out[stream].extend(chunk)
                if len(out[stream]) > failclosed.MAX_OUTPUT_BYTES:
                    raise failclosed.Denied("the guard wrote too much output")
        _wait_unreaped(proc.pid, deadline)
        # Leader exited and is still unreaped, so its PID cannot be reused while we kill surviving grandchildren.
        kill_group(proc)
        try:
            code = proc.wait(timeout=max(deadline - time.monotonic(), 0.05))
        except subprocess.TimeoutExpired:
            raise failclosed.Denied("the guard timed out") from None
    except BaseException:
        if proc.returncode is None:
            kill_group(proc)
        raise
    finally:
        if selector is not None:
            selector.close()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        if proc.returncode is None:
            kill_group(proc)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=2)
    return code, bytes(out[proc.stdout]), bytes(out[proc.stderr])


def read_event(fd: int, deadline: float) -> bytes:
    """Read the event until end of input, bounded in size and by the guard deadline."""
    data = bytearray()
    prev_blocking = os.get_blocking(fd)
    selector: selectors.BaseSelector | None = None
    try:
        selector = selectors.PollSelector()
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise failclosed.Denied("the event did not end in time")
            if not selector.select(min(left, 0.5)):
                continue
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                return bytes(data)
            data += chunk
            if len(data) > failclosed.MAX_EVENT_BYTES:
                raise failclosed.Denied("the event is larger than the wrapper accepts")
    finally:
        if selector is not None:
            selector.close()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, prev_blocking)


def write_bounded(
    fd: int,
    data: bytes,
    deadline: float,
    *,
    wrote_flag: list[bool] | None = None,
) -> None:
    """Write all of `data` before the deadline or raise Denied / PartialWriteError."""
    view = memoryview(data)
    wrote_any = False
    prev_blocking = os.get_blocking(fd)
    selector: selectors.BaseSelector | None = None
    try:
        selector = selectors.PollSelector()
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_WRITE)
        while view:
            left = deadline - time.monotonic()
            if left <= 0:
                err_cls = (
                    failclosed.PartialWriteError if wrote_any else failclosed.Denied
                )
                raise err_cls("the answer could not be written in time")
            try:
                if not selector.select(min(left, 0.5)):
                    continue
                written = os.write(fd, view[:65536])
            except BlockingIOError:
                continue
            except OSError:
                err_cls = (
                    failclosed.PartialWriteError if wrote_any else failclosed.Denied
                )
                raise err_cls("the answer could not be written") from None
            if written == 0:
                err_cls = (
                    failclosed.PartialWriteError if wrote_any else failclosed.Denied
                )
                raise err_cls("the answer could not be written")
            wrote_any = True
            if wrote_flag is not None:
                wrote_flag[0] = True
            view = view[written:]
    except failclosed.Denied as err:
        if wrote_any and not isinstance(err, failclosed.PartialWriteError):
            raise failclosed.PartialWriteError(err.reason) from None
        raise
    finally:
        if selector is not None:
            selector.close()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, prev_blocking)


def _write_stderr_best_effort(line: str) -> None:
    with contextlib.suppress(Exception):
        prev_blocking = os.get_blocking(2)
        try:
            os.set_blocking(2, False)
            os.write(2, f"{line}\n".encode("utf-8", "replace"))
        finally:
            with contextlib.suppress(OSError):
                os.set_blocking(2, prev_blocking)


def write_denial(
    profile: failclosed.ClientProfile, reason: str, *, write_stdout: bool = True
) -> bool:
    """Emit the denial for `profile`; return True iff the client's blocking channel received it."""
    _write_stderr_best_effort(failclosed.deny_line(reason))
    stdout_payload = failclosed.deny_stdout(profile, reason)
    if stdout_payload is None:
        return True
    if not write_stdout:
        return False
    try:
        write_bounded(
            1,
            stdout_payload.encode("utf-8"),
            time.monotonic() + failclosed.DENY_WRITE_GRACE,
        )
    except Exception:  # noqa: BLE001
        return False
    return True


def _disarm_sigterm(installed: bool) -> None:
    if installed:
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)


def main(argv: Sequence[str] | None = None) -> int:
    profile = failclosed.CODEX_PROFILE
    prev_sigterm: Any = None
    sigterm_installed = False
    allow_wrote = [False]
    allow_delivered = False

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise failclosed.Denied("the wrapper was terminated")

    try:
        raw_argv = sys.argv[1:] if argv is None else argv
        profile = failclosed.detect_client_profile(raw_argv, failclosed.DEFAULT_CLIENTS)
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            sigterm_installed = True
        except ValueError:
            sigterm_installed = False
        config_path, user_owned = failclosed.extract_config_source(raw_argv)
        if config_path is not None:
            cfg = failclosed.load_config(config_path, allow_user_owned=user_owned)
            profile = failclosed.detect_client_profile(raw_argv, cfg.clients)
        else:
            cfg = failclosed.default_config()
        parsed = failclosed.parse_args(raw_argv, cfg)
        profile = parsed.profile
        deadline = time.monotonic() + parsed.timeout
        event = read_event(0, deadline)
        left = deadline - time.monotonic()
        if left <= 0:
            raise failclosed.Denied("the event did not end in time")
        guard_env = failclosed.build_guard_env(os.environ, parsed.pass_env)
        code, stdout, stderr = run_guard(parsed.guard, event, left, env=guard_env)
        text = failclosed.judge(
            code,
            stdout,
            stderr,
            parsed.silent_allow,
            allow_format=profile.allow_format,
        )
        out_text = failclosed.format_allow_output(profile, text)
        if out_text:
            write_bounded(
                1,
                out_text.encode("utf-8"),
                deadline + failclosed.WRITE_GRACE,
                wrote_flag=allow_wrote,
            )
        allow_delivered = True
        _disarm_sigterm(sigterm_installed)
    except failclosed.PartialWriteError as denial:
        _disarm_sigterm(sigterm_installed)
        write_denial(profile, denial.reason, write_stdout=False)
        return failclosed.deny_exit_code(profile, delivered=False)
    except failclosed.Denied as denial:
        _disarm_sigterm(sigterm_installed)
        if allow_delivered or allow_wrote[0]:
            write_denial(profile, denial.reason, write_stdout=False)
            return failclosed.deny_exit_code(profile, delivered=False)
        delivered = write_denial(profile, denial.reason)
        return failclosed.deny_exit_code(profile, delivered=delivered)
    except BaseException:  # noqa: BLE001
        _disarm_sigterm(sigterm_installed)
        if allow_delivered or allow_wrote[0]:
            write_denial(profile, "the wrapper failed", write_stdout=False)
            return failclosed.deny_exit_code(profile, delivered=False)
        delivered = write_denial(profile, "the wrapper failed")
        return failclosed.deny_exit_code(profile, delivered=delivered)
    finally:
        if sigterm_installed:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signal.SIGTERM, prev_sigterm)
    return 0


if __name__ == "__main__":
    sys.exit(main())
