# SPDX-License-Identifier: Apache-2.0
"""Bounded waits and process-group cleanup for session-leader runners."""

from __future__ import annotations

import math
import os
import signal
import threading
import time
from contextlib import contextmanager

_lock_init = threading.Lock()
_DIRECT_WAIT_MSG = (
    "direct wait/poll/communicate is disallowed on a managed process "
    "until kill_and_reap() completes"
)


class _GroupState:
    __slots__ = (
        "cleanup_done",
        "leader_missing",
        "lock",
        "raw_waitpid_lock",
        "reap_tid",
        "reserved",
        "signaling_tid",
    )

    def __init__(self, raw_waitpid_lock) -> None:
        self.lock = threading.Lock()
        self.raw_waitpid_lock = raw_waitpid_lock
        self.reserved = False
        self.cleanup_done = False
        self.leader_missing = False
        self.reap_tid: int | None = None
        self.signaling_tid: int | None = None


class _ManagedWaitLock:
    """Proxy for Popen._waitpid_lock that blocks unbound Popen._internal_poll/_wait."""

    __slots__ = ("_proc", "_raw", "_state")

    def __init__(self, proc, raw, state: _GroupState) -> None:
        self._proc = proc
        self._raw = raw
        self._state = state

    def _check_access(self) -> None:
        if (
            self._proc.returncode is None
            and self._state.reap_tid != threading.get_ident()
        ):
            raise RuntimeError(_DIRECT_WAIT_MSG)

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        self._check_access()
        return self._raw.acquire(blocking, timeout)

    def release(self) -> None:
        self._raw.release()

    def locked(self) -> bool:
        return self._raw.locked()

    def __enter__(self) -> bool:
        self._check_access()
        return self._raw.__enter__()

    def __exit__(self, *args) -> None:
        self._raw.__exit__(*args)


def prepare_sigchld() -> None:
    """Keep children waitable even when the runner inherited SIG_IGN.

    Fails closed off the main thread when SIGCHLD is SIG_IGN, because Python
    cannot reset signal dispositions outside the main thread and auto-reaping
    would drop PID reservation before process-group signaling.
    """
    if os.name != "posix":
        return
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_IGN:
        return
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError(
            "SIGCHLD is SIG_IGN; call prepare_sigchld() on the main thread "
            "before spawning child processes"
        )
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be a finite non-negative number")
    try:
        value = float(timeout)
    except OverflowError:
        raise ValueError("timeout must be a finite non-negative number") from None
    if (
        not math.isfinite(value)
        or value < 0
        or value > threading.TIMEOUT_MAX
        or not math.isfinite(time.monotonic() + value)
    ):
        raise ValueError("timeout must be a finite non-negative number")
    return value


def _valid_pid(proc) -> int:
    pid = getattr(proc, "pid", None)
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise TypeError("invalid process id")
    if pid <= 0:
        raise ValueError("invalid process id")
    return pid


def _remaining(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


def manage(proc):
    """Take ownership of a session-leader Popen so direct waits cannot bypass cleanup."""
    _valid_pid(proc)
    with _lock_init:
        state = getattr(proc, "_process_group_state", None)
        if state is not None:
            return proc
        if proc.returncode is not None:
            raise RuntimeError("cannot manage an already-reaped process")
        raw_lock = getattr(proc, "_waitpid_lock", None)
        if raw_lock is None:
            raise RuntimeError("process does not expose _waitpid_lock")
        state = _GroupState(raw_lock)
        proc._process_group_state = state
        proc._waitpid_lock = _ManagedWaitLock(proc, raw_lock, state)

        raw_wait = getattr(proc, "wait", None)
        if callable(raw_wait):

            def _guarded_wait(*args, **kwargs):
                if proc.returncode is None and state.reap_tid != threading.get_ident():
                    raise RuntimeError(_DIRECT_WAIT_MSG)
                return raw_wait(*args, **kwargs)

            proc.wait = _guarded_wait

        raw_priv_wait = getattr(proc, "_wait", None)
        if callable(raw_priv_wait):

            def _guarded_priv_wait(*args, **kwargs):
                if proc.returncode is None and state.reap_tid != threading.get_ident():
                    raise RuntimeError(_DIRECT_WAIT_MSG)
                return raw_priv_wait(*args, **kwargs)

            proc._wait = _guarded_priv_wait

        raw_poll = getattr(proc, "poll", None)
        if callable(raw_poll):

            def _guarded_poll(*args, **kwargs):
                if proc.returncode is None:
                    if state.signaling_tid == threading.get_ident():
                        return None
                    if state.reap_tid != threading.get_ident():
                        raise RuntimeError(_DIRECT_WAIT_MSG)
                return raw_poll(*args, **kwargs)

            proc.poll = _guarded_poll

        raw_internal_poll = getattr(proc, "_internal_poll", None)
        if callable(raw_internal_poll):

            def _guarded_internal_poll(_deadstate=None, *args, **kwargs):
                if proc.returncode is None:
                    if _deadstate is not None:
                        return None
                    if state.signaling_tid == threading.get_ident():
                        return None
                    if state.reap_tid != threading.get_ident():
                        raise RuntimeError(_DIRECT_WAIT_MSG)
                return raw_internal_poll(_deadstate, *args, **kwargs)

            proc._internal_poll = _guarded_internal_poll

        raw_communicate = getattr(proc, "communicate", None)
        if callable(raw_communicate):

            def _guarded_communicate(*args, **kwargs):
                if proc.returncode is None and state.reap_tid != threading.get_ident():
                    raise RuntimeError(_DIRECT_WAIT_MSG)
                return raw_communicate(*args, **kwargs)

            proc.communicate = _guarded_communicate

        return proc


def _state(proc) -> _GroupState:
    manage(proc)
    return proc._process_group_state


@contextmanager
def _reserve_raw(state: _GroupState, timeout: float):
    if not state.raw_waitpid_lock.acquire(timeout=timeout):
        raise TimeoutError("child wait lock is busy")
    try:
        yield
    finally:
        state.raw_waitpid_lock.release()


def _leader_exited(proc, state: _GroupState) -> bool:
    if proc.returncode is not None:
        return True
    pid = _valid_pid(proc)
    flags = os.WEXITED | os.WNOWAIT | os.WNOHANG
    try:
        return os.waitid(os.P_PID, pid, flags) is not None
    except ChildProcessError:
        # No PID reservation or reliable status remains. Never signal or
        # let a later Popen.wait() turn the missing status into success.
        proc.returncode = 1
        state.leader_missing = True
        return True


def leader_exited(proc, timeout: float = 1.0) -> bool:
    """Return True if the session leader has exited, bounding lock contention."""
    timeout = _validate_timeout(timeout)
    state = _state(proc)
    deadline = time.monotonic() + timeout
    if not state.lock.acquire(timeout=_remaining(deadline)):
        raise TimeoutError("process group lock is busy")
    try:
        if state.reserved:
            return _leader_exited(proc, state)
        with _reserve_raw(state, _remaining(deadline)):
            return _leader_exited(proc, state)
    finally:
        state.lock.release()


def wait_unreaped(proc, timeout: float) -> None:
    """Hold the leader's wait reservation until kill_and_reap() signals its group."""
    timeout = _validate_timeout(timeout)
    state = _state(proc)
    deadline = time.monotonic() + timeout
    while True:
        if not state.lock.acquire(timeout=_remaining(deadline)):
            raise TimeoutError("process group lock is busy")
        try:
            if state.reserved:
                if _leader_exited(proc, state):
                    return
            else:
                if not state.raw_waitpid_lock.acquire(timeout=_remaining(deadline)):
                    raise TimeoutError("child wait lock is busy")
                keep_reserved = False
                try:
                    if _leader_exited(proc, state):
                        if proc.returncode is None:
                            state.reserved = True
                            keep_reserved = True
                        return
                finally:
                    if not keep_reserved:
                        state.raw_waitpid_lock.release()
        finally:
            state.lock.release()
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out waiting for process leader to exit")
        time.sleep(min(left, 0.01))


def kill_and_reap(proc, timeout: float = 5) -> None:
    """Signal surviving group members before collecting the leader's original status."""
    timeout = _validate_timeout(timeout)
    state = _state(proc)
    deadline = time.monotonic() + timeout
    if not state.lock.acquire(timeout=_remaining(deadline)):
        raise TimeoutError("process group lock is busy")
    try:
        should_reap = False
        try:
            if not state.reserved and not state.raw_waitpid_lock.acquire(
                timeout=_remaining(deadline)
            ):
                raise TimeoutError("child wait lock is busy")
            try:
                if proc.returncode is not None:
                    if state.cleanup_done or state.leader_missing:
                        return
                    if proc.returncode == 0:
                        proc.returncode = 1
                    raise RuntimeError("leader was reaped before process-group cleanup")
                _leader_exited(proc, state)
                if proc.returncode is not None:
                    return
                pid = _valid_pid(proc)
                should_reap = True
                state.cleanup_done = True
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    state.signaling_tid = threading.get_ident()
                    try:
                        proc.kill()
                    finally:
                        state.signaling_tid = None
                    raise
            finally:
                state.reserved = False
                state.raw_waitpid_lock.release()
        finally:
            # Popen.wait reacquires its non-recursive lock. Keep our outer
            # lock across this handoff so no other cleanup can signal again.
            if should_reap:
                state.reap_tid = threading.get_ident()
                try:
                    proc.wait(timeout=_remaining(deadline))
                except ChildProcessError:
                    proc.returncode = 1
                finally:
                    state.reap_tid = None
    finally:
        state.lock.release()
