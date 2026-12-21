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
    __slots__ = ("lock", "reap_tid", "signaling_tid")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reap_tid: int | None = None
        self.signaling_tid: int | None = None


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
    if not math.isfinite(timeout) or timeout < 0:
        raise ValueError("timeout must be a finite non-negative number")
    return float(timeout)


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
        state = _GroupState()
        proc._process_group_state = state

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
def _reserve(proc, timeout: float):
    # Share Popen's POSIX waitpid lock until signaling is complete so even an
    # unbound Popen.wait/poll cannot reap the leader before killpg().
    lock = getattr(proc, "_waitpid_lock", None)
    if lock is None:
        raise RuntimeError("process does not expose _waitpid_lock")
    if not lock.acquire(timeout=timeout):
        raise TimeoutError("child wait lock is busy")
    try:
        yield
    finally:
        lock.release()


@contextmanager
def _lock_both(proc, state: _GroupState, deadline: float):
    if not state.lock.acquire(timeout=_remaining(deadline)):
        raise TimeoutError("process group lock is busy")
    try:
        with _reserve(proc, _remaining(deadline)):
            yield
    finally:
        state.lock.release()


def _leader_exited(proc) -> bool:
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
        return True


def leader_exited(proc, timeout: float = 1.0) -> bool:
    """Return True if the session leader has exited, bounding lock contention."""
    timeout = _validate_timeout(timeout)
    state = _state(proc)
    deadline = time.monotonic() + timeout
    with _lock_both(proc, state, deadline):
        return _leader_exited(proc)


def wait_unreaped(proc, timeout: float) -> None:
    """Leave the leader's PID reserved until the caller has signaled its group."""
    timeout = _validate_timeout(timeout)
    state = _state(proc)
    deadline = time.monotonic() + timeout
    while True:
        with _lock_both(proc, state, deadline):
            if _leader_exited(proc):
                return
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
            with _reserve(proc, _remaining(deadline)):
                _leader_exited(proc)
                if proc.returncode is not None:
                    return
                pid = _valid_pid(proc)
                should_reap = True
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
