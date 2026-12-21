# SPDX-License-Identifier: Apache-2.0
"""Concurrent cleanup and ownership tests for session-leader runners."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import _bootstrap  # noqa: F401

from scripts import _process_group as group


class ProcessGroupTests(unittest.TestCase):
    def exited_child(self):
        proc = group.manage(subprocess.Popen(["/bin/false"], start_new_session=True))
        self.addCleanup(group.kill_and_reap, proc)
        group.wait_unreaped(proc, 2)
        return proc

    def unreserved_exited_child(self):
        proc = subprocess.Popen(["/bin/false"], start_new_session=True)
        deadline = time.monotonic() + 2
        while (
            os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is None
        ):
            if time.monotonic() >= deadline:
                proc.kill()
                proc.wait(timeout=2)
                self.fail("child did not exit in time")
            time.sleep(0.01)
        group.manage(proc)
        self.addCleanup(group.kill_and_reap, proc)
        return proc

    def test_managed_process_rejects_direct_wait_poll_and_communicate(self):
        proc = group.manage(
            subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                start_new_session=True,
            )
        )
        self.addCleanup(group.kill_and_reap, proc)
        with ThreadPoolExecutor(2) as pool:
            for call in (proc.wait, proc.poll, proc.communicate):
                with self.subTest(call=call.__name__), self.assertRaises(RuntimeError):
                    pool.submit(call).result(2)
        group.kill_and_reap(proc, timeout=2)
        self.assertIsNotNone(proc.returncode)
        # Once kill_and_reap() completes, wait/poll return the reaped status.
        self.assertEqual(proc.poll(), proc.returncode)
        self.assertEqual(proc.wait(timeout=1), proc.returncode)

    def test_unbound_internal_poll_and_wait_blocked_by_managed_lock(self):
        proc = self.unreserved_exited_child()
        with ThreadPoolExecutor(1) as pool:
            with self.assertRaises(RuntimeError):
                pool.submit(subprocess.Popen._internal_poll, proc).result(2)
            with self.assertRaises(RuntimeError):
                pool.submit(subprocess.Popen._wait, proc, 0.05).result(2)
            with self.assertRaises(RuntimeError):
                pool.submit(subprocess.Popen.poll, proc).result(2)
            with self.assertRaises(RuntimeError):
                pool.submit(subprocess.Popen.wait, proc, timeout=0.05).result(2)
        self.assertIsNone(proc.returncode)
        with patch("os.killpg", wraps=os.killpg) as killpg:
            group.kill_and_reap(proc, timeout=2)
            killpg.assert_called_once_with(proc.pid, signal.SIGKILL)
        self.assertEqual(proc.returncode, 1)

    def test_wait_unreaped_holds_reservation_through_kill_and_reap(self):
        proc = subprocess.Popen(["/bin/false"], start_new_session=True)
        raw_lock = proc._waitpid_lock
        group.manage(proc)
        self.addCleanup(group.kill_and_reap, proc)

        group.wait_unreaped(proc, 2)
        # Reservation stays continuously held after wait_unreaped() returns.
        self.assertTrue(raw_lock.locked())

        # Even if a caller bypassed _ManagedWaitLock using the raw lock during
        # the gap before kill_and_reap(), unbound _internal_poll/_wait cannot reap.
        managed_lock = proc._waitpid_lock
        proc._waitpid_lock = raw_lock
        try:
            with ThreadPoolExecutor(1) as pool:
                self.assertIsNone(
                    pool.submit(subprocess.Popen._internal_poll, proc).result(2)
                )
                with self.assertRaises(subprocess.TimeoutExpired):
                    pool.submit(subprocess.Popen._wait, proc, 0.05).result(2)
            self.assertIsNone(proc.returncode)
        finally:
            proc._waitpid_lock = managed_lock

        observed_locked = []
        real_killpg = os.killpg

        def check_still_reserved(pid, sig):
            observed_locked.append(raw_lock.locked())
            return real_killpg(pid, sig)

        with patch("os.killpg", side_effect=check_still_reserved) as killpg:
            group.kill_and_reap(proc, timeout=2)
            killpg.assert_called_once_with(proc.pid, signal.SIGKILL)
        self.assertEqual(observed_locked, [True])
        self.assertFalse(raw_lock.locked())
        self.assertEqual(proc.returncode, 1)

    def test_already_reaped_process_fails_closed(self):
        reaped = subprocess.Popen(["/bin/true"], start_new_session=True)
        reaped.wait(timeout=2)
        with self.assertRaises(RuntimeError):
            group.manage(reaped)
        with patch("os.killpg") as killpg, self.assertRaises(RuntimeError):
            group.kill_and_reap(reaped)
            killpg.assert_not_called()

        # If returncode is forced non-None after manage() without cleanup,
        # kill_and_reap() must fail closed instead of silently succeeding.
        proc = self.unreserved_exited_child()
        os.waitpid(proc.pid, 0)
        proc.returncode = 0
        with patch("os.killpg") as killpg, self.assertRaises(RuntimeError):
            group.kill_and_reap(proc, timeout=2)
        killpg.assert_not_called()
        self.assertEqual(proc.returncode, 1)
        # Mark missing so addCleanup does not re-raise on the synthetic tamper.
        proc._process_group_state.leader_missing = True

    def test_unbound_wait_and_poll_cannot_reap_during_signal(self):
        for fallback in (False, True):
            with self.subTest(fallback=fallback), ThreadPoolExecutor(1) as pool:
                proc = self.exited_child()
                raw_lock = proc._process_group_state.raw_waitpid_lock

                def check_reserved(*args, proc=proc, raw_lock=raw_lock):
                    self.assertTrue(raw_lock.locked())
                    with self.assertRaises(RuntimeError):
                        pool.submit(subprocess.Popen.poll, proc).result(2)
                    with self.assertRaises(RuntimeError):
                        pool.submit(subprocess.Popen.wait, proc, timeout=0.05).result(2)
                    with self.assertRaises(RuntimeError):
                        pool.submit(subprocess.Popen._internal_poll, proc).result(2)
                    with self.assertRaises(RuntimeError):
                        pool.submit(subprocess.Popen._wait, proc, 0.05).result(2)

                with (
                    patch(
                        "os.killpg",
                        side_effect=PermissionError if fallback else check_reserved,
                    ),
                    patch.object(proc, "kill", side_effect=check_reserved) as kill,
                ):
                    if fallback:
                        with self.assertRaises(PermissionError):
                            group.kill_and_reap(proc)
                        kill.assert_called_once()
                    else:
                        group.kill_and_reap(proc)
                self.assertEqual(proc.returncode, 1)

    def test_transient_waitpid_lock_contention_does_not_fail_wait_or_leader_check(
        self,
    ):
        proc = self.unreserved_exited_child()
        raw_lock = proc._process_group_state.raw_waitpid_lock
        locked = threading.Event()

        def hold_briefly():
            with raw_lock:
                locked.set()
                time.sleep(0.05)

        with ThreadPoolExecutor(1) as pool:
            holder = pool.submit(hold_briefly)
            self.assertTrue(locked.wait(2))
            self.assertTrue(group.leader_exited(proc, timeout=1.0))
            holder.result(2)

        locked.clear()
        with ThreadPoolExecutor(1) as pool:
            holder = pool.submit(hold_briefly)
            self.assertTrue(locked.wait(2))
            group.wait_unreaped(proc, timeout=1.0)
            holder.result(2)
        self.assertTrue(raw_lock.locked())
        group.kill_and_reap(proc, timeout=1.0)
        self.assertEqual(proc.returncode, 1)

        proc2 = self.unreserved_exited_child()
        raw_lock2 = proc2._process_group_state.raw_waitpid_lock
        locked.clear()

        def hold_briefly_2():
            with raw_lock2:
                locked.set()
                time.sleep(0.05)

        with ThreadPoolExecutor(1) as pool:
            holder = pool.submit(hold_briefly_2)
            self.assertTrue(locked.wait(2))
            group.kill_and_reap(proc2, timeout=1.0)
            holder.result(2)
        self.assertEqual(proc2.returncode, 1)

    def test_sustained_waitpid_lock_contention_times_out_without_signaling(self):
        proc = self.unreserved_exited_child()
        raw_lock = proc._process_group_state.raw_waitpid_lock
        locked = threading.Event()
        release = threading.Event()

        def hold_until_released():
            with raw_lock:
                locked.set()
                self.assertTrue(release.wait(3))

        with ThreadPoolExecutor(1) as pool, patch("os.killpg") as killpg:
            holder = pool.submit(hold_until_released)
            try:
                self.assertTrue(locked.wait(2))
                with self.assertRaises(TimeoutError):
                    group.leader_exited(proc, timeout=0.05)
                with self.assertRaises(TimeoutError):
                    group.wait_unreaped(proc, timeout=0.05)
                with self.assertRaises(TimeoutError):
                    group.kill_and_reap(proc, timeout=0.05)
                killpg.assert_not_called()
            finally:
                release.set()
            holder.result(2)
        group.kill_and_reap(proc, timeout=2)
        self.assertEqual(proc.returncode, 1)

    def test_wait_unreaped_serializes_check_with_cleanup(self):
        proc = self.unreserved_exited_child()
        entered = threading.Event()
        release = threading.Event()
        started = threading.Event()
        real_waitid = os.waitid

        def observe(*args):
            result = real_waitid(*args)
            if not entered.is_set():
                entered.set()
                self.assertTrue(release.wait(3))
            return result

        def cleanup():
            started.set()
            group.kill_and_reap(proc)

        with ThreadPoolExecutor(2) as pool, patch("os.waitid", side_effect=observe):
            waiting = pool.submit(group.wait_unreaped, proc, 2)
            try:
                self.assertTrue(entered.wait(2))
                killing = pool.submit(cleanup)
                self.assertTrue(started.wait(2))
                with self.assertRaises(TimeoutError):
                    killing.result(0.1)
            finally:
                release.set()
            waiting.result(2)
            killing.result(2)
        self.assertEqual(proc.returncode, 1)

    def test_cleanup_keeps_group_lock_through_wait(self):
        proc = self.exited_child()
        real_wait = proc.wait
        started = threading.Event()

        def observe():
            started.set()
            return group.leader_exited(proc)

        def reap(timeout=None):
            nonlocal observer
            observer = pool.submit(observe)
            self.assertTrue(started.wait(2))
            with self.assertRaises(TimeoutError):
                observer.result(0.1)
            return real_wait(timeout=timeout)

        observer = None
        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(proc, "wait", side_effect=reap),
        ):
            group.kill_and_reap(proc)
            self.assertTrue(observer.result(2))

    def test_worker_thread_fails_closed_when_sigchld_ignored(self):
        with (
            ThreadPoolExecutor(1) as pool,
            patch("signal.getsignal", return_value=signal.SIG_IGN),
            patch("signal.signal") as reset,
        ):
            with self.assertRaises(RuntimeError):
                pool.submit(group.prepare_sigchld).result(2)
            reset.assert_not_called()

    def test_worker_thread_allows_non_ignored_sigchld_and_main_thread_resets_ign(self):
        with (
            ThreadPoolExecutor(1) as pool,
            patch("signal.getsignal", return_value=signal.SIG_DFL),
            patch("signal.signal") as reset,
        ):
            pool.submit(group.prepare_sigchld).result(2)
            reset.assert_not_called()

        with (
            patch("signal.getsignal", return_value=signal.SIG_IGN),
            patch("signal.signal") as reset,
        ):
            group.prepare_sigchld()
            reset.assert_called_once_with(signal.SIGCHLD, signal.SIG_DFL)

    def test_missing_child_does_not_signal_and_sets_nonzero_status(self):
        proc = self.exited_child()
        os.waitpid(proc.pid, 0)
        with patch("os.killpg") as killpg:
            group.kill_and_reap(proc)
            killpg.assert_not_called()
        self.assertEqual(proc.returncode, 1)

    def test_invalid_timeout_and_pid_rejected(self):
        proc = self.exited_child()
        for bad_timeout, exc_type in (
            (-1, ValueError),
            (-0.01, ValueError),
            (float("nan"), ValueError),
            (float("inf"), ValueError),
            (10**1000, ValueError),
            (-(10**1000), ValueError),
            (1e308, ValueError),
            (threading.TIMEOUT_MAX + 1.0, ValueError),
            (True, TypeError),
            ("1", TypeError),
        ):
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(exc_type):
                    group.leader_exited(proc, timeout=bad_timeout)
                with self.assertRaises(exc_type):
                    group.wait_unreaped(proc, timeout=bad_timeout)
                with self.assertRaises(exc_type):
                    group.kill_and_reap(proc, timeout=bad_timeout)

        class _BadPid:
            def __init__(self, pid):
                self.pid = pid
                self.returncode = None
                self._waitpid_lock = threading.Lock()

        for bad_pid, exc_type in (
            (0, ValueError),
            (-1, ValueError),
            (True, TypeError),
            (None, TypeError),
            ("123", TypeError),
        ):
            with self.subTest(pid=bad_pid), self.assertRaises(exc_type):
                group.manage(_BadPid(bad_pid))


if __name__ == "__main__":
    unittest.main()
