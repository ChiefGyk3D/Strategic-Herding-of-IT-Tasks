"""Capture queue claim and diagnostic read outcomes in concurrent tests."""

import threading
import time
from contextlib import ExitStack, contextmanager
from unittest import mock

import _bootstrap  # noqa: F401

from shit import store, store_queue


@contextmanager
def record_claim_calls():
    calls = []
    lock = threading.Lock()

    def wrap(name, original):
        def recorded(*args, **kwargs):
            task = args[1] if len(args) > 1 else kwargs.get("task_id")
            task_id = task.get("task_id") if isinstance(task, dict) else task
            entry = {
                "call": name,
                "thread": threading.current_thread().name,
                "task": task_id,
                "timestamp": time.monotonic(),
                "lease_prefix": None,
                "exception": None,
            }
            try:
                result = original(*args, **kwargs)
                if isinstance(result, dict) and result.get("lease_id"):
                    entry["lease_prefix"] = result["lease_id"][:8]
                return result
            except Exception as exc:
                entry["exception"] = f"{type(exc).__name__}: {exc!r}"
                raise
            finally:
                with lock:
                    calls.append(entry)

        return recorded

    with ExitStack() as stack:
        for module, names in (
            (
                store_queue,
                (
                    "status",
                    "claim",
                    "current_lease",
                    "start",
                    "hold",
                    "release",
                    "fail",
                    "lease",
                ),
            ),
            (store, ("_next_event",)),
        ):
            for name in names:
                stack.enter_context(
                    mock.patch.object(module, name, wrap(name, getattr(module, name)))
                )
        yield calls
