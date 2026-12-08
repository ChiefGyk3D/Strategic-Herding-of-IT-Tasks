"""Capture queue claim and diagnostic read outcomes in concurrent tests."""

import threading
import time
from contextlib import contextmanager
from unittest import mock

import _bootstrap  # noqa: F401

from shit import store_queue


@contextmanager
def record_claim_calls():
    calls = []
    lock = threading.Lock()

    def wrap(name, original):
        def recorded(project, task, *args, **kwargs):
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
                result = original(project, task, *args, **kwargs)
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

    with (
        mock.patch.object(store_queue, "claim", wrap("claim", store_queue.claim)),
        mock.patch.object(
            store_queue,
            "current_lease",
            wrap("current_lease", store_queue.current_lease),
        ),
    ):
        yield calls
