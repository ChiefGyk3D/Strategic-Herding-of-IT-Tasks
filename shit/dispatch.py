"""Export queue work after recording its running intent."""

import time

from . import config as config_mod
from . import store_queue


class PlanRefused(Exception):
    """The exporter refused the plan."""


class AdapterMissing(Exception):
    """The exporter cannot access the requested adapter."""


class _Summary(tuple):
    """A small immutable, string-keyed result."""

    def __new__(cls, counts, entries, reason, untouched):
        return super().__new__(
            cls, (counts, entries, reason is not None, reason, untouched)
        )

    def __getitem__(self, key):
        return super().__getitem__(
            {
                "counts": 0,
                "entries": 1,
                "stopped_early": 2,
                "reason": 3,
                "untouched": 4,
            }[key]
        )


class _Counts(tuple):
    def __getitem__(self, key):
        return super().__getitem__({"exported": 0, "failed": 1}[key])


def dispatch_pass(
    project,
    exporter,
    *,
    limit=None,
    now,
    max_seconds=None,
    clock=time.monotonic,
    capacity=None,
    config=None,
    provider_policy=None,
    busy_timeout_ms=None,
):
    """Claim and export up to limit ready tasks in queue order."""
    settings = dict(config or {})
    project_config = config_mod.read_in(project) or {} if config is None else {}
    bounds = settings.pop("dispatch", project_config.get("dispatch", {}))
    if not isinstance(bounds, dict):
        raise config_mod.rejected("dispatch: must be a table")
    limit = bounds.get("limit", 100) if limit is None else limit
    max_seconds = bounds.get("max_seconds", 60) if max_seconds is None else max_seconds
    config_mod._check_value("dispatch_limit", limit)
    config_mod._check_value("dispatch_seconds", max_seconds)
    lease_seconds = bounds.get("lease_seconds", 900)
    config_mod._check_value("dispatch_lease_seconds", lease_seconds)
    settings["lease_ttl_seconds"] = lease_seconds
    settings["lease_max_seconds"] = max(
        settings.get("lease_max_seconds", 14400), lease_seconds
    )
    if capacity is not None and (type(capacity) is not int or capacity < 1):
        raise ValueError("capacity must be a positive integer")
    started = clock()
    options = {"now": now, "config": settings, "busy_timeout_ms": busy_timeout_ms}
    snapshot = store_queue.status(project, **options)
    entries = []
    ready = [task for task, state in snapshot.items() if state["state"] == "ready"]
    active = sum(
        state["state"] in ("dispatched", "running") for state in snapshot.values()
    )
    reason = None
    for task_id in ready:
        if len(entries) >= limit:
            reason = "item-limit"
            break
        if clock() - started >= max_seconds:
            reason = "time-limit"
            break
        if capacity is not None and active >= capacity:
            reason = "capacity"
            break
        request = {
            "task_id": task_id,
            "step": "draft",
            "worker": "dispatcher",
            "worker_kind": "human",
        }
        try:
            lease = store_queue.claim(
                project, request, provider_policy=provider_policy, **options
            )
            presented = {
                key: lease[key] for key in ("task_id", "lease_id", "generation")
            }
            store_queue.start(project, presented, **options)
        except Exception:  # noqa: BLE001 - isolate each task without exposing exception text
            entries.append((task_id, "failed", "queue"))
            continue
        try:
            exporter(task_id, lease)
        except Exception as exc:  # noqa: BLE001 - isolate each task without exposing exception text
            if isinstance(exc, PlanRefused):
                reason = "plan-refused"
            elif isinstance(exc, AdapterMissing):
                reason = "adapter-missing"
            else:
                reason = "exporter-error"
            try:
                store_queue.fail(project, presented, **options)
            except Exception:  # noqa: BLE001 - preserve isolation if queue failure cannot be recorded
                reason = "queue"
            entries.append((task_id, "failed", reason))
        else:
            entries.append((task_id, "exported", None))
            active += 1
    counts = {
        outcome: sum(entry[1] == outcome for entry in entries)
        for outcome in ("exported", "failed")
    }
    return _Summary(
        _Counts((counts["exported"], counts["failed"])),
        tuple(entries),
        reason,
        len(ready) - len(entries),
    )
