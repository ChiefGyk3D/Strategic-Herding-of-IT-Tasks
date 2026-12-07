"""Export queue work after recording its running intent."""

from . import store_queue


class PlanRefused(Exception):
    """The exporter refused the plan."""


class AdapterMissing(Exception):
    """The exporter cannot access the requested adapter."""


class _Summary(tuple):
    """A small immutable, string-keyed result."""

    def __new__(cls, counts, entries):
        return super().__new__(cls, (counts, entries))

    def __getitem__(self, key):
        return super().__getitem__({"counts": 0, "entries": 1}[key])


class _Counts(tuple):
    def __getitem__(self, key):
        return super().__getitem__({"exported": 0, "failed": 1}[key])


def dispatch_pass(
    project,
    exporter,
    *,
    limit,
    now,
    config=None,
    provider_policy=None,
    busy_timeout_ms=None,
):
    """Claim and export up to limit ready tasks in queue order."""
    if type(limit) is not int or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    options = {"now": now, "config": config, "busy_timeout_ms": busy_timeout_ms}
    snapshot = store_queue.status(project, **options)
    entries = []
    for task_id in (
        task for task, state in snapshot.items() if state["state"] == "ready"
    ):
        if len(entries) >= limit:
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
    counts = {
        outcome: sum(entry[1] == outcome for entry in entries)
        for outcome in ("exported", "failed")
    }
    return _Summary(_Counts((counts["exported"], counts["failed"])), tuple(entries))
