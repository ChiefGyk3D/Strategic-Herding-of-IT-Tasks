"""Export first-step draft work after recording its running intent.

Apply and review steps are claimed by their own commands.
"""

import time

from . import config as config_mod
from . import queue_records, routing, store, store_queue
from .errors import ContractError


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
        return super().__getitem__(
            {"exported": 0, "failed": 1, "held": 2, "held-for-capacity": 3}[key]
        )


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
    dry_run=False,
):
    """Claim and export up to limit ready tasks in queue order."""
    project_config = config_mod.read_in(project) if config is None else config
    settings = dict(project_config or {})
    bounds = settings.pop("dispatch", {})
    if not isinstance(bounds, dict):
        raise config_mod.rejected("dispatch: must be a table")
    limit = bounds.get("limit", 100) if limit is None else limit
    max_seconds = bounds.get("max_seconds", 60) if max_seconds is None else max_seconds
    config_mod._check_value("dispatch_limit", limit)
    config_mod._check_value("dispatch_seconds", max_seconds)
    task_class = bounds.get("task_class", "implementer-well-specified")
    config_mod._check_value("dispatch_task_class", task_class)
    lease_seconds = bounds.get("lease_seconds", 900)
    config_mod._check_value("dispatch_lease_seconds", lease_seconds)
    settings["lease_ttl_seconds"] = lease_seconds
    settings["lease_max_seconds"] = max(
        settings.get("lease_max_seconds", 14400), lease_seconds
    )
    if capacity is not None and (type(capacity) is not int or capacity < 1):
        raise ValueError("capacity must be a positive integer")
    started = clock()
    queue_settings = (
        {
            key: value
            for key, value in settings.items()
            if key in queue_records.CONFIG_DEFAULTS
        }
        if config is None
        else settings
    )
    options = {"now": now, "config": queue_settings, "busy_timeout_ms": busy_timeout_ms}
    if dry_run:
        from .cli_queue import _read

        snapshot = _read(project)[0]
    else:
        snapshot = store_queue.status(project, **options)
    entries = []
    ready = [task for task, state in snapshot.items() if state["state"] == "ready"]
    active = sum(
        state["state"] in ("dispatched", "running") for state in snapshot.values()
    )
    stop_reason = None
    for task_id in ready:
        if len(entries) >= limit:
            stop_reason = "item-limit"
            break
        if clock() - started >= max_seconds:
            stop_reason = "time-limit"
            break
        if capacity is not None and active >= capacity:
            stop_reason = "capacity"
            break
        if dry_run:
            try:
                routing.resolve(settings, task_class)
            except Exception as exc:  # noqa: BLE001 - report only fixed reason classes
                reason = (
                    "routing-refused"
                    if isinstance(exc, ContractError)
                    else "routing-error"
                )
                entries.append((task_id, "held", reason))
            else:
                entries.append((task_id, "exported", None))
                active += 1
            continue
        request = {
            "task_id": task_id,
            "step": "draft",  # Apply and review are claimed by their own commands.
            "worker": "dispatcher",
            "worker_kind": "script",
        }
        if provider_policy is not None and len(provider_policy.instances) == 1:
            request["provider"] = provider_policy.instances[0]
        try:
            lease = store_queue.claim(
                project, request, provider_policy=provider_policy, **options
            )
        except store.ProviderCapacityError:
            entries.append((task_id, "held-for-capacity", "capacity"))
            stop_reason = "capacity" if len(entries) < len(ready) else None
            break
        except Exception:  # noqa: BLE001 - isolate each task without exposing exception text
            entries.append((task_id, "failed", "queue"))
            continue
        presented = {key: lease[key] for key in ("task_id", "lease_id", "generation")}
        try:
            routing.resolve(settings, task_class)
        except Exception as exc:  # noqa: BLE001 - fail closed without exposing details
            reason = (
                "routing-refused" if isinstance(exc, ContractError) else "routing-error"
            )
            try:
                store_queue.hold(
                    project, presented, "owner", reason, "routing", **options
                )
            except Exception:  # noqa: BLE001 - expiry recovers the dispatched lease
                entries.append((task_id, "failed", "queue"))
            else:
                entries.append((task_id, "held", reason))
            continue
        try:
            store_queue.start(project, presented, **options)
        except Exception:  # noqa: BLE001 - release a claimed lease on start failure
            try:
                store_queue.release(project, presented, **options)
            except Exception:  # noqa: BLE001, S110 - expiry remains the recovery path
                pass
            entries.append((task_id, "failed", "queue"))
            continue
        try:
            exporter(task_id, lease)
        except Exception as exc:  # noqa: BLE001 - isolate each task without exposing exception text
            if isinstance(exc, PlanRefused):
                outcome_reason = "plan-refused"
            elif isinstance(exc, AdapterMissing):
                outcome_reason = "adapter-missing"
            else:
                outcome_reason = "exporter-error"
            try:
                store_queue.fail(project, presented, **options)
            except Exception:  # noqa: BLE001 - preserve isolation if queue failure cannot be recorded
                outcome_reason = "queue"
            entries.append((task_id, "failed", outcome_reason))
        else:
            entries.append((task_id, "exported", None))
            active += 1
    counts = {
        outcome: sum(entry[1] == outcome for entry in entries)
        for outcome in ("exported", "failed", "held", "held-for-capacity")
    }
    return _Summary(
        _Counts(
            tuple(
                counts[name]
                for name in ("exported", "failed", "held", "held-for-capacity")
            )
        ),
        tuple(entries),
        stop_reason,
        len(ready) - len(entries),
    )


# Tests may replace this in-process factory; no external configuration selects it.
exporter_factory_hook = None


def plan_exporter(project, output_dir):
    """Build the production exporter (implemented in the next dispatch step)."""
    raise NotImplementedError("dispatch exporter is not implemented")
