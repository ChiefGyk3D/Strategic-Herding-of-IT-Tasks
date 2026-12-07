"""Export first-step draft work after recording its running intent.

Apply and review steps are claimed by their own commands.
"""

import json
import os
import re
import secrets
import time
from pathlib import Path

from . import adapters, queue_records, routing, run, store, store_queue
from . import config as config_mod
from .errors import PRECONDITION, ContractError, ShitError

MAX_EXPORT_DIRECTORY_ENTRIES = 10000
TOO_MANY_ENTRIES = "dispatch: the export directory has too many entries"


class PlanRefused(Exception):
    """The exporter refused the plan."""


class AdapterMissing(Exception):
    """The exporter cannot access the requested adapter."""


class _Summary(tuple):
    """A small immutable, string-keyed result."""

    def __new__(cls, counts, entries, reason, untouched, directory_overflow=False):
        return super().__new__(
            cls,
            (
                counts,
                entries,
                reason is not None,
                reason,
                untouched,
                directory_overflow,
            ),
        )

    def __getitem__(self, key):
        return super().__getitem__(
            {
                "counts": 0,
                "entries": 1,
                "stopped_early": 2,
                "reason": 3,
                "untouched": 4,
                "directory_overflow": 5,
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
    queue_settings = {
        key: value
        for key, value in settings.items()
        if key in queue_records.CONFIG_DEFAULTS
    }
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
    directory_overflow = False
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
        try:
            providers = (
                (provider_policy.instances or (None,))
                if provider_policy is not None
                else (None,)
            )
            for provider in providers:
                if provider is not None:
                    request["provider"] = provider
                try:
                    lease = store_queue.claim(
                        project, request, provider_policy=provider_policy, **options
                    )
                    break
                except store.ProviderCapacityError:
                    continue
            else:
                raise store.ProviderCapacityError()
        except store.ProviderCapacityError:
            entries.append((task_id, "held-for-capacity", "capacity"))
            stop_reason = "capacity"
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
            if getattr(exporter, "_dispatch_exporter", False) is True:
                filename = exporter(task_id, lease, task_class, settings)
            else:
                filename = exporter(task_id, lease)
        except Exception as exc:  # noqa: BLE001 - isolate each task without exposing exception text
            if isinstance(exc, PlanRefused):
                directory_overflow |= str(exc) == TOO_MANY_ENTRIES
                outcome_reason = (
                    "plan-exists" if str(exc) == "plan-exists" else "plan-refused"
                )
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
            entries.append(
                (task_id, "exported", filename if isinstance(filename, str) else None)
            )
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
        directory_overflow,
    )


# Tests may replace this in-process factory; no external configuration selects it.
exporter_factory_hook = None


def plan_exporter(project, output_dir, settings=None):
    """Build an exporter confined to a private directory beneath project state."""
    settings = (config_mod.read_in(project) or {}) if settings is None else settings
    adapter = settings.get("run", {}).get("adapter")
    if not adapter:
        raise ShitError(PRECONDITION, "dispatch: no adapter is configured")
    try:
        adapters.get(adapter)
    except ContractError:
        raise ShitError(PRECONDITION, "dispatch: no adapter is configured") from None
    path = (
        output_dir
        or settings.get("dispatch", {}).get("export_dir")
        or os.path.join(project._root, "exports")
    )
    # A single child of the already validated state directory avoids path races.
    candidate = Path(path)
    if (
        not candidate.is_absolute()
        or str(candidate.parent) != project._root
        or not re.fullmatch(r"[A-Za-z0-9_-]+", candidate.name)
    ):
        raise ShitError(PRECONDITION, "dispatch: the export directory is not usable")
    name = candidate.name

    def open_directory(create):
        try:
            created = False
            if create:
                try:
                    os.mkdir(name, 0o700, dir_fd=project._fd)
                    created = True
                except FileExistsError:
                    pass
            fd = os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=project._fd
            )
            if created:
                os.fchmod(fd, 0o700)
                os.fsync(project._fd)
            info = os.fstat(fd)
            if info.st_uid != os.getuid():
                os.close(fd)
                raise OSError()
            if info.st_mode & 0o077:
                os.close(fd)
                raise ShitError(
                    PRECONDITION,
                    "dispatch: the export directory is not private (chmod 700)",
                )
            return fd
        except OSError:
            raise ShitError(
                PRECONDITION, "dispatch: the export directory is not usable"
            ) from None

    # Validate before claiming, without creating the directory for absent adapters.
    fd = open_directory(True)
    os.close(fd)

    def export(task_id, lease, task_class=None, snapshot=None):
        if (
            not isinstance(task_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", task_id)
            or type(lease.get("generation")) is not int
            or lease["generation"] < 1
        ):
            raise PlanRefused()
        try:
            plan = run.resolve_plan(
                project,
                task_id,
                adapter,
                [],
                task_class=task_class,
                settings=snapshot if snapshot is not None else settings,
            )
            data = (
                json.dumps(
                    run.plan_data(plan, project.repo), ensure_ascii=False
                ).encode("utf-8")
                + b"\n"
            )
        except (ContractError, ShitError, OSError, ValueError, TypeError):
            raise PlanRefused() from None
        filename = f"{task_id}-{lease['generation']}.json"
        try:
            directory = open_directory(False)
            try:
                pattern = re.compile(re.escape(task_id) + r"-[0-9]+\.json\Z")
                found = False
                with os.scandir(directory) as entries:
                    for count, entry in enumerate(entries, 1):
                        if count > MAX_EXPORT_DIRECTORY_ENTRIES:
                            raise PlanRefused(TOO_MANY_ENTRIES)
                        if pattern.fullmatch(entry.name) or re.fullmatch(
                            r"\.plan-" + re.escape(task_id) + r"-[0-9a-f]{32}",
                            entry.name,
                        ):
                            found = True
                if found:
                    raise PlanRefused("plan-exists")
                temporary = ".plan-" + task_id + "-" + secrets.token_hex(16)
                fd = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=directory,
                )
                try:
                    os.fchmod(fd, 0o600)
                    remaining = memoryview(data)
                    while remaining:
                        written = os.write(fd, remaining)
                        if written <= 0:
                            raise OSError()
                        remaining = remaining[written:]
                    os.fsync(fd)
                except BaseException:
                    os.unlink(temporary, dir_fd=directory)
                    os.fsync(directory)
                    raise
                finally:
                    os.close(fd)
                try:
                    os.link(
                        temporary,
                        filename,
                        src_dir_fd=directory,
                        dst_dir_fd=directory,
                        follow_symlinks=False,
                    )
                except BaseException:
                    try:
                        os.unlink(temporary, dir_fd=directory)
                    except OSError:
                        pass
                    raise
                try:
                    os.fsync(directory)
                    os.unlink(temporary, dir_fd=directory)
                    os.fsync(directory)
                except BaseException:  # noqa: BLE001, S110 - publication already succeeded
                    pass
            finally:
                try:
                    os.close(directory)
                except BaseException:  # noqa: BLE001, S110 - publication is final
                    pass
        except (OSError, ShitError):
            raise PlanRefused() from None
        return filename

    export._dispatch_exporter = True
    return export
