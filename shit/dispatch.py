"""Export first-step draft work after recording its running intent.

Apply and review steps are claimed by their own commands.
"""

import errno
import hashlib
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path

from . import adapters, brief, queue_records, routing, run, store, store_queue
from . import config as config_mod
from ._text import decode
from .errors import PRECONDITION, ContractError, ShitError

COUNT_KEYS = ("exported", "failed", "held", "held-for-capacity", "contended")
DEFAULT_LIMIT = 100
DEFAULT_SECONDS = 60
REPORT_LIMIT = 10
REPORT_SECONDS = 5


def format_summary(result):
    """Format the common summary for real and preview passes."""
    counts = result["counts"]
    return (
        " ".join(f"{key}={counts[key]}" for key in COUNT_KEYS)
        + f" stopped-early={'yes' if result['stopped_early'] else 'no'}"
        + f" reason={result['reason'] or 'none'} untouched={result['untouched']}"
    )


class PlanRefused(Exception):
    """The exporter refused the plan."""


class AdapterMissing(Exception):
    """The exporter cannot access the requested adapter."""


class _Summary(tuple):
    """A small immutable, string-keyed result."""

    def __new__(cls, counts, entries, reason, untouched, cause):
        return super().__new__(
            cls,
            (
                counts,
                entries,
                reason is not None,
                reason,
                untouched,
                cause,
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
                "cause": 5,
            }[key]
        )


class _Counts(tuple):
    def __getitem__(self, key):
        return super().__getitem__(
            {
                "exported": 0,
                "failed": 1,
                "held": 2,
                "held-for-capacity": 3,
                "contended": 4,
            }[key]
        )


def after_initial_status():
    """In-process test hook after the initial queue snapshot."""


def _tag(exc, cause):
    """Mark a failure without changing its type or stable exit code."""
    exc.cause = cause
    return exc


def failure_reason(exc):
    return {
        "exporter": "exporter-unavailable",
        "queue": "queue-error",
        "config": "config-invalid",
        "internal": "internal",
    }.get(getattr(exc, "cause", "internal"), "internal")


def run_configured_pass(
    project,
    *,
    trigger,
    limit=None,
    max_seconds=None,
    dry_run=False,
    now=None,
    exporter=None,
):
    """Run one configured pass; exporter is an in-process test seam."""
    if trigger not in ("cli", "report", "idle"):
        raise _tag(ValueError("invalid dispatch trigger"), "internal")
    try:
        settings = (
            config_mod.read_in(project, dispatch_defaults=False)
            if trigger == "report"
            else config_mod.read_in(project)
        ) or {}
    except ContractError as exc:
        raise _tag(exc, "config") from None
    except Exception as exc:  # noqa: BLE001 - classify unexpected failures
        raise _tag(exc, "internal") from None
    bounds = settings.get("dispatch", {})
    default_limit, default_seconds = (
        (REPORT_LIMIT, REPORT_SECONDS)
        if trigger == "report"
        else (DEFAULT_LIMIT, DEFAULT_SECONDS)
    )
    for value, kind in ((limit, "dispatch_limit"), (max_seconds, "dispatch_seconds")):
        if value is not None:
            try:
                config_mod._check_value(kind, value)
            except ContractError as exc:
                raise _tag(exc, "config") from None
    limit = (
        min(limit, bounds.get("limit", default_limit))
        if limit is not None
        else bounds.get("limit", default_limit)
    )
    max_seconds = (
        min(max_seconds, bounds.get("max_seconds", default_seconds))
        if max_seconds is not None
        else bounds.get("max_seconds", default_seconds)
    )
    if now is None:
        from .commands import _now

        now = _now
    if exporter is None and not dry_run:
        factory = exporter_factory_hook or plan_exporter
        try:
            exporter = (
                factory(project, None)
                if exporter_factory_hook
                else factory(project, None, settings)
            )
        except Exception as exc:  # noqa: BLE001 - classify factory failure
            raise _tag(exc, "exporter") from None
    try:
        return dispatch_pass(
            project,
            exporter,
            limit=limit,
            max_seconds=max_seconds,
            now=now,
            config=settings,
            dry_run=dry_run,
        )
    except Exception as exc:
        if not hasattr(exc, "cause"):
            _tag(exc, "config" if isinstance(exc, ContractError) else "internal")
        raise


def dispatch_pass(
    project,
    exporter,
    *,
    limit=None,
    now,
    max_seconds=None,
    clock=time.monotonic,
    sleep=time.sleep,
    capacity=None,
    config=None,
    provider_policy=None,
    busy_timeout_ms=None,
    dry_run=False,
):
    """Claim and export up to limit ready tasks in queue order."""
    project_config = config_mod.read_in(project) if config is None else config
    settings = dict(project_config or {})
    if provider_policy is None and "queue_providers" in settings:
        provider_policy = config_mod.queue_providers(settings)
    bounds = settings.pop("dispatch", {})
    if not isinstance(bounds, dict):
        raise config_mod.rejected("dispatch: must be a table")
    limit = bounds.get("limit", DEFAULT_LIMIT) if limit is None else limit
    max_seconds = (
        bounds.get("max_seconds", DEFAULT_SECONDS)
        if max_seconds is None
        else max_seconds
    )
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

    def options():
        return {
            "now": now() if callable(now) else now,
            "config": queue_settings,
            "busy_timeout_ms": busy_timeout_ms,
        }

    if dry_run:
        from .cli_queue import _read

        snapshot = _read(project, include_seq=True)[0]
    else:
        try:
            snapshot = store_queue.status(project, include_seq=True, **options())
        except Exception as exc:  # noqa: BLE001 - classify queue failure
            raise _tag(exc, "queue") from None
    after_initial_status()
    entries = []
    ready = sorted(
        (task for task, state in snapshot.items() if state["state"] == "ready"),
        key=lambda task: (snapshot[task]["seq"], task),
    )
    active = sum(
        state["state"] in ("dispatched", "running") for state in snapshot.values()
    )
    stop_reason = None
    cause = None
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
        providers = (
            (provider_policy.instances or (None,))
            if provider_policy is not None
            else (None,)
        )
        outcome = None
        for attempt in range(3):
            try:
                for provider in providers:
                    if provider is not None:
                        request["provider"] = provider
                    remaining = max_seconds - (clock() - started)
                    if remaining <= 0:
                        stop_reason = "time-limit"
                        break
                    claim_options = options()
                    configured = (
                        store.DEFAULT_BUSY_TIMEOUT_MS
                        if busy_timeout_ms is None
                        else busy_timeout_ms
                    )
                    claim_options["busy_timeout_ms"] = max(
                        1, min(configured, int(remaining * 1000))
                    )
                    try:
                        lease = store_queue.claim(
                            project,
                            request,
                            provider_policy=provider_policy,
                            **claim_options,
                        )
                        break
                    except store.ProviderCapacityError:
                        continue
                else:
                    raise store.ProviderCapacityError()
                if stop_reason == "time-limit":
                    break
                break
            except store.ProviderCapacityError:
                outcome = ("held-for-capacity", "capacity")
                stop_reason = "capacity"
                break
            except Exception as exc:  # noqa: BLE001 - isolate tasks without exposing details
                state = None
                for read_attempt in range(3):
                    remaining = max_seconds - (clock() - started)
                    if remaining <= 0:
                        break
                    try:
                        configured = (
                            store.DEFAULT_BUSY_TIMEOUT_MS
                            if busy_timeout_ms is None
                            else busy_timeout_ms
                        )
                        state = store_queue.current_lease(
                            project,
                            task_id,
                            busy_timeout_ms=max(
                                1, min(configured, int(remaining * 1000))
                            ),
                        )
                    except Exception:  # noqa: BLE001 - unreadable is not proof of contention
                        state = None
                    if state is not None or read_attempt == 2:
                        break
                    remaining = max_seconds - (clock() - started)
                    if remaining <= 0:
                        break
                    sleep(min(0.02 * (read_attempt + 1), remaining))
                state = state or {}
                if state.get("state") in set(queue_records.STATES) - {"ready"}:
                    outcome = ("contended", "claimed-elsewhere")
                    break
                busy = store.is_busy_error(exc)
                remaining = max_seconds - (clock() - started)
                if busy and remaining <= 0:
                    stop_reason = "time-limit"
                    break
                if not busy or attempt == 2:
                    outcome = ("failed", "queue")
                    break
                sleep(min(0.02 * (attempt + 1), remaining))
                if clock() - started >= max_seconds:
                    try:
                        state = (
                            store_queue.current_lease(
                                project, task_id, busy_timeout_ms=busy_timeout_ms
                            )
                            or {}
                        )
                    except Exception:  # noqa: BLE001 - unreadable is not proof of contention
                        state = {}
                    if state.get("state") in set(queue_records.STATES) - {"ready"}:
                        outcome = ("contended", "claimed-elsewhere")
                    else:
                        stop_reason = "time-limit"
                    break
        if stop_reason == "time-limit" and outcome is None:
            break
        if outcome is not None:
            entries.append((task_id, *outcome))
            if stop_reason:
                break
            continue
        active += 1
        presented = {key: lease[key] for key in ("task_id", "lease_id", "generation")}
        try:
            data = project.read(f"briefs/{task_id}.md", limit=brief.MAX_BYTES)
        except Exception:  # noqa: BLE001 - exporter handles unavailable briefs
            fields = {}
        else:
            try:
                fields = brief.parse(decode(data))
            except ContractError:
                try:
                    store_queue.fail(project, presented, **options())
                except Exception:  # noqa: BLE001 - expiry recovers the lease
                    entries.append((task_id, "failed", "queue-unconfirmed"))
                else:
                    active -= 1
                    entries.append((task_id, "failed", "brief-invalid"))
                continue
        try:
            role = fields.get("role")
            if fields.get("model"):
                routing.select_model(settings, task_class, fields["model"], role=role)
            else:
                routing.resolve(settings, task_class, role=role)
        except Exception as exc:  # noqa: BLE001 - fail closed without exposing details
            reason = (
                "routing-refused" if isinstance(exc, ContractError) else "routing-error"
            )
            try:
                store_queue.hold(
                    project, presented, "owner", reason, "routing", **options()
                )
            except Exception:  # noqa: BLE001 - expiry recovers the dispatched lease
                entries.append((task_id, "failed", "queue-unconfirmed"))
            else:
                active -= 1
                entries.append((task_id, "held", reason))
            continue
        try:
            store_queue.start(project, presented, **options())
        except Exception:  # noqa: BLE001 - release a claimed lease on start failure
            try:
                store_queue.release(project, presented, **options())
            except Exception:  # noqa: BLE001 - expiry remains the recovery path
                entries.append((task_id, "failed", "queue-unconfirmed"))
            else:
                active -= 1
                entries.append((task_id, "failed", "queue"))
            continue
        try:
            if getattr(exporter, "_dispatch_exporter", False) is True:
                filename = exporter(task_id, lease, task_class, settings)
            else:
                filename = exporter(task_id, lease)
        except Exception as exc:  # noqa: BLE001 - isolate each task without exposing exception text
            if isinstance(exc, PlanRefused):
                if (
                    str(exc)
                    == "dispatch: the plan name was replaced by another object; left in place"
                ):
                    cause = str(exc)
                outcome_reason = (
                    "plan-exists" if str(exc) == "plan-exists" else "plan-refused"
                )
            elif isinstance(exc, AdapterMissing):
                outcome_reason = "adapter-missing"
            else:
                outcome_reason = "exporter-error"
            try:
                store_queue.fail(project, presented, **options())
            except Exception:  # noqa: BLE001 - preserve isolation if queue failure cannot be recorded
                outcome_reason = "queue-unconfirmed"
            else:
                active -= 1
            entries.append((task_id, "failed", outcome_reason))
        else:
            current = None
            for attempt in range(3):
                try:
                    current = store_queue.lease(project, task_id, **options()) or {}
                    break
                except Exception:  # noqa: BLE001 - retry a stale timestamp or busy store
                    if attempt == 2:
                        break
            if current is None:
                entries.append((task_id, "failed", "queue-unconfirmed"))
                continue
            current_lease = current.get("lease") or {}
            valid = current.get("state") == "running" and all(
                current_lease.get(key) == presented[key]
                for key in ("lease_id", "generation")
            )
            if not valid:
                entries.append((task_id, "failed", "lease-lost"))
                continue
            entries.append(
                (task_id, "exported", filename if isinstance(filename, str) else None)
            )
    counts = {
        outcome: sum(entry[1] == outcome for entry in entries) for outcome in COUNT_KEYS
    }
    return _Summary(
        _Counts(tuple(counts[name] for name in COUNT_KEYS)),
        tuple(entries),
        stop_reason,
        len(ready) - len(entries),
        cause,
    )


# Tests may replace this in-process factory; no external configuration selects it.
exporter_factory_hook = None


def before_plan_link():
    """In-process test seam immediately before publication."""


# Test-only in-process switch; never configured externally.
_force_named_plan = False


def after_plan_link():
    """In-process test seam immediately after publication."""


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
        fd = None
        try:
            created = False
            if create:
                try:
                    os.mkdir(name, 0o700, dir_fd=project._fd)
                    created = True
                except FileExistsError:
                    pass
            preliminary = os.stat(name, dir_fd=project._fd, follow_symlinks=False)
            if (
                stat.S_ISDIR(preliminary.st_mode)
                and preliminary.st_uid == os.getuid()
                and preliminary.st_mode & 0o777 != 0o700
            ):
                raise ShitError(
                    PRECONDITION,
                    "dispatch: the export directory is not private (chmod 700)",
                )
            fd = os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=project._fd
            )
            if created:
                os.fsync(project._fd)
            info = os.fstat(fd)
            if info.st_uid != os.getuid():
                raise OSError()
            if info.st_mode & 0o777 != 0o700:
                raise ShitError(
                    PRECONDITION,
                    "dispatch: the export directory is not private (chmod 700)",
                )
            filesystem = os.statvfs(fd)
            if filesystem.f_flag & os.ST_RDONLY or filesystem.f_bavail == 0:
                raise ShitError(
                    PRECONDITION, "dispatch: the export directory cannot accept files"
                )
            result, fd = fd, None
            return result
        except OSError:
            raise ShitError(
                PRECONDITION, "dispatch: the export directory is not usable"
            ) from None
        finally:
            if fd is not None:
                os.close(fd)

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
                    run.plan_data(plan, os.path.dirname(project._root)),
                    ensure_ascii=False,
                ).encode("utf-8")
                + b"\n"
            )
        except (ContractError, ShitError, OSError, ValueError, TypeError):
            raise PlanRefused() from None
        filename = f"{task_id}.json"
        try:
            directory = open_directory(False)
            try:
                temporary = None
                fd = None
                linked = False
                verified = False
                identity = None
                try:
                    # Fall back on EOPNOTSUPP, EINVAL, EISDIR and ENOENT from
                    # the unnamed open or link; every other error fails export.
                    if not _force_named_plan and getattr(os, "O_TMPFILE", 0):
                        try:
                            fd = os.open(
                                f"/proc/self/fd/{directory}",
                                os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC,
                                0o600,
                            )
                        except OSError as exc:
                            if exc.errno not in (
                                errno.EOPNOTSUPP,
                                errno.EISDIR,
                                errno.EINVAL,
                                errno.ENOENT,
                            ):
                                raise
                    if fd is None:
                        temporary = ".plan-" + task_id + "-" + secrets.token_hex(16)
                        fd = os.open(
                            temporary,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600,
                            dir_fd=directory,
                        )
                        expected = os.fstat(fd)
                        identity = (expected.st_dev, expected.st_ino)
                    os.fchmod(fd, 0o600)
                    remaining = memoryview(data)
                    while remaining:
                        written = os.write(fd, remaining)
                        if written <= 0:
                            raise OSError()
                        remaining = remaining[written:]
                    os.fsync(fd)
                    expected = os.fstat(fd)
                    identity = (expected.st_dev, expected.st_ino)
                    before_plan_link()
                    if temporary is not None:
                        info = os.stat(
                            temporary, dir_fd=directory, follow_symlinks=False
                        )
                        if (
                            (info.st_dev, info.st_ino) != identity
                            or not stat.S_ISREG(info.st_mode)
                            or info.st_nlink != 1
                            or stat.S_IMODE(info.st_mode) != 0o600
                            or info.st_uid != os.getuid()
                        ):
                            raise PlanRefused(
                                "dispatch: the plan name was replaced by another object; left in place"
                            )
                    try:
                        if temporary is None:
                            os.link(
                                f"/proc/self/fd/{fd}",
                                filename,
                                dst_dir_fd=directory,
                                follow_symlinks=True,
                            )
                        else:
                            os.link(
                                temporary,
                                filename,
                                src_dir_fd=directory,
                                dst_dir_fd=directory,
                                follow_symlinks=False,
                            )
                    except FileExistsError:
                        raise PlanRefused("plan-exists") from None
                    except OSError as exc:
                        if temporary is not None or exc.errno not in (
                            errno.EOPNOTSUPP,
                            errno.EINVAL,
                            errno.EISDIR,
                            errno.ENOENT,
                        ):
                            raise
                        closing, fd = fd, None
                        os.close(closing)
                        temporary = ".plan-" + task_id + "-" + secrets.token_hex(16)
                        fd = os.open(
                            temporary,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600,
                            dir_fd=directory,
                        )
                        expected = os.fstat(fd)
                        identity = (expected.st_dev, expected.st_ino)
                        os.fchmod(fd, 0o600)
                        remaining = memoryview(data)
                        while remaining:
                            written = os.write(fd, remaining)
                            if written <= 0:
                                raise OSError()
                            remaining = remaining[written:]
                        os.fsync(fd)
                        expected = os.fstat(fd)
                        identity = (expected.st_dev, expected.st_ino)
                        info = os.stat(
                            temporary, dir_fd=directory, follow_symlinks=False
                        )
                        if (
                            (info.st_dev, info.st_ino) != identity
                            or not stat.S_ISREG(info.st_mode)
                            or info.st_nlink != 1
                            or stat.S_IMODE(info.st_mode) != 0o600
                            or info.st_uid != os.getuid()
                        ):
                            raise PlanRefused(
                                "dispatch: the plan name was replaced by another object; left in place"
                            )
                        try:
                            os.link(
                                temporary,
                                filename,
                                src_dir_fd=directory,
                                dst_dir_fd=directory,
                                follow_symlinks=False,
                            )
                        except FileExistsError:
                            raise PlanRefused("plan-exists") from None
                    linked = True
                    after_plan_link()
                    observed = os.stat(
                        filename, dir_fd=directory, follow_symlinks=False
                    )
                    if (
                        observed.st_dev,
                        observed.st_ino,
                    ) != identity or not stat.S_ISREG(observed.st_mode):
                        raise PlanRefused(
                            "dispatch: the plan name was replaced by another object; left in place"
                        )
                    read_fd = os.open(
                        filename, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory
                    )
                    try:
                        opened = os.fstat(read_fd)
                        if (
                            opened.st_dev,
                            opened.st_ino,
                        ) != identity or not stat.S_ISREG(opened.st_mode):
                            raise PlanRefused()
                        digest = hashlib.sha256()
                        while chunk := os.read(read_fd, 65536):
                            digest.update(chunk)
                        if digest.digest() != hashlib.sha256(data).digest():
                            raise PlanRefused()
                    finally:
                        os.close(read_fd)
                    verified = True
                    try:
                        os.fsync(directory)
                    except BaseException:  # noqa: BLE001, S110 - verified publication is final
                        pass
                finally:
                    replaced = False
                    for cleanup_name in (
                        filename if linked and not verified else None,
                        temporary,
                    ):
                        if cleanup_name is None or identity is None:
                            continue
                        try:
                            current = os.stat(
                                cleanup_name, dir_fd=directory, follow_symlinks=False
                            )
                            if (current.st_dev, current.st_ino) == identity:
                                os.unlink(cleanup_name, dir_fd=directory)
                            else:
                                replaced = True
                        except OSError:
                            pass
                    if fd is not None:
                        closing, fd = fd, None
                        try:
                            os.close(closing)
                        except OSError:
                            if not verified:
                                raise
                    if replaced:
                        raise PlanRefused(
                            "dispatch: the plan name was replaced by another object; left in place"
                        )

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
