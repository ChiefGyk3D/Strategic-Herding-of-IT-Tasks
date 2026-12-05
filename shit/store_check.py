"""The queue and store section of `shit check`: read-only, from the database store (issue 63; docs/audit-export.md).

Reports what is pending, which leases are live or past their expiry, the invariants of `store.verify` (deep) and
`store.verify_tasks`, and how the audit export compares with the database. It never writes a row, a file or an export
(opening the database may create its `-wal` and `-shm` files, as any open does). A project with no store file has
nothing to report. Output is fixed text and names of invariants (fixed identifiers of this code), never record content.
"""

from datetime import UTC, datetime

from . import audit_export, store, store_tasks
from .errors import FAILED_CLOSED, ShitError

_LIVE = ("dispatched", "running")
_NOW = "%Y-%m-%dT%H:%M:%SZ"
_FAILURES = {
    audit_export.MISSING: "audit export is missing but the database has entries",
    audit_export.OLDER: "database is older than its audit export (restored or truncated)",
    audit_export.DIVERGED: "database differs from its audit export (restored or edited)",
}

# Deterministic test seam for a cooperating writer between the status read and the remaining check reads.
_check_hook = lambda: None


def _count(items):
    return ", ".join(f"{name} {number}" for name, number in sorted(items.items()))


def _queue_lines(conn, now):
    snapshot = store.queue_snapshot(conn)
    states, live, due = {}, 0, 0
    for item in snapshot.values():
        states[item["state"]] = states.get(item["state"], 0) + 1
        if item["lease"] is not None:
            live += 1
            if item["stored_state"] in _LIVE and item["lease"]["expires_at"] <= now:
                due += 1
    pending = sum(states.get(name, 0) for name in ("waiting", "ready"))
    lines = [f"store: queue {len(snapshot)} task{'s' if len(snapshot) != 1 else ''}"
             + (f" ({_count(states)})" if states else "")]
    lines.append(f"store: pending {pending}, leases {live} live, {due} past expiry")
    return lines


def task_statuses(project, conn=None):
    """Current task states and human dispositions from one read-only snapshot; no store means no tasks."""
    if not project.exists(store.DB_NAME):
        return {}
    if conn is not None:
        return _task_statuses(project, conn)
    try:
        conn = store.connect(project, allow_file_protocol_state=True)
    except ShitError:
        return {}
    try:
        with store.read_snapshot(conn):
            return _task_statuses(project, conn)
    finally:
        conn.close()


def _task_statuses(project, conn):
    statuses = {}
    for row in store.list_records(conn):
        if row["kind"] != "task":
            continue
        body = store_tasks._read_body(project, "task", row["record_id"], row)
        if store_tasks.records.load_task(body)["id"] != row["record_id"]:
            raise ShitError(FAILED_CLOSED)
        task_id = row["record_id"]
        decisions = [store_tasks._load(project, conn, "decision", record_id, task_id)
                     for record_id in store.record_ids(conn, "decision", task_id)]
        statuses[task_id] = {
            "state": store.get_task(conn, task_id)["state"],
            "human_disposition": any(item["actor"] == "human" and item["status"] in ("accepted", "rejected")
                                     for item in decisions),
        }
    return statuses


def _audit_files(project):
    exported = audit_export.read_export(project)
    return (None, None) if exported is None else (audit_export.footer_from_bytes(exported), exported)


def diagnose(project, now=None, *, conn=None, audit_files=None):
    """([(exit code, text)], [summary lines], [warning lines]); all empty when the project has no store file."""
    findings, lines, warnings = [], [], []
    if not project.exists(store.DB_NAME):
        return findings, lines, warnings
    now = now or datetime.now(UTC).strftime(_NOW)
    owned = conn is None
    try:
        footer, exported = audit_files if audit_files is not None else _audit_files(project)
        if owned:
            conn = store.connect(project, allow_file_protocol_state=True)
    except store.SchemaVersionError as exc:
        return [(exc.code, exc.message.removeprefix("store: "))], lines, warnings
    except ShitError as exc:
        return [(exc.code, "cannot be opened or its audit export cannot be read")], lines, warnings
    try:
        def read_all():
            for name in store.verify(conn, deep=True) + store.verify_tasks(conn):
                findings.append((FAILED_CLOSED, f"invariant {name} does not hold"))
            for name in store_tasks.verify_bodies(project, conn, include_orphans=True):
                findings.append((FAILED_CLOSED, f"record {name} does not verify"))
            try:
                lines.extend(_queue_lines(conn, now))
            except ShitError:
                findings.append((FAILED_CLOSED, "queue state does not verify"))
            found = audit_export.compare(footer, conn)
            tips = store.audit_tips(conn)
            lines.append(f"store: snapshot events {tips['events'][0]}, queue {tips['queue'][0]}")
            return found
        if owned:
            with store.read_snapshot(conn):
                found = read_all()
        else:
            found = read_all()
    except ShitError as exc:
        findings.append((exc.code, "cannot be read"))
        return findings, lines, warnings
    finally:
        if owned and conn is not None:
            conn.close()
    if found.state in _FAILURES:
        findings.append((FAILED_CLOSED, _FAILURES[found.state]))
    elif found.state == audit_export.BEHIND:
        warnings.append(f"warning: store: audit export is {found.events_behind} event(s) and {found.queue_behind} "
                        "queue entry(ies) behind the database; the next write repairs it")
    elif found.state == audit_export.NONE:
        lines.append("store: audit export not written yet (no entries)")
    if exported is not None:
        try:
            verified = audit_export.verify_bytes(exported)
        except ShitError as exc:
            findings.append((exc.code, "audit export does not verify"))
        else:
            if (verified.events, verified.queue) != (footer.events, footer.queue):
                findings.append((FAILED_CLOSED, "audit export changed while it was read"))
            elif found.state in (audit_export.CURRENT, audit_export.BEHIND):
                lines.append(f"store: audit export verified (events {verified.events.seq}, queue {verified.queue.seq})")
    return findings, lines, warnings
