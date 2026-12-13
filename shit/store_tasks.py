"""Tasks, events and records on the database store, with the signatures of `task.py` and `commands.py` (issue 61).

This is the store adapter layer: a caller that used `task.create_task`, `task.transition` or one of the `commands`
functions finds the same name and arguments here and gets the same result and the same exit codes.

A record BODY is still a file under `.shit/`, written to its final name inside the database transaction before indexing and compared
with its digest in the records index after commit. The index row, the event and (for a task) the state change are one
`store` write transaction, so a crash leaves either all of them or only a body file with no index row. A repeated
call adopts such a body: the bytes on disk win, as in the file protocol. A task body holds the task as created; its
state, owner, history and times come from the database, and `get_task` joins the two.

`store.py` is the only module that opens the database, so every database call here goes through its helpers.
"""

import hashlib
import os
import re
import stat

from . import artifacts, audit_export, brief, commands, records, store
from . import task as task_mod
from ._text import check_text, decode
from .errors import (
    CONFINEMENT,
    HUMAN_APPROVAL,
    ILLEGAL_TRANSITION,
    INPUT_LIMIT,
    PRECONDITION,
    REJECTED,
    USAGE,
    ContractError,
    ShitError,
)
from .project import bounded_names

_TASK_DIR = "tasks"
_MAX_BODY = records.MAX_RECORD_BYTES
_now = commands._now


def _fault(stage):
    """Fault-injection seam: tests replace it to stop between the body file and the transaction, or after the commit."""


# -- paths, bodies and the store -------------------------------------------------------------------------------


def _directory(kind):
    return _TASK_DIR if kind == "task" else commands.DIRS[kind]


def _body_path(kind, record_id):
    if not records.SLUG.fullmatch(record_id if isinstance(record_id, str) else ""):
        raise ShitError(REJECTED)
    return f"{_directory(kind)}/{record_id}.json"


def _connect(project, create, busy_timeout_ms, *, write=False):
    """Open the store. A writer first makes the audit export current (or refuses a restored database, exit code 8);
    a reader refuses only a database that is provably not the one the export was made from (docs/audit-export.md)."""
    if create and not project.exists(store.DB_NAME):
        store.init_store(project, busy_timeout_ms)
    conn = store.connect(project, busy_timeout_ms)
    try:
        if write:
            audit_export.sync(project, conn)
        else:
            audit_export.guard(project, conn)
    except BaseException:
        conn.close()
        raise
    return conn


def _digest(data):
    return hashlib.sha256(data).hexdigest(), len(data)


def _publish(project, kind, record_id, data):
    """Write `data` to the body's final name unless a body is already there. Returns the bytes now on disk.

    The temp-and-link publication is atomic (a body appears complete or not at all) and nothing already on disk is
    overwritten, so two callers that race for one name cannot both win. No lock is taken: a crash between the link
    and the removal of the temp name leaves a second link on the body, which every read then refuses (exit code 5);
    that record id is unusable until the extra `.tmp-` name is removed by hand, and another id works."""
    path = _body_path(kind, record_id)
    project.ensure_dir(_directory(kind))
    if project.create_exclusive(path, data, limit=_MAX_BODY):
        return data
    return project.read(path, limit=_MAX_BODY)


def _read_body(project, kind, record_id, index):
    """The bytes of a body, only if they match the digest the index holds."""
    data = project.read(_body_path(kind, record_id), limit=_MAX_BODY)
    if _digest(data) != (index["sha256"], index["size"]):
        raise ShitError(REJECTED)
    return data


def _check_published(project, conn, kind, record_id):
    """After the commit: the file on disk is still the file the index describes."""
    index = store.get_record(conn, kind, record_id)
    if index is None:
        raise ShitError(PRECONDITION)
    _read_body(project, kind, record_id, index)


def verify_bodies(project, conn, *, include_orphans=False):
    """Read-only: names of the problems between the records index and the body files.

    `body_missing` (no file under a recorded name), `body_unreadable` (a symlink, a second link or a special file there)
    and `body_differs_from_index` (bytes that do not match the digest). With `include_orphans`, the bounded directory
    scan also reports `body_orphan` and `body_unexpected_name`; it uses lstat before any body is opened."""
    found = set()
    rows = store.list_records(conn) if conn is not None else []
    if include_orphans:
        indexed = {(row["kind"], row["record_id"]) for row in rows}
        for kind in ("task", *commands.DIRS):
            try:
                fd = project._walk((_directory(kind),))
            except ShitError as exc:
                if exc.code == PRECONDITION:
                    continue
                raise
            try:
                for name in bounded_names(fd):
                    try:
                        entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except OSError:
                        found.add("body_unreadable")
                        continue
                    if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
                        found.add("body_unreadable")
                        continue
                    if not name.endswith(".json"):
                        continue  # workflow files (for example reports/<id>.md) can share these directories
                    record_id = name[:-5]
                    if not records.SLUG.fullmatch(record_id):
                        found.add("body_unexpected_name")
                    elif (kind, record_id) not in indexed:
                        found.add("body_orphan")
            finally:
                os.close(fd)
    for row in rows:
        try:
            data = project.read(
                _body_path(row["kind"], row["record_id"]), limit=_MAX_BODY
            )
        except ShitError as exc:
            if exc.code == PRECONDITION:
                found.add("body_missing")
            elif exc.code == CONFINEMENT:
                found.add("body_unreadable")  # a symlink, a second link, a special file
            else:
                raise
            continue
        if _digest(data) != (row["sha256"], row["size"]):
            found.add("body_differs_from_index")
    return sorted(found)


# -- tasks -----------------------------------------------------------------------------------------------------


def _assemble(project, conn, task_id):
    """The task as the file protocol held it: the body as created, joined with the state and history in the database."""
    with store.read_snapshot(conn):
        row = store.get_task(conn, task_id)
        index = store.get_record(conn, "task", task_id)
    if row is None or index is None:
        raise ShitError(PRECONDITION)
    body = records.parse(_read_body(project, "task", task_id, index))
    task = {
        key: value
        for key, value in body.items()
        if key not in ("blocked_reason", "blocking_item")
    }
    task.update(
        state=row["state"],
        owner=row["owner"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        history=row["history"],
    )
    for key in ("blocked_reason", "blocking_item"):
        if key in row:
            task[key] = row[key]
    return records.validate_task(task)


def _adopt_task(existing, record):
    """A task body a crash left without an index row is adopted when it is the task being created, else USAGE."""
    try:
        found = records.load_task(existing)
    except ShitError:
        raise ShitError(USAGE) from None
    same = ("id", "title", "summary", "owner")
    if (
        any(found[key] != record[key] for key in same)
        or found["state"] != "open"
        or found["history"]
        or found["created_at"] != found["updated_at"]
        or "blocked_reason" in found
    ):
        raise ShitError(USAGE)
    return found


def create_task(
    project, *, task_id, title, summary, owner, actor, now=None, busy_timeout_ms=None
):
    def run():
        conn = _connect(project, True, busy_timeout_ms, write=True)
        try:
            image = None

            def prepare(stamp):
                nonlocal image
                record = {
                    "schema": "task",
                    "schema_version": 1,
                    "id": task_id,
                    "title": title,
                    "summary": summary,
                    "state": "open",
                    "owner": owner,
                    "created_at": stamp,
                    "updated_at": stamp,
                    "history": [],
                }
                records.validate_task(record)
                data = records.dump_task(record)
                existing = _publish(project, "task", task_id, data)
                image = record if existing == data else _adopt_task(existing, record)
                sha256, size = _digest(existing)
                _fault("body-published")
                return image, sha256, size

            store.create_task(
                conn,
                prepare,
                actor,
                None,
                None,
                clock=_now if now is None else lambda: now,
            )
            audit_export.after_commit(project, conn)
            _fault("committed")
            _check_published(project, conn, "task", task_id)
            return image
        finally:
            conn.close()

    return task_mod._guarded(run)


def new_task(
    project, *, task_id, title, summary, owner, actor, now=None, busy_timeout_ms=None
):
    commands._text(title)
    commands._text(summary)
    return create_task(
        project,
        task_id=task_id,
        title=title,
        summary=summary,
        owner=owner,
        actor=actor,
        now=now,
        busy_timeout_ms=busy_timeout_ms,
    )


def get_task(project, task_id, *, busy_timeout_ms=None):
    _body_path("task", task_id)

    def run():
        conn = _connect(project, False, busy_timeout_ms)
        try:
            return _assemble(project, conn, task_id)
        finally:
            conn.close()

    return task_mod._guarded(run)


def transition(
    project,
    task_id,
    to,
    actor,
    reason,
    *,
    now=None,
    blocked_reason=None,
    blocking_item=None,
    precheck=None,
    busy_timeout_ms=None,
):
    """As `task.transition`. `precheck(current)` gets the task row from the database (state, owner, times), inside
    the transaction; the title and summary are not read for it."""
    _body_path("task", task_id)

    def run():
        conn = _connect(project, False, busy_timeout_ms, write=True)
        try:
            store.transition_task(
                conn,
                task_id,
                to,
                actor,
                reason,
                now,
                blocked_reason=blocked_reason,
                blocking_item=blocking_item,
                precheck=precheck,
                clock=_now if now is None else None,
            )
            audit_export.after_commit(project, conn)
            return _assemble(project, conn, task_id)
        finally:
            conn.close()

    return task_mod._guarded(run)


# -- records ---------------------------------------------------------------------------------------------------


def _load(project, conn, kind, record_id, task_id=None):
    """Load a record whose body matches its index digest and whose event agrees, else raise 9 or 3."""
    index = store.get_record(conn, kind, record_id)
    event = store.record_event(conn, kind, record_id)
    if index is None or event is None:
        raise ShitError(PRECONDITION)
    record = artifacts.load(kind, _read_body(project, kind, record_id, index))
    if (
        event["message"] != store.record_message(kind, index["sha256"])
        or record["task_id"] != index["task_id"]
        or record["task_id"] != event["task_id"]
        or record["actor"] != event["actor"]
        or record["id"] != record_id
    ):
        raise ShitError(REJECTED)
    if task_id is not None and record["task_id"] != task_id:
        raise ShitError(PRECONDITION)
    return record


def _review_result(project, conn, review):
    report = _load(project, conn, "report", review["report_id"], review["task_id"])
    author, reviewer = report.get("model"), review.get("reviewer_tool")
    if not author or not reviewer or not author.strip() or not reviewer.strip():
        note = "UNKNOWN: author or reviewer tool is unknown"
    elif author.strip().casefold() == reviewer.strip().casefold():
        note = "SELF-REVIEW"
    else:
        note = "different tool names reported"
    return {**review, "review_note": note}


class DuplicateRecord(ShitError):
    """A record with this kind and ID already exists."""


EVIDENCE_SCAN_CAP = 10000


def list_task_evidence_in_transaction(project, conn, task_id, id_prefix):
    rows = store.list_task_records(
        conn, "evidence", task_id, id_prefix, EVIDENCE_SCAN_CAP + 1
    )
    if len(rows) > EVIDENCE_SCAN_CAP:
        raise ShitError(REJECTED, "run record: evidence scan limit exceeded")
    return [_load(project, conn, "evidence", row["record_id"], task_id) for row in rows]


def list_task_evidence(project, task_id, id_prefix, *, busy_timeout_ms=None):
    def run():
        conn = _connect(project, False, busy_timeout_ms)
        try:
            with store.read_snapshot(conn):
                return list_task_evidence_in_transaction(
                    project, conn, task_id, id_prefix
                )
        finally:
            conn.close()

    return task_mod._guarded(run)


def show(project, kind, record_id, *, busy_timeout_ms=None):
    if kind not in commands.DIRS:
        raise ShitError(USAGE)
    _body_path(kind, record_id)

    def run():
        conn = _connect(project, False, busy_timeout_ms)
        try:
            with store.read_snapshot(conn):
                record = _load(project, conn, kind, record_id)
                return (
                    _review_result(project, conn, record)
                    if kind == "review"
                    else record
                )
        finally:
            conn.close()

    return task_mod._guarded(run)


def get_record_index(project, kind, record_id, *, busy_timeout_ms=None):
    """Read one record index row without loading its body."""
    conn = _connect(project, False, busy_timeout_ms)
    try:
        return store.get_record(conn, kind, record_id)
    finally:
        conn.close()


def _add(project, kind, record, check, busy_timeout_ms):
    record_id = record["id"]
    _body_path(kind, record_id)

    def run():
        conn = _connect(project, False, busy_timeout_ms, write=True)
        try:
            current = None

            def prepare(stamp):
                nonlocal current
                task = store.get_task(conn, record["task_id"])
                if task is None:
                    raise ShitError(PRECONDITION)
                if task["state"] == "closed":
                    raise ShitError(ILLEGAL_TRANSITION)
                if store.get_record(conn, kind, record_id) is not None:
                    raise DuplicateRecord(USAGE)
                image = {**record, "created_at": stamp}
                data = artifacts.dump(kind, image)
                check(conn, task, artifacts.load(kind, data))
                existing = _publish(project, kind, record_id, data)
                if _digest(existing) != _digest(data):
                    raise ShitError(REJECTED)
                current = artifacts.load(kind, existing)
                sha256, size = _digest(existing)
                _fault("body-published")
                return current, sha256, size

            store.add_record(
                conn,
                kind,
                prepare,
                None,
                None,
                clock=_now
                if record["created_at"] is None
                else lambda: record["created_at"],
            )
            audit_export.after_commit(project, conn)
            _fault("committed")
            _check_published(project, conn, kind, record_id)
            return (
                _review_result(project, conn, current) if kind == "review" else current
            )
        finally:
            conn.close()

    return task_mod._guarded(run)


def _hash_in_root(project, rel):
    fd = project.dup_root()
    try:
        return commands.hash_file(fd, rel)
    finally:
        os.close(fd)


def add_evidence(
    project,
    *,
    task_id,
    evidence_id,
    path,
    description,
    actor,
    now=None,
    busy_timeout_ms=None,
):
    if evidence_id.startswith(("run-export-", "run-result-")):
        raise ShitError(USAGE, "reserved evidence id prefix")
    return add_run_evidence(
        project,
        task_id=task_id,
        evidence_id=evidence_id,
        path=path,
        description=description,
        actor=actor,
        now=now,
        busy_timeout_ms=busy_timeout_ms,
    )


def add_run_evidence(
    project,
    *,
    task_id,
    evidence_id,
    path,
    description,
    actor,
    now=None,
    busy_timeout_ms=None,
    check=None,
):
    commands._rel_parts(path)
    commands._text(description)
    digest, size = _hash_in_root(project, path)
    record = commands._base(
        "evidence",
        evidence_id,
        task_id,
        actor,
        now,
        description=description,
        path=path,
        sha256=digest,
        size=size,
    )
    return _add(
        project,
        "evidence",
        record,
        check or (lambda conn, task, rec: None),
        busy_timeout_ms,
    )


def add_report(
    project,
    *,
    task_id,
    report_id,
    outcome,
    summary,
    evidence_ids,
    actor,
    log_reference=None,
    model=None,
    gated_project=None,
    gated_reason=None,
    gated_first_pass_ci_result=None,
    gated_findings=None,
    gated_rework_rounds=None,
    now=None,
    busy_timeout_ms=None,
):
    optional = {
        "log_reference": log_reference,
        "model": model,
        "gated_project": gated_project,
        "gated_reason": gated_reason,
        "gated_first_pass_ci_result": gated_first_pass_ci_result,
        "gated_findings": gated_findings,
        "gated_rework_rounds": gated_rework_rounds,
    }
    extra = {key: value for key, value in optional.items() if value is not None}
    record = commands._base(
        "report",
        report_id,
        task_id,
        actor,
        now,
        outcome=outcome,
        summary=summary,
        evidence_ids=list(evidence_ids),
        **extra,
    )

    def check(conn, task, rec):
        for evidence_id in rec["evidence_ids"]:
            _load(project, conn, "evidence", evidence_id, task_id)

    return _add(project, "report", record, check, busy_timeout_ms)


def add_review(
    project,
    *,
    task_id,
    review_id,
    report_id,
    verdict,
    summary,
    actor,
    reviewer_tool=None,
    now=None,
    busy_timeout_ms=None,
):
    extra = {} if reviewer_tool is None else {"reviewer_tool": reviewer_tool}
    record = commands._base(
        "review",
        review_id,
        task_id,
        actor,
        now,
        report_id=report_id,
        verdict=verdict,
        summary=summary,
        **extra,
    )

    def check(conn, task, rec):
        if task["state"] != "review":
            raise ShitError(ILLEGAL_TRANSITION)
        _load(project, conn, "report", rec["report_id"], task_id)

    return _add(project, "review", record, check, busy_timeout_ms)


def add_decision(
    project,
    *,
    task_id,
    decision_id,
    status,
    question,
    choice,
    rationale,
    actor,
    supersedes_id=None,
    now=None,
    busy_timeout_ms=None,
):
    extra = {} if supersedes_id is None else {"supersedes_id": supersedes_id}
    record = commands._base(
        "decision",
        decision_id,
        task_id,
        actor,
        now,
        status=status,
        question=question,
        choice=choice,
        rationale=rationale,
        **extra,
    )
    if status == "accepted" and actor != "human":
        raise ShitError(HUMAN_APPROVAL)

    def check(conn, task, rec):
        if "supersedes_id" in rec:
            _load(project, conn, "decision", rec["supersedes_id"], task_id)

    return _add(project, "decision", record, check, busy_timeout_ms)


# -- closing ---------------------------------------------------------------------------------------------------


def _check_cleanup(project, task_id):
    """Require a substantive cleanup section when the task brief assigns cleanup."""
    brief_path = f"briefs/{task_id}.md"
    try:
        exists = project.exists(brief_path)
    except ShitError as exc:
        if exc.code == PRECONDITION:  # The briefs directory does not exist.
            return
        raise ShitError(REJECTED, "brief cannot be read or validated") from None
    if not exists:
        return
    try:
        fields = brief.parse(decode(project.read(brief_path, limit=brief.MAX_BYTES)))
    except (ShitError, ContractError, OSError):
        raise ShitError(REJECTED, "brief cannot be read or validated") from None
    duty = fields["cleanup_duty"].strip().lower().rstrip(".")
    if duty in {"none", "n/a", "no cleanup", "no cleanup duty"}:
        return
    report_path = f"reports/{task_id}.md"
    try:
        exists = project.exists(report_path)
    except ShitError as exc:
        if exc.code != PRECONDITION:
            raise
        exists = False
    if not exists:
        raise ShitError(PRECONDITION, "cleanup section required in report")
    try:
        report = project.read(report_path, limit=65536)
    except ShitError as exc:
        if exc.code == INPUT_LIMIT:  # Preserve the reader's explicit size limit.
            raise
        raise ShitError(PRECONDITION, "cleanup section required in report") from None
    except OSError:
        raise ShitError(PRECONDITION, "cleanup section required in report") from None
    if len(report) > 65536:
        raise ShitError(PRECONDITION, "cleanup section report exceeds size limit")
    try:
        text = decode(report)
        check_text(text)
    except ContractError:
        raise ShitError(PRECONDITION, "cleanup section required in report") from None
    lines = text.splitlines()
    content_lines = []
    found = False
    for line in lines:
        heading = line.lstrip()
        marks = len(heading) - len(heading.lstrip("#"))
        is_heading = (
            1 <= marks <= 6 and len(heading) > marks and heading[marks].isspace()
        )
        if is_heading:
            if found:
                break
            title = heading[marks:].strip().rstrip("#").rstrip()
            if title.casefold() == "cleanup":
                found = True
        elif found:
            content_lines.append(line)
    content = "\n".join(content_lines).strip()
    if not content or re.fullmatch(
        r"(?is)[\s*_.:-]*(?:nothing|none|n/a|nothing (?:was )?(?:cleaned|removed)|no(?:thing)? cleanup)[\s*_.:-]*",
        content,
    ):
        raise ShitError(PRECONDITION, "cleanup section must describe what was cleaned")


def _check_closable(project, conn, task_id):
    loaded = {
        kind: [
            _load(project, conn, kind, rid, task_id)
            for rid in store.record_ids(conn, kind, task_id)
        ]
        for kind in commands.KINDS_ORDER
    }
    reports = {r["id"]: r for r in loaded["report"]}
    if not any(r["outcome"] == "success" for r in reports.values()):
        raise ShitError(PRECONDITION)
    if (
        not loaded["review"]
        or loaded["review"][-1]["verdict"] != "pass"
        or loaded["review"][-1]["actor"] != "human"
    ):
        raise ShitError(PRECONDITION)
    reviewed = reports.get(loaded["review"][-1]["report_id"])
    if reviewed is None or reviewed["outcome"] != "success":
        raise ShitError(PRECONDITION)
    by_id = {e["id"]: e for e in loaded["evidence"]}
    for evidence_id in reviewed["evidence_ids"]:
        evidence = by_id.get(evidence_id)
        if evidence is None:
            raise ShitError(PRECONDITION)
        if _hash_in_root(project, evidence["path"]) != (
            evidence["sha256"],
            evidence["size"],
        ):
            raise ShitError(REJECTED)
    _check_cleanup(project, task_id)
    superseded = {
        d["supersedes_id"] for d in loaded["decision"] if "supersedes_id" in d
    }
    effective = [
        d
        for d in loaded["decision"]
        if d["id"] not in superseded and d["status"] in ("accepted", "rejected")
    ]
    if (
        not effective
        or effective[-1]["status"] != "accepted"
        or effective[-1]["actor"] != "human"
    ):
        raise ShitError(HUMAN_APPROVAL)


def close_task(project, task_id, actor, reason, *, now=None, busy_timeout_ms=None):
    """As `commands.close_task`: the checks run inside the closing transaction, so nothing can change between them."""
    _body_path("task", task_id)

    def run():
        conn = _connect(project, False, busy_timeout_ms, write=True)
        try:
            store.transition_task(
                conn,
                task_id,
                "closed",
                actor,
                reason,
                now,
                precheck=lambda row: _check_closable(project, conn, task_id),
                clock=_now if now is None else None,
            )
            audit_export.after_commit(project, conn)
            return _assemble(project, conn, task_id)
        finally:
            conn.close()

    return task_mod._guarded(run)
