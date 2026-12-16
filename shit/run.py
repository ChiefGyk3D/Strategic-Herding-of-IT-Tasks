"""Export plans without launching: Codex and Claude use stdin, Antigravity and Copilot an argument.

The prompt adapter has no command. Text and JSON exports expose argument prompts.
"""

import base64
import hashlib
import json
import math
import os
import re
import secrets
import sys

from . import (
    _cli,
    adapters,
    backend,
    brief,
    config,
    dispatch_check,
    project,
    records,
    routing,
    store_tasks,
)
from ._text import decode, read_bounded
from .errors import OK, REJECTED, USAGE, ContractError, ShitError

BASE_ENV = ("PATH", "LANG", "LC_ALL", "TERM")


def resolve_plan(project, task_id, adapter, overrides, task_class=None, settings=None):
    worker = adapters.get(adapter)
    if any(flag not in worker.safe_extra_args for flag in overrides):
        raise ContractError(USAGE, "unknown override")
    selected = backend.resolve(project)
    selected.tasks.get_task(project, task_id, busy_timeout_ms=selected.busy_timeout_ms)
    text = decode(project.read(f"briefs/{task_id}.md", limit=brief.MAX_BYTES))
    if settings is None:
        settings = config.read_in(project) or {}
    timeout = settings.get("run", {}).get("timeout", 600)
    plan = worker.prepare(
        text,
        config={"extra_args": list(overrides), "timeout": timeout},
        settings=settings,
        task_class=task_class,
    )
    if settings.get("dispatch_check", {}).get("enforce_on_run"):
        fields = brief.parse(text)
        selected_model = fields.get("model")
        if task_class is not None:
            routed = routing.select_model(
                settings, task_class, selected_model, role=fields["role"]
            )
            if routed is not None:
                selected_model = routed
        verdict = dispatch_check.check_brief(
            adapter,
            selected_model,
            text,
            kind=fields.get("role"),
            settings=settings,
            project=project,
        )
        if not verdict.allowed:
            raise ContractError(
                REJECTED, "dispatch-check: " + "; ".join(verdict.reasons)
            )
    return adapters.Plan(
        plan.adapter,
        plan.prompt,
        plan.argv,
        plan.stdin,
        plan.permissions,
        plan.files,
        plan.env_allow,
        plan.timeout,
        tuple(overrides),
    )


def plan_data(plan, root):
    data = {
        "format": 1,
        "adapter": plan.adapter,
        "stdin_text": plan.stdin or None,
        "argv": list(plan.argv) if plan.argv is not None else None,
        "environment": list(dict.fromkeys((*BASE_ENV, *plan.env_allow))),
        "cwd": str(root),
        "stdin": bool(plan.stdin),
        "stdin_bytes": len(plan.stdin.encode("utf-8")),
        "overrides": list(plan.overrides),
        "timeout": plan.timeout,
    }
    if plan.argv is None:
        data["prompt"] = plan.prompt
    return data


RESULT_CAP = 16384
RESULT_KEYS = {
    "plan_digest",
    "adapter",
    "exit_status",
    "signal",
    "timed_out",
    "group_signaled",
    "streams_abandoned",
    "duration_seconds",
    "stdout_bytes",
    "stderr_bytes",
    "stdout_truncated",
    "stderr_truncated",
}


def validate_result(raw):
    result = records.parse_value(raw, RESULT_CAP, 4)
    if not isinstance(result, dict) or set(result) != RESULT_KEYS:
        raise ShitError(REJECTED)
    if not isinstance(result["plan_digest"], str) or not re.fullmatch(
        r"[0-9a-f]{64}", result["plan_digest"]
    ):
        raise ShitError(REJECTED)
    if not isinstance(result["adapter"], str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,64}", result["adapter"]
    ):
        raise ShitError(REJECTED)
    status, signal = result["exit_status"], result["signal"]
    if not (
        (type(status) is int and 0 <= status <= 255 and signal is None)
        or (status is None and type(signal) is int and 1 <= signal <= 255)
    ):
        raise ShitError(REJECTED)
    duration = result["duration_seconds"]
    if (
        type(duration) not in (int, float)
        or duration > 2**63 - 1
        or not math.isfinite(duration)
        or duration < 0
    ):
        raise ShitError(REJECTED)
    for key in (
        "timed_out",
        "group_signaled",
        "streams_abandoned",
        "stdout_truncated",
        "stderr_truncated",
    ):
        if type(result[key]) is not bool:
            raise ShitError(REJECTED)
    for key in ("stdout_bytes", "stderr_bytes"):
        if type(result[key]) is not int or not 0 <= result[key] <= 2**63 - 1:
            raise ShitError(REJECTED)
    return result


def write_evidence_file(proj, data):
    name = "run-evidence-" + secrets.token_hex(16) + ".json"
    temporary = name + ".tmp"
    root_fd = proj.dup_root()
    created = False
    published = False
    try:
        fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=root_fd,
        )
        created = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(temporary, name, src_dir_fd=root_fd, dst_dir_fd=root_fd)
        created = False
        published = True
        directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=root_fd)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        published = False
    finally:
        try:
            if published:
                os.unlink(name, dir_fd=root_fd)
            if created:
                os.unlink(temporary, dir_fd=root_fd)
        finally:
            os.close(root_fd)
    return name


def evidence_id(kind, task_id, digest=None, nonce=None):
    value = task_id if kind == "result" else task_id + ":" + digest
    if nonce is not None:
        value += ":" + nonce
    digest_bytes = hashlib.sha256(value.encode()).digest()
    token = (
        base64.b32encode(digest_bytes).decode("ascii").lower().rstrip("=")
        if kind == "result"
        else digest_bytes.hex()[:48]
    )
    return "run-" + kind + "-" + token


def add_run_evidence(proj, task_id, identifier, data, description, check=None):
    selected = backend.resolve(proj)
    path = write_evidence_file(proj, json.dumps(data).encode())
    try:
        selected.records.add_run_evidence(
            proj,
            task_id=task_id,
            evidence_id=identifier,
            path=path,
            description=description,
            actor="human",
            busy_timeout_ms=selected.busy_timeout_ms,
            check=check,
        )
    except Exception:
        try:
            committed = selected.records.get_record_index(
                proj, "evidence", identifier, busy_timeout_ms=selected.busy_timeout_ms
            )
        except Exception:  # noqa: BLE001 - preserve the original error and file on lookup failure.
            committed = True  # A failed lookup must not delete a referenced file.
        if committed is None:
            fd = proj.dup_root()
            try:
                os.unlink(path, dir_fd=fd)
            finally:
                os.close(fd)
        raise


def record_export(proj, task_id, digest, adapter):
    nonce = secrets.token_hex(16)
    add_run_evidence(
        proj,
        task_id,
        evidence_id("export", task_id, digest, nonce),
        {
            "plan_digest": digest,
            "task_id": task_id,
            "adapter": adapter,
            "nonce": nonce,
        },
        "Run plan export",
    )


class ExportMismatch(ShitError):
    pass


def require_export(proj, task_id, digest, adapter, conn=None, result_hash=None):
    selected = backend.resolve(proj)
    matches = 0
    mismatch = False

    def listing(prefix):
        if conn is not None:
            return store_tasks.list_task_evidence_in_transaction(
                proj, conn, task_id, prefix
            )
        return selected.records.list_task_evidence(
            proj, task_id, prefix, busy_timeout_ms=selected.busy_timeout_ms
        )

    for record in listing("run-export-"):
        try:
            raw = proj.root_read(record["path"], RESULT_CAP)
            export = records.parse_value(raw, RESULT_CAP, 4)
            if (
                not isinstance(export, dict)
                or set(export) != {"plan_digest", "task_id", "adapter", "nonce"}
                or not isinstance(export["nonce"], str)
                or not re.fullmatch(r"[0-9a-f]{32}", export["nonce"])
                or record["id"]
                != evidence_id("export", task_id, digest, export["nonce"])
                or record["task_id"] != task_id
                or hashlib.sha256(raw).hexdigest() != record["sha256"]
                or len(raw) != record["size"]
                or export["plan_digest"] != digest
                or export["task_id"] != task_id
            ):
                continue
            if export["adapter"] != adapter:
                mismatch = True
                continue
            matches += 1
        except (ShitError, ContractError, OSError, KeyError, TypeError, ValueError):
            continue
    if not matches:
        message = (
            "no unused export (adapter mismatch)" if mismatch else "no unused export"
        )
        raise ExportMismatch(REJECTED, "run record: " + message)
    used = 0
    for record in listing("run-result-"):
        try:
            raw = proj.root_read(record["path"], RESULT_CAP)
            data = records.parse_value(raw, RESULT_CAP, 4)
            if (
                hashlib.sha256(raw).hexdigest() != record["sha256"]
                or len(raw) != record["size"]
            ):
                raise ValueError()
            if result_hash is not None and data["sha256"] == result_hash:
                raise store_tasks.DuplicateRecord(REJECTED)
            result = data["result"]
            if result["plan_digest"] == digest and result["adapter"] == adapter:
                used += 1
        except store_tasks.DuplicateRecord:
            raise
        except (ShitError, ContractError, OSError, KeyError, TypeError, ValueError):
            raise ExportMismatch(REJECTED, "run record: no unused export") from None
    if used >= matches:
        raise ExportMismatch(REJECTED, "run record: no unused export")


def record_result(ns):
    root, identity = project.discover_root_identity(".")
    proj = project.Project.open(root, identity)
    try:
        raw = read_bounded(ns.result_file, RESULT_CAP, root)
        result = validate_result(raw)
        digest = result["plan_digest"]
        result_hash = hashlib.sha256(raw).hexdigest()
        canonical = json.dumps(
            result, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        identifier = evidence_id("result", hashlib.sha256(canonical).hexdigest())
        evidence = {
            "result": result,
            "sha256": result_hash,
            "size": len(raw),
            "task_id": ns.task,
        }
        try:
            add_run_evidence(
                proj,
                ns.task,
                identifier,
                evidence,
                "Launcher result",
                check=lambda conn, task, rec: require_export(
                    proj, ns.task, digest, result["adapter"], conn, result_hash
                ),
            )
        except store_tasks.DuplicateRecord:
            print("run record: this result was already recorded", file=sys.stderr)
            return REJECTED, []
        except ExportMismatch as exc:
            print(exc.message, file=sys.stderr)
            return REJECTED, []
        return OK, ["Launcher result recorded"]
    finally:
        proj.close()


def record_override(proj, task_id, overrides):
    add_run_evidence(
        proj,
        task_id,
        "run-" + secrets.token_hex(12),
        {"overrides": list(overrides)},
        "Run override: " + ", ".join(overrides),
    )


def show_plan(plan, root, as_json, show_brief=False):
    data = plan_data(plan, root)
    if as_json:
        print(json.dumps(data, ensure_ascii=False))
    else:
        print("argv:")
        for arg in plan.argv or ():
            print(json.dumps(arg, ensure_ascii=False))
        print("environment names: " + ", ".join(data["environment"]))
        print("working directory: " + json.dumps(data["cwd"], ensure_ascii=False))
        print(
            f"stdin: {'yes' if data['stdin'] else 'no'} ({data['stdin_bytes']} bytes)"
        )
        for override in plan.overrides:
            print("override: " + json.dumps(override, ensure_ascii=False))
        print(f"recommended timeout: {plan.timeout} seconds")


def _handle(ns):
    root, identity = project.discover_root_identity(".")
    proj = project.Project.open(root, identity)
    try:
        plan = resolve_plan(proj, ns.task_id, ns.adapter, ns.override, ns.task_class)
        if ns.override:
            record_override(proj, ns.task_id, ns.override)
        data = plan_data(plan, root)
        encoded = json.dumps(data, ensure_ascii=False) + "\n"
        record_export(
            proj,
            ns.task_id,
            hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
            plan.adapter,
        )
        if ns.json:
            print(encoded, end="")
        else:
            show_plan(plan, root, False, ns.show_brief)
        return OK, []
    finally:
        proj.close()


def _parser():
    parser = _cli.SafeParser(
        prog="shit run",
        description=(
            "Export a task plan without launching. Codex and Claude use stdin; "
            "Antigravity and Copilot use one argument; prompt has no command. "
            "Text and JSON expose brief arguments."
        ),
    )
    parser.add_argument("task_id")
    parser.add_argument("--adapter", required=True)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="compatibility no-op; every run exports only",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="export exact argv, including any brief argument",
    )
    parser.add_argument(
        "--show-brief",
        action="store_true",
        help="compatibility no-op; text output already shows brief arguments",
    )
    parser.add_argument(
        "--class", dest="task_class", help="task class for model routing"
    )
    parser.add_argument("--override", action="append", default=[])
    parser.set_defaults(func=_handle)
    return parser


def main(argv=None):
    if argv and argv[0] == "record":

        def parser():
            p = _cli.SafeParser(prog="shit run record")
            p.add_argument("result_file")
            p.add_argument("--task", required=True)
            p.set_defaults(func=record_result)
            return p

        return _cli.run(parser, argv[1:])
    return _cli.run(_parser, argv)
