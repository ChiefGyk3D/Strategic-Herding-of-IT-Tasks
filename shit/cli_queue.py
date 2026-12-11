"""Queue inspection and human actions."""

import argparse
import json
import os
import sys
from collections import Counter

from . import audit_export, cli_tasks, queue_records, store, store_queue
from .errors import MESSAGES, OK, PRECONDITION, USAGE, ShitError

MAX_LIMIT = 1000


def _read(project, *, include_seq=False):
    if not project.exists(store.DB_NAME):
        raise ShitError(PRECONDITION)
    store._refuse_file_protocol_state(project)
    conn = store._open_once(project, 5000, False, readonly=True)
    try:
        audit_export.guard(project, conn)
        with store.read_snapshot(conn):
            snapshot = store.queue_snapshot(
                conn, store_queue._meter(project, conn), include_seq=include_seq
            )
            edges = store.list_edges(conn)
            failures = Counter(
                e["task_id"]
                for e in store.queue_entries(conn)
                if e["kind"] in ("failed", "dispatch_failed")
                or (e["kind"] == "expired" and e["state_after"] == "failed")
            )
            return snapshot, edges, failures
    finally:
        conn.close()


def _safe(value):
    return json.dumps(value, ensure_ascii=True)[1:-1]


def _parser():
    parser = cli_tasks._Parser(prog="shit queue", allow_abbrev=False)
    sub = parser.add_subparsers(
        dest="action", required=True, parser_class=cli_tasks._Parser
    )
    for name in ("status", "graph", "list"):
        p = sub.add_parser(name)
        p.add_argument("--json", action="store_true")
        if name == "list":
            p.add_argument("--state", choices=queue_records.STATES)
            p.add_argument("--limit", type=int, default=100)
    p = sub.add_parser("enqueue")
    p.add_argument("task")
    p.add_argument("--actor", required=True, choices=("human", "wrapper", "model"))
    p = sub.add_parser("hold")
    p.add_argument("task")
    p.add_argument("--reason", required=True)
    p = sub.add_parser("retry")
    p.add_argument("task")
    return parser


def main(argv=None, *, cwd=None, stdout=None, stderr=None):
    out, err = stdout or sys.stdout, stderr or sys.stderr
    project = None
    try:
        args = _parser().parse_args(argv)
        if args.action == "list" and (not 1 <= args.limit <= MAX_LIMIT):
            raise ShitError(USAGE)
        ns = argparse.Namespace(cwd=cwd or os.getcwd())
        project = cli_tasks._open(ns)
        if args.action == "enqueue":
            state = store_queue.enqueue(project, args.task, args.actor)
            result = {"task_id": args.task, "state": state}
        elif args.action == "hold":
            store_queue.hold_task(project, args.task, args.reason)
            result = {"task_id": args.task, "state": "hold-owner"}
        elif args.action == "retry":
            store_queue.retry_task(project, args.task)
            result = {
                "task_id": args.task,
                "state": _read(project)[0][args.task]["state"],
            }
        else:
            snapshot, edges, failures = _read(project)
            if args.action == "status":
                counts = Counter(row["state"] for row in snapshot.values())
                result = {
                    "counts": {state: counts[state] for state in queue_records.STATES},
                    "failure_counts": {
                        "total": sum(failures.values()),
                        "by_task": dict(sorted(failures.items())),
                    },
                }
            elif args.action == "graph":
                result = {"edges": edges}
            else:
                tasks = [
                    {"task_id": task, "state": row["state"]}
                    for task, row in sorted(snapshot.items())
                    if args.state is None or row["state"] == args.state
                ]
                result = {"tasks": tasks[: args.limit]}
        if getattr(args, "json", False):
            print(json.dumps(result, ensure_ascii=True, sort_keys=True), file=out)
        elif args.action == "graph":
            for edge in result["edges"]:
                print(
                    f"{_safe(edge['task_id'])}\n  -> {_safe(edge['needs_id'])} ({_safe(edge['type'])})",
                    file=out,
                )
        elif args.action == "list":
            for task in result["tasks"]:
                print(f"{_safe(task['task_id'])}  {_safe(task['state'])}", file=out)
        elif args.action == "status":
            for state, count in result["counts"].items():
                print(f"{_safe(state)}: {count}", file=out)
            print(f"failures: {result['failure_counts']['total']}", file=out)
            for task, count in result["failure_counts"]["by_task"].items():
                print(f"  {_safe(task)}: {count}", file=out)
        elif args.action == "enqueue":
            print(f"{_safe(result['task_id'])} {result['state']}", file=out)
        else:
            print(json.dumps(result, ensure_ascii=True, sort_keys=True), file=out)
        return OK
    except SystemExit as exc:
        return exc.code
    except (ShitError, OSError, ValueError, TypeError, KeyError) as exc:
        code = exc.code if isinstance(exc, ShitError) else PRECONDITION
        print(f"shit: {MESSAGES[code]}", file=err)
        return code
    finally:
        if project is not None:
            project.close()
