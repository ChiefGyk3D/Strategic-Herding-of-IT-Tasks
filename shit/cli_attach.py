"""Explicitly record the work a project start attaches to."""

import json
import os
import sys

from . import _cli, commands, project, records, store, store_tasks
from .errors import (
    FAILED_CLOSED,
    INTERNAL,
    OK,
    PRECONDITION,
    REJECTED,
    USAGE,
    ShitError,
)


def _attachment(line):
    try:
        row = records.parse(line)
        if set(row) != {"kind", "task_id", "time"} or row["kind"] != "attach":
            raise ShitError(REJECTED)
        task_id = row["task_id"]
        if task_id is not None and (
            not isinstance(task_id, str) or not records.SLUG.fullmatch(task_id)
        ):
            raise ShitError(REJECTED)
        records._stamp(row, "time")
        return row
    except ShitError:
        raise ShitError(REJECTED) from None


def main(argv=None, *, cwd=None, stdin=None, stdout=None, stderr=None):
    inp = stdin if stdin is not None else sys.stdin
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = _cli.SafeParser(prog="shit attach", allow_abbrev=False)
    parser.add_argument("--to", help="new or existing:TASK_ID")
    try:
        args = parser.parse_args(argv)
        root, identity = project.discover_root_identity(cwd or os.getcwd())
        try:
            proj = project.Project.open(root, identity)
        except ShitError as exc:
            if exc.code == PRECONDITION:
                raise ShitError(
                    PRECONDITION, "nothing to attach to; use shit init first"
                ) from None
            raise
        try:
            if not proj.exists(store.DB_NAME):
                raise ShitError(
                    PRECONDITION, "nothing to attach to; use shit init first"
                )
            conn = store_tasks._connect(proj, False, None)
            try:
                ids = store.recent_task_ids(conn)
                if args.to is None:
                    if not (inp.isatty() and out.isatty()):
                        raise ShitError(
                            FAILED_CLOSED, "use --to new or --to existing:TASK_ID"
                        )
                    for number, task_id in enumerate(ids, 1):
                        title = store_tasks.get_task(proj, task_id)["title"]
                        print(
                            f"{number}. {task_id} {json.dumps(title, ensure_ascii=True)}",
                            file=out,
                        )
                    print("n. new  q. cancel", file=out)
                    choice = None
                    for _ in range(3):
                        line = inp.readline(65)
                        if not line or len(line) > 64 or not line.endswith("\n"):
                            return OK
                        answer = line.strip()
                        if answer == "q":
                            return OK
                        if answer == "n":
                            choice = "new"
                            break
                        if (
                            answer.isascii()
                            and answer.isdigit()
                            and 1 <= int(answer) <= len(ids)
                        ):
                            choice = "existing:" + ids[int(answer) - 1]
                            break
                    if choice is None:
                        return OK
                else:
                    choice = args.to
                if choice == "new":
                    task_id = None
                elif choice.startswith("existing:") and records.SLUG.fullmatch(
                    choice[9:]
                ):
                    task_id = choice[9:]
                    if store.get_task(conn, task_id) is None:
                        raise ShitError(PRECONDITION)
                else:
                    raise ShitError(
                        USAGE, "allowed forms: --to new or --to existing:TASK_ID"
                    )
            finally:
                conn.close()
            with proj.locked():
                path = "attachments.jsonl"
                data = proj.read(path, limit=1048576) if proj.exists(path) else b""
                existing = [_attachment(line) for line in data.splitlines()]
                if not any(
                    row.get("kind") == "attach" and row.get("task_id") == task_id
                    for row in existing
                ):
                    record = {
                        "kind": "attach",
                        "task_id": task_id,
                        "time": commands._now(),
                    }
                    proj.append(
                        path,
                        (json.dumps(record, ensure_ascii=True) + "\n").encode(),
                        limit=1048576,
                        owner_only=True,
                    )
                print(f"attached: {choice}", file=out)
            return OK
        finally:
            proj.close()
    except KeyboardInterrupt:
        return OK
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else USAGE
    except ShitError as exc:
        print(f"shit: {exc.message}", file=err)
        return exc.code
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("shit: internal error", file=err)
        return INTERNAL
