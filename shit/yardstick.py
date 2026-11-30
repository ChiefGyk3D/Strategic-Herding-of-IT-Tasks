"""Yardstick report computed from this project's own task log: `python3 -m shit.yardstick [--config FILE]`.

Baseline first. Counts of tasks, events, report outcomes and review verdicts are read from the verified
event log and recorded reports, and are labeled `measured`. "Effort points" are those event counts times
configurable weights (the `[yardstick]` table in config.toml) and are labeled `estimate`. Token numbers
appear only if an adapter supplies them; none does yet, so they print as `not supplied`. The report
holds this project's numbers only and never figures from any other project. Per-task rows are capped at
MAX_ROWS so the output size stays bounded. Output is JSON, ASCII-escaped; failures print one fixed line.
"""

import json
import os
import sys
from collections import Counter

from . import commands, config, store, store_tasks
from .cli_tasks import _Parser
from .errors import (
    FAILED_CLOSED,
    INTERNAL,
    MESSAGES,
    OK,
    PRECONDITION,
    USAGE,
    ContractError,
    ShitError,
)
from .project import Project, discover_root_identity

MAX_ROWS = 100
DEFAULT_WEIGHTS = {name: 1 for name in config.WEIGHT_KEYS}


def _counts(counter):
    return dict(sorted(counter.items()))


def compute(project, weights=None):
    """Return the yardstick report for an open project. Raises ShitError if the store fails verification."""
    weights = dict(DEFAULT_WEIGHTS if weights is None else weights)
    conn = store_tasks._connect(project, False, None)
    try:
        with store.read_snapshot(conn):
            if (store.verify(conn, deep=True) or store.verify_tasks(conn)
                    or store_tasks.verify_bodies(project, conn)):
                raise ShitError(FAILED_CLOSED)
            outcomes, verdicts = Counter(), Counter()
            events = store.list_events(conn)
            for kind, tally, key in (("report", outcomes, "outcome"), ("review", verdicts, "verdict")):
                for event in events:
                    if event["event"] == commands.EVENT[kind]:
                        tally[store_tasks._load(project, conn, kind, event.get("record_id"))[key]] += 1
    finally:
        conn.close()
    by_kind = Counter(e["event"] for e in events)
    state, per_task = {}, {}
    for event in events:
        tid = event["task_id"]
        if event["event"] == "task_created":
            state[tid] = "open"
        elif event["event"] == "state_transition":
            state[tid] = event["to_state"]
        row = per_task.setdefault(tid, Counter())
        row[event["event"]] += 1
    points = sum(weights.get(kind, 0) * n for kind, n in by_kind.items())
    rows = [{"task_id": tid, "state": state.get(tid, "open"), "events": sum(c.values()),
             "points": sum(weights.get(k, 0) * n for k, n in c.items())}
            for tid, c in sorted(per_task.items())]
    return {
        "schema": "yardstick",
        "basis": "this project's own task log",
        "tasks": {"label": "measured", "total": len(state), "by_state": _counts(Counter(state.values()))},
        "events": {"label": "measured", **_counts(by_kind)},
        "reports_by_outcome": {"label": "measured", **_counts(outcomes)},
        "reviews_by_verdict": {"label": "measured", **_counts(verdicts)},
        "effort_points": {"label": "estimate", "value": points, "weights": weights},
        "tokens": {"value": None, "label": "not supplied"},
        "per_task": rows[:MAX_ROWS],
        "per_task_truncated": len(rows) > MAX_ROWS,
    }


def build_parser():
    parser = _Parser(prog="shit-yardstick")
    parser.add_argument("--config")
    return parser


def main(argv=None, *, cwd=None, stdout=None, stderr=None):
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    try:
        ns = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
        root, identity = discover_root_identity(cwd or os.getcwd())
        proj = Project.open(root, identity)
        try:
            weights = None
            if ns.config is not None:  # the file must lie inside the project root, and is read through its handle
                found = config.read_in(proj, ns.config)
                if found is None:
                    raise ShitError(PRECONDITION)
                weights = found["yardstick"]
            result = compute(proj, weights)
        finally:
            proj.close()
        out.write(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False) + "\n")
        return OK
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else USAGE
    except (ShitError, ContractError) as exc:
        code = exc.code if exc.code in MESSAGES else INTERNAL
        err.write(f"shit: {MESSAGES[code]}\n")
        return code
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, MemoryError):
        err.write(f"shit: {MESSAGES[INTERNAL]}\n")
        return INTERNAL


if __name__ == "__main__":
    sys.exit(main())
