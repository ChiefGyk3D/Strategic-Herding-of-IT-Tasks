"""The idle policy: report unstarted independent work while worker capacity is free (issue 104; docs/idle-policy.md).

Two commands, both stdlib only and both reading the store the rest of the project uses:

    ready [--json]                         print the ready task ids, sorted, one per line
    idle check [--hook] [--owner-answered] apply the idle rule once, at one event, and print at most one line

`ready` is the single ready-work view. The source is configuration (`[idle] source`): `queue` reads the database queue
(a ready task has every dependency met and no lease; a worker is a live, unexpired lease), `file` reads a small JSON file
under `.shit/` that any tracker script can write (`{"ready": ["task-1"], "workers": 2}`).

`idle check` is event driven: something calls it once (a hook at the end of a turn, or a person). Nothing here polls,
sleeps or starts a thread. Idle means fewer workers than `capacity` and at least one ready task. The modes are `off`,
`warn` (the default) and `block`. A block is suppressed, and becomes a warning, when the ready state is the same as at
the preceding block, the previous block is newer than `min_gap_seconds`, `max_blocks_per_hour` was reached, or the
caller did not pass `--owner-answered` (the caller is the only one that can know the owner's last message has been
answered). Any failure fails open: the stop is allowed and one fixed notice is printed at most once an hour.

Output carries counts and the operator's own wording, never any record text. The only file written
is `.shit/idle-state.json` (a hash, times and counts), with the project's confined private writer.
"""

import hashlib
import json
import math
import time
from collections import namedtuple
from datetime import UTC, datetime

from . import _cli, config, dispatch, records, store, store_queue, store_tasks
from . import project as project_mod
from .errors import INPUT_LIMIT, OK, PRECONDITION, REJECTED, ContractError, ShitError

_STATE = "idle-state.json"
_SHIT = ".shit/"
_MAX_FILE = 65536
_MAX_READY = 1000
_HOUR = 3600
_LIVE = ("dispatched", "running")
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
NOTICE = "idle: DEGRADED (the idle rule was not checked)"

Outcome = namedtuple("Outcome", "decision text idle state workers")

_clock = time.time  # test seam: the one place the wall clock is read


# -- the policy (pure) -------------------------------------------------------------------------------------------


def state_hash(ids, workers):
    body = json.dumps({"ids": sorted(ids), "workers": workers}, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def evaluate(cfg, ids, workers, state, now, owner_answered):
    """Apply the idle rule to one reading. Returns Outcome(decision, text, idle, state); `state` is the new state."""
    ready = len(ids)
    idle = cfg["mode"] != "off" and ready > 0 and workers < cfg["capacity"]
    if not idle:
        return Outcome("ok", "", False, state, workers)
    text = f"idle: {ready} ready, {workers} of {cfg['capacity']} workers running; {cfg['message']}"
    if cfg["mode"] != "block" or not owner_answered:
        return Outcome("warn", text, True, state, workers)
    digest = state_hash(ids, workers)
    recent = [t for t in state.get("blocks", []) if _number(t) and now - t < _HOUR]
    last = state.get("last_block")
    same = state.get("hash") == digest
    gap = _number(last) and now - last < cfg["min_gap_seconds"]
    capped = len(recent) >= cfg["max_blocks_per_hour"]
    if same or gap or capped:
        return Outcome("warn", text, True, state, workers)
    fresh = {"hash": digest, "last_block": now, "blocks": [*recent, now]}
    if _number(state.get("degraded_at")):
        fresh["degraded_at"] = state["degraded_at"]
    return Outcome("block", text, True, fresh, workers)


# -- the sources -------------------------------------------------------------------------------------------------


def read_queue(project, now, busy_timeout_ms=None):
    """(sorted ready task ids, live worker count) from the queue, read only. No store file means nothing ready."""
    if not project.exists(store.DB_NAME):
        return [], 0
    stamp = datetime.fromtimestamp(now, UTC).strftime(_STAMP)
    conn = store_tasks._connect(project, False, busy_timeout_ms)
    try:
        with store.read_snapshot(conn):
            snapshot = store.queue_snapshot(conn, store_queue._meter(project, conn))
    finally:
        conn.close()
    ids = sorted(task for task, item in snapshot.items() if item["state"] == "ready")
    workers = sum(
        1
        for item in snapshot.values()
        if item["lease"] is not None
        and item["stored_state"] in _LIVE
        and item["lease"]["expires_at"] > stamp
    )
    return ids, workers


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _load_json(data):
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_refuse,
        )
    except (ValueError, RecursionError):
        raise ShitError(REJECTED) from None


def _refuse(_name):
    raise ValueError("not a JSON number")


def read_file(project, rel):
    """(sorted ready ids, workers) from `{"ready": [slug, ...], "workers": n}` under .shit/. Anything else is refused."""
    data = project.read(rel[len(_SHIT) :], _MAX_FILE)
    body = _load_json(data)
    if not isinstance(body, dict) or set(body) != {"ready", "workers"}:
        raise ShitError(REJECTED)
    ids, workers = body["ready"], body["workers"]
    if not isinstance(ids, list) or len(ids) > _MAX_READY:
        raise ShitError(INPUT_LIMIT if isinstance(ids, list) else REJECTED)
    if type(workers) is not int or not 0 <= workers <= _MAX_READY:
        raise ShitError(REJECTED)
    if any(not isinstance(i, str) or not records.SLUG.fullmatch(i) for i in ids) or len(
        set(ids)
    ) != len(ids):
        raise ShitError(REJECTED)
    return sorted(ids), workers


def read_source(project, settings, now):
    idle = settings["idle"]
    if idle["source"] == "file":
        return read_file(project, idle["ready_file"])
    return read_queue(project, now, settings["store"]["busy_timeout_ms"])


# -- configuration and the small state file ----------------------------------------------------------------------


def load_settings(project):
    """Validated configuration, or the defaults when the project has no config.toml. Refusals are exit code 3 or 7."""
    try:
        found = config.read_in(project)
    except ContractError as exc:
        raise ShitError(exc.code) from None
    if found is None:
        return {
            "idle": dict(config.DEFAULTS["idle"]),
            "store": dict(config.DEFAULTS["store"]),
        }
    return found


def load_state(project):
    if not project.exists(_STATE):
        return {}
    state = _load_json(project.read(_STATE, _MAX_FILE))
    blocks = state.get("blocks", []) if isinstance(state, dict) else None
    if (
        not isinstance(state, dict)
        or not set(state) <= {"hash", "last_block", "blocks", "degraded_at"}
        or not isinstance(state.get("hash", ""), str)
        or not isinstance(blocks, list)
        or len(blocks) > _MAX_READY
        or not all(_number(t) for t in blocks)
        or not all(
            _number(state[k]) for k in ("last_block", "degraded_at") if k in state
        )
    ):
        raise ShitError(REJECTED)
    return state


def save_state(project, state):
    project.write_atomic(
        _STATE, json.dumps(state, sort_keys=True).encode("ascii"), _MAX_FILE
    )


def check(project, settings, owner_answered, now):
    """Read the source, apply the rule, remember a block. Block mode reads and writes the state under the lock."""
    cfg = settings["idle"]
    ids, workers = read_source(project, settings, now)
    if cfg["mode"] != "block":
        return evaluate(cfg, ids, workers, {}, now, owner_answered)
    with project.locked():
        state = load_state(project)
        outcome = evaluate(cfg, ids, workers, state, now, owner_answered)
        if outcome.state != state:
            save_state(project, outcome.state)
    return outcome


def degraded(project, now):
    """The fixed notice, or "" when one was already given in the last hour. A bad state file is replaced."""
    if project is None:
        return NOTICE
    try:
        with project.locked():
            try:
                state = load_state(project)
            except ShitError:
                state = {}
            if _number(state.get("degraded_at")) and now - state["degraded_at"] < _HOUR:
                return ""
            save_state(project, {**state, "degraded_at": now})
    except (ShitError, OSError):
        pass
    return NOTICE


# -- command line ------------------------------------------------------------------------------------------------


def _open(ns):
    root, identity = project_mod.discover_root_identity(ns.cwd)
    return project_mod.Project.open(root, identity)


def _ready(ns):
    project = _open(ns)
    try:
        settings = load_settings(project)
        ids, workers = read_source(project, settings, _clock())
    finally:
        project.close()
    if ns.json:
        body = {
            "ready": ids,
            "workers": workers,
            "state_hash": state_hash(ids, workers),
        }
        return OK, [json.dumps(body, sort_keys=True, ensure_ascii=True)]
    return OK, ids


def _idle_check(ns):
    now = _clock()
    project = None
    dispatch_line = None
    try:
        project = _open(ns)
        settings = load_settings(project)
        outcome = check(project, settings, ns.owner_answered, now)
        decision, text = outcome.decision, outcome.text
        if settings["idle"]["dispatch"] and settings["idle"]["source"] == "file":
            dispatch_line = "not run (reason source-file)"
        elif settings["idle"]["dispatch"] and outcome.idle and outcome.workers == 0:
            try:
                result = dispatch.run_configured_pass(project, trigger="idle")
                dispatch_line = dispatch.format_summary(result)
            except ContractError:
                dispatch_line = "not run (reason config-invalid)"
            except ShitError as exc:
                reason = (
                    "exporter-unavailable"
                    if exc.code == PRECONDITION
                    else "queue-error"
                )
                dispatch_line = f"not run (reason {reason})"
            except Exception:  # noqa: BLE001 - the idle verdict survives dispatch failure
                dispatch_line = "not run (reason internal)"
    except (
        ShitError,
        ContractError,
        ValueError,
        OSError,
        LookupError,
        TypeError,
        RecursionError,
        MemoryError,
    ):
        decision, text = "degraded", degraded(project, now)
    finally:
        if project is not None:
            project.close()
    lines = []
    if text:
        if ns.hook:
            body = (
                {"decision": "block", "reason": text}
                if decision == "block"
                else {"systemMessage": text}
            )
            text = json.dumps(body, sort_keys=True, ensure_ascii=True)
        lines.append(text)
    if dispatch_line is not None:
        lines.append("dispatch (idle): " + dispatch_line)
    return OK, lines


def register(subparsers):
    """Add `ready` and `idle` to an argparse subparsers object; each sets `func`."""
    ready = subparsers.add_parser(
        "ready", help="print the ready task ids from the configured source"
    )
    ready.add_argument(
        "--json",
        action="store_true",
        help="print ids, worker count and state hash as one JSON object",
    )
    ready.set_defaults(func=_ready)
    parser = subparsers.add_parser(
        "idle",
        help="the idle policy: warn or block while workers are free and work is ready",
    )
    sub = parser.add_subparsers(
        dest="action", required=True, parser_class=_cli.SafeParser
    )
    one = sub.add_parser(
        "check",
        help="apply the idle rule once; always exits 0 unless the arguments are wrong",
    )
    one.add_argument(
        "--hook",
        action="store_true",
        help="print one JSON object for a tool that reads hook output",
    )
    one.add_argument(
        "--owner-answered",
        action="store_true",
        help="the caller asserts the owner's last message has been answered (needed to block)",
    )
    one.set_defaults(func=_idle_check)
    return parser
