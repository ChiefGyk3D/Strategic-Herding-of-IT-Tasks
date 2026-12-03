"""Read a configured local weekly usage snapshot or session event directory."""

import json
import math
import os
import time
from datetime import datetime

from . import _cli, config, idle, project
from ._text import read_bounded
from .errors import INPUT_LIMIT, PRECONDITION_MISSING, ContractError, ShitError

MAX_BYTES = 1048576
MAX_ROWS = 10000
MAX_FILES = 100
WEEK = 604800


def _number(value):
    return float(value) if type(value) in (int, float) and math.isfinite(value) else None


def _timestamp(value):
    number = _number(value)
    if number is not None:
        return number
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.timestamp() if parsed.tzinfo else None
        except (ValueError, OverflowError, OSError):
            pass
    return None


def _rows(path):
    """Return bounded rows, rejecting incomplete or ambiguous inputs."""
    if os.path.isdir(path) and not os.path.islink(path):
        paths = []
        entries = 0
        def walk_error(_error):
            raise ValueError("unreadable")

        for root, dirs, files in os.walk(path, followlinks=False, onerror=walk_error):
            if any(os.path.islink(os.path.join(root, name)) for name in dirs):
                raise ValueError("unreadable")
            for name in files:
                if name.endswith(".jsonl"):
                    paths.append(os.path.join(root, name))
                    if len(paths) > MAX_FILES:
                        raise ValueError("too-large")
            entries += len(dirs) + len(files)
            if entries > MAX_ROWS:
                raise ValueError("too-large")
        paths.sort()
    else:
        paths = [path]
    rows, total = [], 0
    for name in paths:
        try:
            data = read_bounded(name, MAX_BYTES - total, base="/")
        except ContractError as exc:
            reason = "missing" if exc.code == PRECONDITION_MISSING else "too-large" if exc.code == INPUT_LIMIT else "unreadable"
            raise ValueError(reason) from None
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("too-large")
        try:
            if name.endswith(".jsonl"):
                parts = data.splitlines()
                if len(rows) + len(parts) > MAX_ROWS:
                    raise ValueError("too-large")
                rows.extend(idle._load_json(part) for part in parts if part.strip())
            else:
                doc = idle._load_json(data)
                if not isinstance(doc, dict) or not isinstance(doc.get("windows"), list):
                    raise ValueError("malformed")
                if len(doc["windows"]) > MAX_ROWS:
                    raise ValueError("too-large")
                rows.extend((row, doc.get("captured_at")) for row in doc["windows"])
        except (UnicodeError, RecursionError, TypeError, ValueError, ShitError) as exc:
            if str(exc) == "too-large":
                raise
            raise ValueError("malformed") from None
    return rows


def read(path, max_age_seconds=1800, now=None):
    """Return a decision; no input content or path is included in the result."""
    def unknown(reason):
        return {"mode": "unknown", "reason": reason, "used_percent": None, "elapsed_percent": None, "pace": None}

    if not path:
        return unknown("off")
    try:
        rows = _rows(os.path.abspath(path))
    except ValueError as exc:
        return unknown(str(exc) if str(exc) in ("missing", "unreadable", "too-large", "malformed") else "malformed")
    except (OSError, RecursionError):
        return unknown("unreadable")
    except Exception as exc:
        # The shared strict JSON parser reports malformed input with a contract error.
        return unknown("malformed" if isinstance(exc, ContractError) else "unreadable")
    candidates = []
    for entry in rows:
        if isinstance(entry, tuple):
            row, capture = entry
            if not isinstance(row, dict) or row.get("label") not in ("weekly", "wk"):
                continue
            capture = row.get("captured_at", capture)
        else:
            if not isinstance(entry, dict):
                continue
            payload = entry.get("payload")
            if not isinstance(payload, dict) or payload.get("type") != "token_count":
                continue
            limits = payload.get("rate_limits")
            if not isinstance(limits, dict) or "secondary" not in limits:
                continue
            row, capture = limits["secondary"], entry.get("timestamp")
        if not isinstance(row, dict):
            return unknown("malformed")
        used, reset, captured = _number(row.get("used_percent")), _timestamp(row.get("resets_at")), _timestamp(capture)
        if used is None or reset is None or captured is None or not 0 <= used <= 100:
            return unknown("malformed")
        candidates.append((captured, used, reset))
    if not candidates:
        return unknown("no-weekly-row")
    captured, used, reset = max(candidates)
    now = time.time() if now is None else now
    if captured > now or reset <= now or reset - now > WEEK:
        return unknown("malformed")
    if now - captured > max_age_seconds:
        return unknown("stale")
    elapsed = 100 * (now - (reset - WEEK)) / WEEK
    if elapsed <= 0:
        return unknown("zero-elapsed")
    pace = used / elapsed
    mode = "lockdown" if used >= 100 else "hard" if pace >= 1.3 or used >= 85 else "lean" if pace >= 1 else "shift" if pace >= .9 else "normal"
    if elapsed < 5 and used < 15 and mode in ("lean", "hard"):
        mode = "shift"
    return {"mode": mode, "reason": "ok", "used_percent": used, "elapsed_percent": elapsed, "pace": pace}


def _run(_args):
    root, identity = project.discover_root_identity(".")
    proj = project.Project.open(root, identity)
    try:
        settings = config.read_in(proj) or {"quota": config.DEFAULTS["quota"]}
    finally:
        proj.close()
    cfg = settings["quota"]
    path = cfg.get("path")
    if path and not os.path.isabs(path):
        path = os.path.join(root, path)
    return 0, [json.dumps(read(path, cfg["max_age_seconds"]))]


def _parser():
    parser = _cli.SafeParser(prog="shit quota", description="Read the configured weekly quota meter.")
    parser.set_defaults(func=_run)
    return parser


def main(argv=None):
    return _cli.run(_parser, argv)
