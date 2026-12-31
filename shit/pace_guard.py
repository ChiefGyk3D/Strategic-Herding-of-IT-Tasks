"""Optional, fail-open dispatch pace advice; no brief text is retained."""

import json
import math
import sys
import time
from datetime import UTC, datetime

from . import _cli, config, idle, project, routing

MAX_INPUT = 65536
WARNING = "pace guard: consider the secondary model for this task"


def defaults():
    return dict(config.DEFAULTS["pace_guard"])


def decision(cfg, pace, task_class):
    mode = "unknown"
    if type(pace) in (int, float) and math.isfinite(pace) and pace >= 0:
        mode = "normal"
        for name in ("shift", "lean", "hard", "lockdown"):
            if pace >= cfg[name + "_threshold"]:
                mode = name
    allowed = (
        task_class in cfg["shiftable_classes"] and task_class in routing.TASK_CLASSES
    )
    allowed = (
        allowed
        and not routing.cyber_allowed(task_class)
        and task_class != "design-and-judgment"
    )
    return mode, bool(allowed and mode in ("shift", "lean", "hard", "lockdown"))


def log_decision(proj, path, mode, task_class, warned, max_bytes=1048576):
    row = {
        "timestamp": datetime.now(UTC).isoformat(),
        "mode": mode,
        "class": task_class,
        "warned": warned,
    }
    proj.append(
        path[len(".shit/") :],
        (json.dumps(row, ensure_ascii=True) + "\n").encode(),
        limit=max_bytes,
        owner_only=True,
    )


def read_pace(proj, cfg):
    try:
        path = cfg.get("pace_file")
        if not path:
            return None
        body = idle._load_json(proj.read(path[len(".shit/") :], 1024))
        reading = weekly_reading(body, cfg)
        return reading[1] if reading else None
    except Exception:  # noqa: BLE001 - unavailable input means unknown pace
        return None


def weekly_reading(body, cfg):
    """Validate once so the weekly cap and damped pace use the same sample."""
    if not isinstance(body, dict) or set(body) != {
        "used_percent",
        "elapsed_percent",
        "updated_at",
    }:
        return None
    used, elapsed, updated = (
        body[k] for k in ("used_percent", "elapsed_percent", "updated_at")
    )
    if any(
        type(n) not in (int, float) or not math.isfinite(n)
        for n in (used, elapsed, updated)
    ):
        return None
    age = time.time() - updated
    if (
        used < 0
        or used > 100
        or elapsed < 0
        or elapsed > 100
        or age < 0
        or age > cfg["max_age_seconds"]
    ):
        return None
    # Damping: right after a window reset a tiny elapsed_percent inflates
    # used / elapsed, so the elapsed side is floored at a configured minimum.
    effective = max(elapsed, cfg.get("min_elapsed_percent", 0.0))
    if effective <= 0:
        return None
    if used < cfg.get("min_used_percent", 0.0):
        return used, 0.0
    pace = used / effective
    return (used, pace) if math.isfinite(pace) else None


def main(argv=None):
    # The hook must allow on malformed input, missing state, and every operational failure.
    try:
        if argv:
            return 0
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            return 0
        body = idle._load_json(data)
        if not isinstance(body, dict):
            return 0
        task_class = body.get("task_class")
        if not isinstance(task_class, str) or task_class not in routing.TASK_CLASSES:
            task_class = None
        root, identity = project.discover_root_identity(".")
        proj = project.Project.open(root, identity)
        try:
            settings = config.read_in(proj)
            cfg = settings["pace_guard"] if settings else defaults()
            if not cfg["enabled"]:
                return 0
            mode, warned = decision(cfg, read_pace(proj, cfg), task_class)
            try:
                log_decision(
                    proj,
                    cfg["log_path"],
                    mode,
                    task_class,
                    warned,
                    cfg["log_max_bytes"],
                )
            except Exception:  # noqa: BLE001, S110 - logging cannot suppress advice
                pass
        finally:
            proj.close()
        if warned:
            _cli.run(lambda: _parser(), [], out=sys.stdout)
    except Exception:  # noqa: BLE001 - a hook must never deny on an unexpected error
        return 0
    return 0


def _parser():
    parser = _cli.SafeParser()
    parser.set_defaults(func=lambda _: (0, [WARNING]))
    return parser
