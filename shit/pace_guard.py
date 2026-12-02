"""Optional, fail-open dispatch pace advice; no brief text is retained."""

import json
import math
import os
import selectors
import shlex
import subprocess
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


def log_decision(proj, path, mode, task_class, warned):
    row = {
        "timestamp": datetime.now(UTC).isoformat(),
        "mode": mode,
        "class": task_class,
        "warned": warned,
    }
    proj.append(
        path[len(".shit/") :], (json.dumps(row, ensure_ascii=True) + "\n").encode()
    )


def read_pace(proj, cfg):
    if "pace_file" in cfg:
        data = proj.read(cfg["pace_file"][len(".shit/") :], 128)
    elif "pace_command" in cfg:
        proc = subprocess.Popen(
            shlex.split(cfg["pace_command"]),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin"},
        )
        try:
            data = b""
            deadline = time.monotonic() + 5
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while len(data) <= 128:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        return None
                    chunk = os.read(proc.stdout.fileno(), 129 - len(data))
                    if not chunk:
                        break
                    data += chunk
            if len(data) > 128 or proc.wait(
                timeout=max(0.001, deadline - time.monotonic())
            ):
                return None
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
    else:
        return None
    number = float(data.decode("ascii").strip())
    return number if math.isfinite(number) and number >= 0 else None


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
            log_decision(proj, cfg["log_path"], mode, task_class, warned)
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
