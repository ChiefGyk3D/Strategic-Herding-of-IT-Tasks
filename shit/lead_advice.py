"""Optional local lead suggestion. Never switch a client or block a task."""

import hashlib
from pathlib import Path

from . import router, routing
from .router_activity import locked_file


def _active(event):
    if not isinstance(event, dict):
        return None
    names = []
    if "host" in event:
        names.append(event["host"]["active"]["modelName"])
    if "modelName" in event:
        names.append(event["modelName"])
    if not names or any(name != names[0] for name in names):
        return None
    router._check_id(names[0])
    return names[0]


def _first(path, session, task_class):
    """Remember only hashed session/class pairs. Check and append under one lock."""
    if not isinstance(session, str) or not session.strip() or len(session) > 512:
        return False
    sid = hashlib.sha256(session.encode()).hexdigest().encode()
    key = hashlib.sha256(task_class.encode()).hexdigest().encode()
    state = Path(str(path) + ".advice")
    with locked_file(state, append=True, timeout=0.0) as f:
        f.seek(0)
        data = f.read(1048577)
        if len(data) + 130 > 1048576 or (data and not data.endswith(b"\n")):
            return False
        for line in reversed(data.splitlines()):
            if line.startswith(sid + b" "):
                if line[65:] == key:
                    return False
                break
        f.write(sid + b" " + key + b"\n")
        return True


def advise(config, event, *, session, task_class, pace, tier=None):
    """Recommend the lead target for complex or unspecified tiers below the pace cap."""
    try:
        current = _active(event)
        target = config["lead_model"]
        cap = config["pace_cap"]
        router._check_id(target)
        router._check_class(task_class)
        if (
            not current
            or routing.same_model(current, target)
            or task_class in router._SECURITY
            or tier not in (None, "T3_COMPLEX")
            or type(pace) not in (float, int)
            or type(cap) not in (float, int)
            or not 0 <= pace < cap <= 1_000_000
        ):
            return None
        if _first(config["activity_path"], session, task_class):
            return f"Consider {target} for the lead role at the current weekly pace."
    except (OSError, TypeError, ValueError, KeyError, AttributeError):
        return None
    return None
