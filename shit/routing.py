"""Resolve operator-configured model routes without provider-specific policy."""

import math

from shit.errors import rejected

TASK_CLASSES = (
    "public-voice",
    "internal-text",
    "implementer-well-specified",
    "implementer-ambiguous",
    "review-non-security",
    "adversarial-security-review",
    "design-and-judgment",
    "lead",
    "cheap-mechanical",
    "local-text",
)

ANY_MODEL = "any-model"
LOCAL_ONLY = "local-only"
SENTINELS = (ANY_MODEL, LOCAL_ONLY)


def _unique(items):
    return list(dict.fromkeys(items))


def _degraded(sentinel, gated):
    """Explicit degraded result: any choice except the gated models, which need approval."""
    return {"models": [sentinel], "ask_first": [], "excluded": sorted(gated)}


def _result(names, gated):
    automatic = [name for name in names if name not in gated]
    suggestions = [
        {"model": name, "reason": gated[name]}
        for name in names
        if name in gated
    ]
    return {"models": automatic, "ask_first": suggestions}


def resolve(settings, task_class, *, current_pace=None, local_only=False):
    """Return automatic model choices and gated ask-first suggestions.

    The configuration parser validates the routing shape. An unconfigured
    known class explicitly degrades to any model. A local-only worker never
    receives a non-local model name.
    """
    if task_class not in TASK_CLASSES:
        raise rejected("routing: unknown task class")
    if current_pace is not None and (
        type(current_pace) not in (int, float)
        or (type(current_pace) is float and not math.isfinite(current_pace))
        or current_pace < 0
    ):
        raise rejected("routing: current pace must be a non-negative number")
    routing = settings.get("routing", {})
    route = routing.get("tasks", {}).get(task_class)
    local_models = routing.get("local_models", [])
    gated = routing.get("gated_models", {})
    if local_only:
        local = _unique(local_models)
        return _result(local, gated) if local else _degraded(LOCAL_ONLY, gated)
    if route is None:
        return _degraded(ANY_MODEL, gated)

    primary = route.get("models", [])
    fallbacks = route.get("fallbacks", [])
    threshold = routing.get("pace_threshold")
    if threshold is not None and current_pace is not None and current_pace > threshold:
        # No pace list means no pace override: keep the primary, so security pinning holds.
        ordered = _unique((route.get("pace_models") or primary) + fallbacks)
    else:
        ordered = _unique(primary + fallbacks)
    return _result(ordered, gated) if ordered else _degraded(ANY_MODEL, gated)
