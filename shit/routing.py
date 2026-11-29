"""Resolve operator-configured model routes without provider-specific policy."""

import math
import unicodedata

from shit.errors import rejected

TASK_CLASSES = (
    "public-voice",
    "internal-text",
    "implementer-well-specified",
    "implementer-ambiguous",
    "review-non-security",
    "security-review",
    "adversarial-security-review",
    "security-findings-report",
    "security-handoff",
    "security-remediation-advice",
    "design-and-judgment",
    "lead",
    "cheap-mechanical",
    "local-text",
)

# The one place that names the classes where the operator-named cyber model may be used: security and
# adversarial review, and the reports, handoffs and remediation advice about that security work. The rule
# follows the purpose of the work, not the verb. Every other class, and any class added later, is refused.
SECURITY_CLASSES = frozenset({
    "security-review",
    "adversarial-security-review",
    "security-findings-report",
    "security-handoff",
    "security-remediation-advice",
})

ANY_MODEL = "any-model"
LOCAL_ONLY = "local-only"
SENTINELS = (ANY_MODEL, LOCAL_ONLY)


def cyber_allowed(task_class):
    """True only for a class listed in SECURITY_CLASSES; anything else, even unknown, is not allowed."""
    return isinstance(task_class, str) and task_class in SECURITY_CLASSES


def _fold(name):
    """Deny-side spelling fold: Unicode compatibility form, case, and everything but letters and digits dropped."""
    text = unicodedata.normalize("NFKC", name).casefold()
    return "".join(c for c in text if c.isalnum())


def same_model(name, other):
    """DENY side only: true when two names are the same model after loose folding (case, padding, punctuation,
    Unicode compatibility forms). Never use this to allow the cyber model; use is_cyber_model."""
    return isinstance(name, str) and isinstance(other, str) and _fold(name) == _fold(other) != ""


def is_cyber_model(name, cyber):
    """ALLOW side: the exact, case-sensitive configured id. Nothing is folded: a spelling that merely folds to the
    cyber model is a different model."""
    return isinstance(name, str) and isinstance(cyber, str) and cyber != "" and name == cyber


def _unique(items):
    return list(dict.fromkeys(items))


def _degraded(sentinel, gated, barred):
    """Explicit degraded result: any choice except the gated and barred models."""
    return {"models": [sentinel], "ask_first": [], "excluded": sorted(set(gated) | set(barred))}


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
    cyber = routing.get("cyber_model")
    # Second wall behind the config check: outside the security classes the cyber model is dropped from
    # every list (any case, any padding) and reported as excluded, so no mode falls through to it.
    barred = [cyber] if cyber is not None and not cyber_allowed(task_class) else []
    # A security class with a configured cyber model may be served by that exact id and nothing else, so what is
    # returned is the effective model, not whatever the row happens to list.
    pinned = cyber is not None and cyber_allowed(task_class)

    def allowed(names):
        if pinned:
            return [name for name in names if is_cyber_model(name, cyber)]
        return [name for name in names if not any(same_model(name, b) for b in barred)]

    if local_only:
        local = _unique(allowed(local_models))
        return _result(local, gated) if local else _degraded(LOCAL_ONLY, gated, barred)
    if route is None:
        return _degraded(ANY_MODEL, gated, barred)

    primary = allowed(route.get("models", []))
    fallbacks = allowed(route.get("fallbacks", []))
    threshold = routing.get("pace_threshold")
    if threshold is not None and current_pace is not None and current_pace > threshold:
        # No pace list means no pace override: keep the primary, so security pinning holds.
        ordered = _unique((allowed(route.get("pace_models") or []) or primary) + fallbacks)
    else:
        ordered = _unique(primary + fallbacks)
    return _result(ordered, gated) if ordered else _degraded(ANY_MODEL, gated, barred)
