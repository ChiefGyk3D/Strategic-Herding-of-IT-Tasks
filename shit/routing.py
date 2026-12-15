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
    "web-read",
    "live-host",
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


def _resolve_security(route, cyber, task_class, local_only):
    """A security class is served by the exact configured cyber model and nothing else. When that is not
    available (no cyber model, no route, a local-only worker, or the exact id absent from the effective list) the
    answer is a refusal, never a degraded sentinel and never another model."""
    if not isinstance(cyber, str) or not cyber or local_only or route is None:
        raise rejected(f"routing: {task_class}: security work needs the exact cyber model and no degraded mode")
    # Every list the resolver could draw from, whatever the pace, so load and resolve judge the same rows.
    names = [n for key in ("models", "fallbacks", "pace_models") for n in route.get(key) or []]
    if not names or not all(is_cyber_model(n, cyber) for n in names):
        raise rejected(f"routing: {task_class}: the effective route is not the exact cyber model")
    return {"models": [cyber], "ask_first": []}


def _check_live_host(routing, route, role):
    """The live-host class (network, live host or real install work) goes only to a worker with network access.
    Every list the resolver could draw from, whatever the pace, is judged: a model the operator marked no-network
    is refused, never silently skipped, and no degraded sentinel is ever returned. Returns the names a local-only
    worker may receive: the route's own local models that are not marked no-network."""
    roles = routing.get("live_host_roles", [])
    if not roles or role not in roles:
        raise rejected("routing: live-host: allowed roles: " + (", ".join(roles) or "none"))
    if route is None:
        raise rejected("routing: live-host: needs a configured route; no degraded mode")
    blocked = routing.get("no_network_models", [])
    rows = [n for key in ("models", "fallbacks", "pace_models") for n in route.get(key) or []]
    if not rows:
        raise rejected("routing: live-host: the route is empty; no degraded mode")
    if any(n in blocked for n in rows):
        raise rejected("routing: live-host: the route lists a no-network model")
    return [n for n in routing.get("local_models", []) if n in rows]


def select_model(settings, task_class, model=None, *, current_pace=None, role=None):
    """The single launch-boundary check: run the resolver and return the model a launch may use, or None for
    'caller's choice'. A model the caller names must be the resolver's result; for a non-security class the
    sentinel result allows any named model except one that folds to the cyber model, and with a cyber model
    configured a named model is required (never the tool's default). Raises on any mismatch."""
    result = resolve(settings, task_class, current_pace=current_pace, role=role)
    chosen = result["models"]
    if not chosen:
        raise rejected(f"routing: {task_class}: no automatic model is available")
    if chosen == [ANY_MODEL]:
        cyber = settings.get("routing", {}).get("cyber_model")
        if cyber is None:
            return model
        # With a cyber model configured the tool's own default could be that model, so the caller must name one.
        if model is None or same_model(model, cyber):
            raise rejected(f"routing: {task_class}: name a model; the provider default is not allowed here")
        return model
    if model is None:
        return chosen[0]
    if model not in chosen:
        raise rejected(f"routing: {task_class}: the requested model is not the routed model")
    return model


def resolve(settings, task_class, *, current_pace=None, local_only=False, role=None):
    """Return the routed choices; the live-host class additionally refuses when no automatic choice remains."""
    result = _resolve(settings, task_class, current_pace=current_pace, local_only=local_only, role=role)
    if task_class == "live-host" and not result["models"]:
        raise rejected("routing: live-host: no automatic network-capable model remains (ask-first models only)")
    return result


def _resolve(settings, task_class, *, current_pace=None, local_only=False, role=None):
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
    if task_class == "web-read":
        roles = routing.get("web_read_roles", [])
        if role not in roles or not roles:
            raise rejected("routing: web-read: allowed roles: " + (", ".join(roles) or "none"))
    route = routing.get("tasks", {}).get(task_class)
    local_models = routing.get("local_models", [])
    if task_class == "live-host":
        local_models = _check_live_host(routing, route, role)
        if local_only and not [n for n in local_models if not same_model(n, routing.get("cyber_model") or "")]:
            raise rejected("routing: live-host: a local-only worker has no network-capable route")
    gated = routing.get("gated_models", {})
    cyber = routing.get("cyber_model")
    if cyber_allowed(task_class):
        return _resolve_security(route, cyber, task_class, local_only)
    # Second wall behind the config check: outside the security classes the cyber model is dropped from
    # every list (any case, any padding) and reported as excluded, so no mode falls through to it.
    barred = [cyber] if cyber is not None else []

    def allowed(names):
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
