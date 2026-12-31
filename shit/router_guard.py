"""Admission for bounded dispatch events and standalone launchers."""

import ast
import os
import re
from contextlib import ExitStack, contextmanager

from . import frameworks, pool_guard, router, router_activity, routing

_HOST_SIGNALS = frozenset({"labels", "file_count", "diff_lines", "target_paths"})
_BRIEFS = ("brief", "Brief", "prompt", "Prompt")
_AGENTS = ("subagent_type", "subagentType", "agent", "agent_type", "agentType")
_CLASSES = ("task_class", "taskClass", "class")
_ROLES = ("role", "Role")
_DESCRIPTIONS = ("description", "Description")
_TASK_FIELDS = {*_BRIEFS, *_AGENTS, *_CLASSES, *_ROLES, *_DESCRIPTIONS}
_SECURITY_CUE = re.compile(
    r"security|adversarial|(?:\b|_)pen(?:etration)?[\s_-]*test|audit|vulnerab|"
    r"threat[\s_-]*model|daybreak|cyber",
    re.IGNORECASE,
)
_ORDINARY_MARKER = re.compile(
    r"^[ \t]*(?i:class|task_class)[ \t]*:[ \t]*review-non-security[ \t]*\r?$",
    re.MULTILINE,
)


def _field(data, *keys, default=None):
    present = [data[key] for key in keys if key in data]
    if len(present) > 1 or (present and present[0] is None):
        raise ValueError("ambiguous dispatch field")
    return present[0] if present else default


def workflow_children(data):
    """Count only literal, single-launch calls. No aliases, expansion or control flow."""
    tree = pool_guard.workflow_tree(data)
    callees = {node.func for node in ast.walk(tree) if isinstance(node, ast.Call)}
    children = []
    for index, node in enumerate(ast.walk(tree)):
        if index >= pool_guard.MAX_SCRIPT_NODES:
            raise ValueError("workflow too large")
        if isinstance(node, ast.Name) and node not in callees:
            raise ValueError("unbound workflow name")
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name):
                raise pool_guard.EventError("dynamic call")
            if node.func.id in ("parallel", "pipeline", "phase"):
                if node.keywords:
                    raise ValueError("dynamic orchestration")
                continue
            if node.func.id not in ("agent", "invoke_subagent", "swarm") or node.args:
                raise ValueError("unsupported launch")
            child = {}
            for item in node.keywords:
                if (
                    not item.arg
                    or item.arg in child
                    or not isinstance(item.value, ast.Constant)
                ):
                    raise ValueError("dynamic child argument")
                child[item.arg] = item.value.value
            if node.func.id == "swarm" and child.pop("action", None) != "add":
                raise ValueError("unsupported swarm action")
            children.append(child)
        elif not isinstance(
            node,
            (
                ast.Module,
                ast.Expr,
                ast.Name,
                ast.Load,
                ast.keyword,
                ast.Constant,
                ast.List,
                ast.Tuple,
                ast.Await,
            ),
        ):
            raise pool_guard.EventError("unbounded workflow")
    if not children:
        raise ValueError("no bounded launches")
    return children


def _class(cfg, data, verified):
    brief = _field(data, *_BRIEFS, default="")
    agent = _field(data, *_AGENTS)
    declared = _field(data, *_CLASSES)
    role = _field(data, *_ROLES, default="")
    description = _field(data, *_DESCRIPTIONS, default="")
    if not all(isinstance(value, str) for value in (brief, role, description)):
        raise ValueError("invalid dispatch text")
    if declared is not None:
        if (
            not isinstance(declared, str)
            or len(declared.splitlines()) != 1
            or (verified is not None and declared != verified)
        ):
            raise ValueError("invalid class")
        brief = f"class: {declared}\n{brief}"
    task_class = router.attest(cfg, verified, brief, agent)
    # A class marker can name the built-in ordinary review class.
    cues = [_ORDINARY_MARKER.sub("", brief), description]
    cues.extend(
        text for text in (agent, role) if text and text != "review-non-security"
    )
    if any(_SECURITY_CUE.search(text) for text in cues):
        return "security"
    return task_class


def _check_cyber_effort(cfg, data):
    cyber = cfg["tiers"]["CYBER_SECURITY"]
    if cyber["effort"] != "high" or (
        _field(data, "model", "Model") == cyber["model"]
        and data.get("effort", "high") != "high"
    ):
        raise ValueError("below cyber effort floor")


def _target(
    cfg, data, env_class, trusted_evidence=None, *, switching=False, lead=False
):
    _check_cyber_effort(cfg, data)
    if trusted_evidence is None:
        trusted_evidence = {}
    if not isinstance(trusted_evidence, dict) or trusted_evidence.keys() - {
        *_HOST_SIGNALS,
        "task_class",
        "round_number",
        "escalation_proof",
    }:
        raise ValueError("invalid host evidence")
    verified = _field(trusted_evidence, "task_class", default=env_class)
    if env_class is not None and verified != env_class:
        raise ValueError("conflicting host classes")
    task_class = _class(cfg, data, verified)
    model = _field(data, "model", "Model")
    floor = None
    if verified is not None:
        floor = router.route(verified, config=cfg)["deterministic_tier"]
    if (
        lead
        and floor != "CYBER_SECURITY"
        and routing.same_model(model, cfg["tiers"]["CYBER_SECURITY"]["model"])
    ):
        raise ValueError("cyber switch requires a verified security class")
    if lead and verified is None and _TASK_FIELDS.isdisjoint(data):
        return None
    matches = {key for key, row in cfg["tiers"].items() if row["model"] == model}
    pools = {cfg["tiers"][key]["pool"] for key in matches}
    if len(pools) != 1 or ("CYBER_SECURITY" in matches and len(matches) > 1):
        raise ValueError("unknown or ambiguous model")
    pool = pools.pop()
    if _field(data, "pool", default=pool) != pool or "extra_models" in data:
        raise ValueError("ambiguous pool")
    if floor is not None and max(map(router.TIERS.index, matches)) < router.TIERS.index(
        floor
    ):
        raise ValueError("below verified class floor")
    paths = trusted_evidence.get("target_paths", ())
    recommendation = router.route(
        task_class,
        effort=data.get("effort"),
        target_paths=paths,
        file_count=trusted_evidence.get("file_count", 0),
        diff_lines=trusted_evidence.get("diff_lines", 0),
        labels=trusted_evidence.get("labels", ()),
        round_number=trusted_evidence.get("round_number", 1),
        escalation_proof=trusted_evidence.get("escalation_proof"),
        config=cfg,
    )
    tier = recommendation["deterministic_tier"]
    # A worker switch can retain an existing cyber binding without restating its class.
    cyber_model = "CYBER_SECURITY" in matches
    if not (switching and cyber_model) and (tier == "CYBER_SECURITY") != cyber_model:
        raise ValueError("wrong security tier")
    if (
        paths
        and frameworks.required_frameworks(paths) != ("CIA",)
        and (matches <= {"T0_MECHANICAL", "T1_SMALL"} or data.get("effort") == "low")
    ):
        raise ValueError("below path floor")
    if (
        tier == "CYBER_SECURITY"
        and data.get("effort", recommendation["effort"]) != recommendation["effort"]
    ):
        raise ValueError("below cyber effort floor")
    return pool


def _summaries(slots):
    return [{"pool": slot["pool"]} for slot in slots]


def _release(cfg, slot):
    router_activity.apply(
        cfg,
        "stop",
        session=slot["session"],
        worker=slot["worker"],
        reservation=slot["id"],
    )


def admit(
    cfg,
    event,
    *,
    used_pct=None,
    pace=None,
    approved_by_user=False,
    on_reserve=None,
    host_stop_event=None,
    trusted_evidence=None,
):
    """Only the host supplies approval, routing evidence and release bindings.

    Read labels, change size and target paths only from trusted_evidence.
    Deliver each new handle to the host callback in slot order. Return pool names only.
    """
    cfg = router.validate_router(cfg)
    if not isinstance(event, dict):
        raise pool_guard.EventError("invalid event")
    if event.get("hook_event_name") in ("Stop", "SubagentStop"):
        if not isinstance(host_stop_event, dict):
            raise ValueError("missing host stop event")
        slots = router_activity.apply(
            cfg,
            "stop",
            session=host_stop_event.get("session_id"),
            worker=host_stop_event.get("worker"),
            reservation=host_stop_event.get("reservation"),
        )
        return _summaries(slots)
    session = _field(event, "session_id", "session", "sessionId")
    tool = _field(event, "tool_name", "toolName", "tool")
    if not isinstance(tool, str) or not tool:
        raise ValueError("missing tool")
    data = _field(
        event, "tool_input", "toolInput", "input", "arguments", "args", default={}
    )
    if not isinstance(data, dict):
        raise pool_guard.EventError("invalid tool input")
    env_class = os.environ.get("SHIT_TASK_CLASS")
    if tool in (
        "switch_model",
        "set_model",
        "SwitchModel",
        "SetModel",
        "switch_lead_model",
    ):
        if approved_by_user is not True:
            raise ValueError("lead switch needs approval")
        _target(cfg, data, env_class, trusted_evidence, lead=True)
        return []
    if tool not in pool_guard.AGENT_TOOLS | pool_guard.ORCHESTRATION_TOOLS:
        return []
    action = data.get("action") if tool == "swarm" else None
    if tool == "swarm" and action in ("status", "models", "title", "kill"):
        return []
    if tool == "swarm" and action not in ("model", "add"):
        raise ValueError("unknown swarm operation")
    switching = tool == "SwarmModel" or action == "model"
    worker = _field(data, "worker", "name", "target", "Name", "Worker")
    if switching and (
        worker is None
        or (isinstance(worker, str) and worker.casefold() in ("lead", "coordinator"))
    ):
        if approved_by_user is not True:
            raise ValueError("lead switch needs approval")
        _target(cfg, data, env_class, trusted_evidence, lead=True)
        return []
    if tool == "run_workflow":
        if data.keys() - _HOST_SIGNALS != {"Script"}:
            raise ValueError("ambiguous workflow")
        children = workflow_children(data)
        if any(
            set(child)
            - {
                "model",
                "Model",
                "prompt",
                "brief",
                "agent_type",
                "subagent_type",
                "task_class",
                "effort",
            }
            for child in children
        ):
            raise ValueError("unsupported workflow options")
        pools = {_target(cfg, child, env_class, trusted_evidence) for child in children}
        if len(pools) != 1:
            raise ValueError("split mixed pools into separate workflows")
        pool, count = pools.pop(), len(children)
    else:
        pool = _target(cfg, data, env_class, trusted_evidence, switching=switching)
        count = _field(data, "count", "Count", "num_workers", "workers", default=1)
        if tool == "swarm" and set(data) - {
            "action",
            "name",
            "Name",
            "worker",
            "Worker",
            "target",
            "count",
            "Count",
            "num_workers",
            "workers",
            "model",
            "Model",
            "pool",
            "agent_type",
            "subagent_type",
            "task_class",
            "brief",
            "prompt",
            "effort",
            *_HOST_SIGNALS,
            "round_number",
            "escalation_proof",
        }:
            raise ValueError("unsupported swarm options")
        if tool == "swarm" and not switching and count != 1 and not worker:
            raise ValueError("multiworker swarm needs a group")
    if not switching and not callable(on_reserve):
        raise ValueError("host must retain reservation bindings")
    slots = router_activity.apply(
        cfg,
        "switch" if switching else "reserve",
        session=session,
        pool=pool,
        worker=worker,
        count=count,
        used_pct=used_pct,
        pace=pace,
        cyber_pool=cfg["tiers"]["CYBER_SECURITY"]["pool"],
    )
    if not switching:
        with ExitStack() as rollback:
            for slot in slots:
                rollback.callback(_release, cfg, slot)
            for slot in slots:
                on_reserve(slot["id"])
            rollback.pop_all()
    return _summaries(slots)


@contextmanager
def launch(
    cfg, *, session, worker, model, used_pct, pace, trusted_evidence=None, **task
):
    """Hold one launcher slot through success or failure, including interrupted work.

    Only the host may supply trusted_evidence for labels, change size, paths and escalation.
    """
    cfg = router.validate_router(cfg)
    data = dict(task, model=model)
    pool = _target(cfg, data, os.environ.get("SHIT_TASK_CLASS"), trusted_evidence)
    [slot] = router_activity.apply(
        cfg,
        "reserve",
        session=session,
        worker=worker,
        pool=pool,
        used_pct=used_pct,
        pace=pace,
    )
    try:
        yield {"pool": slot["pool"]}
    finally:
        _release(cfg, slot)
