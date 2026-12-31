"""Deterministic task classification. No clock, environment, disk or provider access."""

import re

from . import frameworks, routing

TIERS = ("T0_MECHANICAL", "T1_SMALL", "T2_STANDARD", "T3_COMPLEX", "CYBER_SECURITY")
_EFFORTS = ("low", "medium", "high")
_SECURITY = routing.SECURITY_CLASSES | {"security", "adversarial-reviewer", "cyber"}
_MECHANICAL = {"cheap-mechanical", "mechanical", "local-text", "transcriber"}
_STANDARD = {"review-non-security", "reviewer", "public-voice", "live-host"}
_COMPLEX = {"implementer-ambiguous", "design-and-judgment", "lead", "planner", "design"}
_CLASSES = (
    set(routing.TASK_CLASSES)
    | _SECURITY
    | _MECHANICAL
    | _STANDARD
    | _COMPLEX
    | {
        "implementer",
        "worker",
        "researcher",
        "explorer",
        "generalist",
        "default",
    }
)
_DEFAULTS = {
    "scarce_pool": "scarce",
    "weekly_cap_pct": 40,
    "pace_cap": 1,
    "reduce_at_pct": 25,
    "max_concurrent_scarce": 2,
    "lead_model": "complex",
    "activity_path": ".shit/router-activity.jsonl",
    "telemetry_path": ".shit/router-telemetry.jsonl",
    "small_files": 3,
    "small_lines": 100,
    "standard_files": 10,
    "standard_lines": 500,
    "default_class": "implementer",
}
_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}")


def _check_class(value):
    if not isinstance(value, str) or value not in _CLASSES:
        raise ValueError("router: unknown task class")
    return value


def _check_id(value):
    if (
        not isinstance(value, str)
        or not _ID.fullmatch(value)
        or value in routing.SENTINELS
    ):
        raise ValueError("router: invalid pool or model")


def validate_router(raw, *, cyber_model=None):
    """Validate a partial [router] table, returning fresh, complete settings."""
    if not isinstance(raw, dict) or raw.keys() - _DEFAULTS.keys() - {
        "tiers",
        "agent_types",
    }:
        raise ValueError("router: invalid settings")
    cfg = _DEFAULTS | raw
    if _check_class(cfg["default_class"]) in _SECURITY:
        raise ValueError("router: security work must be explicitly attested")
    aliases = raw.get("agent_types", {})
    if not isinstance(aliases, dict) or len(aliases) > 256:
        raise ValueError("router: expected an agent type table")
    for alias, task_class in aliases.items():
        _check_id(alias)
        _check_class(task_class)
        if alias in _CLASSES:
            raise ValueError("router: cannot redefine a built-in class")
    cfg["agent_types"] = aliases.copy()
    _check_id(cfg["scarce_pool"])
    _check_id(cfg["lead_model"])
    for key in ("weekly_cap_pct", "reduce_at_pct", "pace_cap"):
        limit = 100 if key.endswith("_pct") else 1_000_000
        if type(cfg[key]) not in (float, int) or not 0 <= cfg[key] <= limit:
            raise ValueError("router: invalid cap")
    for key in (
        "max_concurrent_scarce",
        "small_files",
        "small_lines",
        "standard_files",
        "standard_lines",
    ):
        if type(cfg[key]) is not int or cfg[key] < 0:
            raise ValueError("router: invalid count")
    if (
        cfg["small_files"] > cfg["standard_files"]
        or cfg["small_lines"] > cfg["standard_lines"]
    ):
        raise ValueError("router: invalid size thresholds")
    for key in ("activity_path", "telemetry_path"):
        path = cfg[key]
        if (
            not isinstance(path, str)
            or not path.isprintable()
            or not path
            or "\\" in path
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            raise ValueError("router: invalid state path")
    paths = [
        cfg["activity_path"],
        cfg["telemetry_path"],
        cfg["activity_path"] + ".advice",
    ]
    paths += [name + ".lock" for name in paths]
    if len(set(paths)) != len(paths) or any(
        name.startswith(parent + "/") for name in paths for parent in paths
    ):
        raise ValueError("router: state paths must differ")

    tiers = raw.get("tiers", {})
    if not isinstance(tiers, dict) or tiers.keys() - set(TIERS):
        raise ValueError("router: unknown tier")
    cfg["tiers"] = {}
    defaults = (
        ("local", "mechanical", "low"),
        ("general", "small", "low"),
        ("general", "standard", "medium"),
        (cfg["scarce_pool"], "complex", "high"),
        ("cyber", cyber_model or "cyber", "high"),
    )
    for name, (pool, model, effort) in zip(TIERS, defaults, strict=True):
        row = tiers.get(name, {})
        if not isinstance(row, dict) or row.keys() - {"pool", "model", "effort"}:
            raise ValueError("router: invalid tier")
        row = {"pool": pool, "model": model, "effort": effort} | row
        _check_id(row["pool"])
        _check_id(row["model"])
        if (
            row["effort"] not in _EFFORTS
            or (name in TIERS[:3] and row["effort"] == "high")
            or (name == "CYBER_SECURITY" and row["effort"] != "high")
        ):
            raise ValueError("router: invalid tier effort")
        cfg["tiers"][name] = row
    model_pools = {}
    for row in cfg["tiers"].values():
        if model_pools.setdefault(row["model"], row["pool"]) != row["pool"]:
            raise ValueError("router: ambiguous model pool")
    cyber = cfg["tiers"][TIERS[-1]]["model"]
    if cyber_model is not None and cyber_model != cyber:
        raise ValueError("router: conflicting cyber model")
    cyber_pool = cfg["tiers"][TIERS[-1]]["pool"]
    if cfg["scarce_pool"] == cyber_pool or any(
        cfg["tiers"][tier]["pool"] == cyber_pool for tier in TIERS[:-1]
    ):
        raise ValueError("router: cyber pool is reserved")
    if routing.same_model(cfg["lead_model"], cyber) or any(
        routing.same_model(cfg["tiers"][tier]["model"], cyber) for tier in TIERS[:-1]
    ):
        raise ValueError("router: cyber model is reserved")
    return cfg


def attest(config, env_class, brief, agent_type):
    """Resolve structured declarations in priority order, rejecting mixed trust levels."""
    cfg = validate_router({} if config is None else config)
    if brief is not None and not isinstance(brief, str):
        raise ValueError("router: invalid brief")
    markers = []
    for line in (brief or "").splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() in ("class", "task_class"):
            markers.append(value.strip())
    if len(markers) > 1:
        raise ValueError("router: duplicate class marker")
    if isinstance(agent_type, str):
        agent_type = cfg["agent_types"].get(agent_type, agent_type)
    hints = [
        _check_class(v) for v in (env_class, *markers, agent_type) if v is not None
    ]
    if len({hint in _SECURITY for hint in hints}) > 1:
        raise ValueError("router: conflicting security attestations")
    return hints[0] if hints else cfg["default_class"]


def _has_proof(proof):
    if proof is None:
        return False
    if not isinstance(proof, dict) or proof.keys() - {
        "high_findings",
        "failed_tests",
        "revert_proof_passed",
    }:
        raise ValueError("router: invalid escalation proof")
    findings = proof.get("high_findings", 0)
    tests = proof.get("failed_tests", [])
    passed = proof.get("revert_proof_passed", True)
    if (
        type(findings) is not int
        or findings < 0
        or type(passed) is not bool
        or not isinstance(tests, list)
        or not all(
            isinstance(test, str) and test.strip() and test.isprintable()
            for test in tests
        )
    ):
        raise ValueError("router: invalid escalation evidence")
    return findings > 0 or len(set(tests)) < len(tests) or not passed


def route(
    task_class,
    effort=None,
    labels=(),
    file_count=0,
    diff_lines=0,
    target_paths=(),
    round_number=1,
    escalation_proof=None,
    *,
    config=None,
    override=False,
):
    """Score raw task signals, then enforce effort floors and the high-effort gate."""
    cfg = validate_router({} if config is None else config)
    _check_class(task_class)
    if (
        any(type(v) is not int or v < 0 for v in (file_count, diff_lines, round_number))
        or round_number < 1
    ):
        raise ValueError("router: invalid task size or round")
    if type(override) is not bool or effort not in (None, *_EFFORTS):
        raise ValueError("router: invalid override or effort")
    proven = _has_proof(escalation_proof)
    if not isinstance(labels, (list, tuple)) or not all(
        isinstance(label, str) for label in labels
    ):
        raise ValueError("router: invalid labels")
    if not isinstance(target_paths, (list, tuple)) or not all(
        isinstance(path, str) for path in target_paths
    ):
        raise ValueError("router: invalid target paths")
    sensitive = bool(target_paths) and frameworks.required_frameworks(target_paths) != (
        "CIA",
    )
    tags = {label.lower() for label in labels}
    count = max(file_count, len(target_paths))
    if task_class in _SECURITY:
        rank = 4
    elif (
        task_class in _COMPLEX
        or tags & {"complex", "architecture", "design"}
        or (count > cfg["standard_files"] or diff_lines > cfg["standard_lines"])
    ):
        rank = 3
    elif (
        sensitive
        or task_class in _STANDARD
        or tags & {"security", "standard"}
        or (count > cfg["small_files"] or diff_lines > cfg["small_lines"])
    ):
        rank = 2
    elif task_class in _MECHANICAL or "mechanical" in tags:
        rank = 0
    else:
        rank = 1
    tier = TIERS[rank]
    row = cfg["tiers"][tier]
    selected = effort or row["effort"]
    if tier == "CYBER_SECURITY":
        selected = "high"
    elif selected == "low" and sensitive:
        selected = "medium"
    escalated = rank < 3 and selected == "high"
    if escalated and not (override or (round_number >= 2 and proven)):
        raise ValueError("router: high effort requires override or later-round proof")
    return {
        "deterministic_tier": tier,
        **row,
        "effort": selected,
        "escalated": escalated,
    }
