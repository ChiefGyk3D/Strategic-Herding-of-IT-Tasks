"""Validate the project configuration (templates/config.toml).

The file is TOML, parsed with the standard library (tomllib). Every key is named here; an unknown key,
an unknown table, a wrong type, a duplicate key, a placeholder left unfilled or a missing required key is
rejected with exit code 3. A file over the byte limit is rejected with exit code 7 before it is parsed
(docs/exit-codes.md). Missing `schema_version` or any other `schema_version` than 1 is rejected.

Secure defaults: privacy scanning is on when the key is absent, and the storage root and log file must
stay under the fixed `.shit` root. A context window other than 32768 (32K default) or 65536 (64K opt-in)
is rejected. Errors are fixed strings and never echo the rejected value.

    python3 -c "from shit import config; print(config.read('config.toml'))"
"""

import hashlib
import json
import math
import os
import re
import sys
import tomllib
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

from shit import adapters, backend_name, routing
from shit._text import check_size, check_text, decode, has_placeholder, read_bounded
from shit.errors import ContractError, rejected

_DC_ISSUE_LOOKUPS = ("store", "file", "pattern_only")
_DC_MAX_PATTERNS = 16
_DC_MAX_SLUGS = 32
_DC_MAX_SECURITY_KINDS = 16
_DC_MAX_MODEL_CHARS = 200
_DC_MAX_BRIEF_BYTES = 262144
_DC_BUILTIN_ISSUE_PATTERNS = frozenset({"task_id", "github", "hash", "jira"})
_DC_PREFIX_PATTERN = re.compile(r"prefix:[A-Za-z0-9][A-Za-z0-9._/#-]{0,31}")
_DC_DEFAULT_ISSUE_PATTERNS = ("task_id",)


def validate_issue_pattern(pattern):
    """Validate a provably linear-time issue matcher: a named built-in or `prefix:<PREFIX>`."""
    if type(pattern) is not str:
        raise rejected("dispatch_check: invalid issue pattern")
    if pattern in _DC_BUILTIN_ISSUE_PATTERNS:
        return pattern
    if _DC_PREFIX_PATTERN.fullmatch(pattern):
        return pattern
    raise rejected("dispatch_check: invalid issue pattern")


SETUP_INSTALLERS = frozenset(
    {"apt", "apt-get", "aptitude", "dnf", "yum", "zypper", "apk"}
)

MAX_BYTES = 8192

# Reject flags that supply code or suppress execution of the protected script.
_GRAMMAR_DENIED_FLAGS = frozenset(
    {
        "-c",
        "-m",
        "-s",
        "-i",
        "-W",
        "-X",
        "-O",
        "-p",
        "--command",
        "--module",
        "--rcfile",
        "--init-file",
        "-n",
        "-h",
        "-V",
        "--help",
        "--version",
        "--check",
        "--dry-run",
        "--noexec",
        "--syntax-only",
        "--compile",
        "--list",
        "-l",
        "-t",
        "-D",
        "-d",
    }
)
_GRAMMAR_DENIED_INTERPRETERS = frozenset(
    {
        "true",
        "false",
        "echo",
        "cat",
        "test",
        "printf",
        "exit",
        ":",
        "read",
        "type",
        "command",
        "builtin",
        "env",
        "sudo",
        "time",
        "nice",
        "nohup",
        "xargs",
        "timeout",
        "eval",
        "exec",
        "source",
        ".",
    }
)

_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_REPO = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/(?!-{1}|\.{1,2}$)[A-Za-z0-9._-]{1,100}"
)
# Host name of the code host (for example a self-hosted GitHub Enterprise), no scheme, no port, no path.
_HOST = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,8}"
)
_LOG = re.compile(r"\.shit/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+){0,3}")
_CONTEXT_WINDOWS = (32768, 65536)
_MAX_TEXT = 500
_MAX_ROLES = 16
_MAX_MODELS = 64
_MAX_LIMIT = 10_000_000
_GUARD_WORD = re.compile(r"[a-z][a-z0-9-]{0,31}")
_GUARD_COMMAND = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MODES = ("warn", "fail")
_IDLE_MODES = ("off", "warn", "block")
_IDLE_SOURCES = ("queue", "file")
_MODEL_REJECT_MODES = ("block", "flag")
_DIGEST_MODES = ("deterministic", "local")
_BACKENDS = (backend_name.SQLITE,)
# Endpoint of an Ollama-compatible local model: scheme, host (name, IPv4 or [IPv6]), optional port and path.
# No user information, query or fragment: a credential in a URL would reach logs and process listings.
_ENDPOINT = re.compile(
    r"(?P<scheme>https?)://(?:\[(?P<ip6>[0-9A-Fa-f:.]{2,45})\]|(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?))"
    r"(?::(?P<port>[0-9]{1,5}))?(?P<path>(?:/[A-Za-z0-9._~-]{1,100}){0,8})/?"
)
_MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}")
# Data only: the package never invokes these backends.
SECRET_BACKENDS = frozenset(
    {
        "doppler",
        "cyberark",
        "azure-key-vault",
        "gcp-secret-manager",
        "aws-secrets-manager",
        "hashicorp-vault",
    }
)
_SECRET_REF = re.compile(r"ref/[A-Za-z0-9][A-Za-z0-9._/-]{0,199}")
_SECRET_LITERAL = re.compile(
    r"(?i)(?:^|/)(?:sk[-_]|gh[pousr]_|xox[baprs]-|akia|bearer|password|token=|secret=)"
)


# Event kinds the yardstick report (shit/yardstick.py) can weight, in docs/schemas.md event order.
WEIGHT_KEYS = (
    "task_created",
    "state_transition",
    "brief_recorded",
    "report_recorded",
    "decision_recorded",
    "evidence_recorded",
    "review_recorded",
    "command_failed",
)
_MAX_WEIGHT = 1000

OVERFLOW_DEFAULTS = {
    "enabled": False,
    "allowed_sensitivity": ["public"],
    "require_approval": True,
    "prepaid_only": True,
    "max_request_cost_microunits": 0,
    "max_prompt_bytes": 16384,
    "max_response_bytes": 262144,
    "max_output_tokens": 1024,
    "timeout_seconds": 15,
}
OVERFLOW_LIMITS = {
    "max_request_cost_microunits": (0, 2**63 - 1),
    "max_prompt_bytes": (1, 1048576),
    "max_response_bytes": (1, 1048576),
    "max_output_tokens": (1, 65536),
    "timeout_seconds": (1, 300),
}
# Only public prompts may ever leave the machine. Any other label fails validation.
OVERFLOW_SENSITIVITY = ("public",)

LOCAL_BACKENDS = ("ollama", "llama-cpp", "llama-swap")
# Nodes can override model behavior only. Connection trust stays in the environment.
_NODE_SETTINGS = {
    "model": "model_name",
    "backend": "local_backend",
    "timeout_seconds": "local_timeout",
    "cold_load_timeout_seconds": "local_extended_timeout",
    "ram_offload_timeout_seconds": "local_extended_timeout",
    "thinking_off": "bool",
    "unload_path": "local_unload_path",
}

# table -> {key: kind}. Kinds: "int1" exact schema version, "text" bounded string, "line" bounded single-line string, "slug" lowercase slug,
# "repo" owner/repo reference, "host" code host name, "log" path under .shit, "root" the fixed storage root, "bool", "window"
# context size in tokens, "slugs" list of slugs, "weight" integer 0 to 1000, "limit" positive int up to 10 million,
# "mode" warn or fail, "idlemode" off, warn or block, "idlesource" queue or file, "capacity" integer 1 to 1000,
# "gap" seconds 0 to 86400, "blocks" integer 0 to 1000, "ready" path under .shit (the idle policy's ready-work file), "timeout" milliseconds 0 to 600000 (the store lock wait). The top level has only schema_version.
SCHEMA = {
    "overflow": {key: "overflow_" + key for key in OVERFLOW_DEFAULTS},
    "": {"schema_version": "int1"},
    "approval": {
        "no_key_ack_days": "approval_days",
        "non_interactive": "bool",
        "prompt_timeout_seconds": "approval_timeout",
    },
    "project": {"name": "slug"},
    "tracker": {"repository": "repo", "host": "host"},
    "roles": {"names": "slugs"},
    "review": {"destination": "text"},
    "storage": {"root": "root"},
    "worktree": {"root": "worktree_root", "mode": "worktree_mode"},
    "log": {"file": "log"},
    "privacy": {"scan": "bool"},
    "local_model": {
        "context_tokens": "window",
        "enabled": "bool",
        "endpoint": "endpoint",
        **_NODE_SETTINGS,
        "nodes": "local_nodes",
        "allow_cleartext": "bool",
        "max_prompt_bytes": "local_prompt",
        "max_response_bytes": "local_response",
        "max_output_tokens": "local_output",
    },
    "limits": {
        "instruction_max_bytes": "limit",
        "listed_roles_max": "limit",
        "on_exceed": "mode",
    },
    "yardstick": {name: "weight" for name in WEIGHT_KEYS},
    "store": {"backend": "backend", "busy_timeout_ms": "timeout"},
    "run": {"timeout": "run_timeout", "adapter": "run_adapter"},
    "dispatch": {
        "on_report": "bool",
        "limit": "dispatch_limit",
        "max_seconds": "dispatch_seconds",
        "lease_seconds": "dispatch_lease_seconds",
        "task_class": "dispatch_task_class",
        "export_dir": "dispatch_export_dir",
    },
    "idle": {
        "dispatch": "bool",
        "mode": "idlemode",
        "capacity": "capacity",
        "min_gap_seconds": "gap",
        "max_blocks_per_hour": "blocks",
        "source": "idlesource",
        "ready_file": "ready",
        "message": "line",
    },
    "quota": {"path": "line", "max_age_seconds": "quota_age"},
    "digest": {
        "threshold_bytes": "digest_threshold",
        "max_output_bytes": "digest_max",
        "mode": "digest_mode",
        "digest_highlight_terms": "digest_terms",
    },
    "pace_guard": {
        "enabled": "bool",
        "shift_threshold": "pace",
        "lean_threshold": "pace",
        "hard_threshold": "pace",
        "lockdown_threshold": "pace",
        "shiftable_classes": "slugs",
        "log_path": "log",
        "pace_file": "ready",
        "max_age_seconds": "pace_age",
        "min_elapsed_percent": "percent",
        "min_used_percent": "percent",
        "log_max_bytes": "limit",
    },
    "text_guard": {
        "enabled": "bool",
        "mode": "guard_mode",
        "max_chars": "guard_chars",
        "local_commands": "guard_commands",
        "marker": "guard_word",
        "allowed_reasons": "guard_words",
        "log_path": "log",
        "log_max_bytes": "limit",
    },
    "merge_watch": {
        "gate": "check_name",
        "method": "merge_method",
        "threads": "thread_rule",
        "wait_seconds": "merge_wait",
        "forge_cli": "forge_slug",
        "required_checks": "check_names",
        "env_pass": "env_names",
        "protect_paths": "protect_paths",
        "gate_files": "gate_files",
        "grammar_interpreters": "grammar_interpreters",
        "grammar_flags": "grammar_flags",
        "grammar_setup_installers": "grammar_setup_installers",
        "grammar_max_bytes": "grammar_max_bytes",
        "grammar_max_lines": "grammar_max_lines",
    },
    "model_output": {
        "max_bytes": "model_bytes",
        "max_depth": "model_depth",
        "allow_links": "bool",
        "allow_markup": "bool",
        "on_reject": "model_reject_mode",
    },
    "dispatch_check": {
        "clients": "dc_slugs",
        "worker_kinds": "dc_slugs",
        "require_kind": "bool",
        "security_kinds": "dc_slugs_opt",
        "require_model": "bool",
        "allowed_models": "dc_allowed_models",
        "denied_models": "dc_model_list",
        "require_issue_ref": "bool",
        "issue_patterns": "dc_issue_patterns",
        "issue_ref_header_lines": "dc_header_lines",
        "issue_lookup": "dc_issue_lookup",
        "issue_file": "dc_issue_file",
        "max_brief_bytes": "dc_brief_bytes",
        "privacy_scan": "bool",
        "require_capabilities": "dc_require_capabilities",
        "strict_brief_format": "bool",
        "enforce_on_run": "bool",
    },
}
REQUIRED = {
    "": ["schema_version"],
    "project": ["name"],
    "tracker": ["repository"],
    "review": ["destination"],
    "storage": ["root"],
    "log": ["file"],
    "local_model": ["context_tokens"],
}
# Defaults applied when an optional key is absent. Privacy scanning fails closed: absent means on.
DEFAULTS = {
    "worktree": {"mode": "0700"},
    "overflow": OVERFLOW_DEFAULTS,
    "approval": {
        "no_key_ack_days": 90,
        "non_interactive": False,
        "prompt_timeout_seconds": 60,
    },
    # The local model tier is off until the user turns it on in their environment. `enabled`, `endpoint` and
    # `allow_cleartext` are validated here but never used from a repository: shit/local_model.py `resolve`
    # takes them from the environment only (docs/config.md).
    "local_model": {
        "enabled": False,
        "endpoint": "",
        "model": "",
        "backend": "ollama",
        "nodes": [],
        "cold_load_timeout_seconds": 0,
        "ram_offload_timeout_seconds": 0,
        "thinking_off": False,
        "unload_path": "",
        "allow_cleartext": False,
        "timeout_seconds": 30,
        "max_prompt_bytes": 16384,
        "max_response_bytes": 65536,
        "max_output_tokens": 512,
    },
    "run": {"timeout": 600},
    "dispatch": {
        "on_report": False,
        "limit": 100,
        "max_seconds": 60,
        "lease_seconds": 900,
    },
    "roles": {"names": ["implementer", "reviewer", "researcher", "planner"]},
    "privacy": {"scan": True},
    "limits": {"on_exceed": "warn"},
    "yardstick": {name: 1 for name in WEIGHT_KEYS},
    "store": {
        "backend": backend_name.SQLITE,
        "busy_timeout_ms": 60000,
    },  # store.py keeps the timeout default equal
    # Warn is the safe default: the idle check reports and never blocks until the operator sets "block".
    "idle": {
        "dispatch": False,
        "mode": "warn",
        "capacity": 6,
        "min_gap_seconds": 300,
        "max_blocks_per_hour": 3,
        "source": "queue",
        "message": "dispatch ready work before ending the turn",
    },
    "quota": {"max_age_seconds": 1800},
    "digest": {
        "digest_highlight_terms": [
            "error",
            "warning",
            "fail",
            "fatal",
            "traceback",
            "exception",
            "panic",
            "assert",
        ],
        "threshold_bytes": 2000,
        "max_output_bytes": 4000,
        "mode": "deterministic",
    },
    "pace_guard": {
        "enabled": False,
        "max_age_seconds": 1800,
        "min_elapsed_percent": 14.2857,
        "min_used_percent": 0.0,
        "shift_threshold": 1.0,
        "lean_threshold": 2.0,
        "hard_threshold": 3.0,
        "lockdown_threshold": 4.0,
        "shiftable_classes": [
            "implementer-well-specified",
            "implementer-ambiguous",
            "internal-text",
            "review-non-security",
        ],
        "log_path": ".shit/pace-guard.jsonl",
        "log_max_bytes": 1048576,
    },
    "text_guard": {
        "enabled": False,
        "mode": "warn",
        "max_chars": 400,
        "local_commands": ["ollama", "llm-local"],
        "marker": "local-llm",
        "allowed_reasons": [
            "code",
            "implementation",
            "state-change",
            "security",
            "credentials",
            "verbatim",
        ],
        "log_path": ".shit/text-guard.jsonl",
        "log_max_bytes": 1048576,
    },
    "merge_watch": {
        "threads": "refuse",
        "wait_seconds": 60,
        "protect_paths": [],
        "gate_files": [],
    },
    "model_output": {
        "max_bytes": 65536,
        "max_depth": 20,
        "allow_links": False,
        "allow_markup": False,
        "on_reject": "block",
    },
    "dispatch_check": {
        "clients": adapters.names(),
        "worker_kinds": [
            "implementer",
            "reviewer",
            "researcher",
            "planner",
            "security",
            "transcriber",
        ],
        "require_kind": False,
        "security_kinds": ["security"],
        "require_model": True,
        "allowed_models": {},
        "denied_models": [],
        "require_issue_ref": True,
        "issue_patterns": list(_DC_DEFAULT_ISSUE_PATTERNS),
        "issue_ref_header_lines": 5,
        "issue_lookup": "store",
        "max_brief_bytes": 65536,
        "privacy_scan": True,
        "require_capabilities": {},
        "strict_brief_format": False,
        "enforce_on_run": False,
    },
}


def parse_endpoint(value):
    """Split an endpoint into (scheme, host, port, path), or None when it is not a plain http(s) URL."""
    if type(value) is not str or len(value) > 300:
        return None
    found = _ENDPOINT.fullmatch(value)
    if found is None:
        return None
    port = found["port"]
    port = (80 if found["scheme"] == "http" else 443) if port is None else int(port)
    if not 1 <= port <= 65535:
        return None
    return (
        found["scheme"],
        found["ip6"] or found["host"],
        port,
        found["path"],
    )


def _check_str(value):
    if not isinstance(value, str):
        raise rejected("value must be text")
    check_text(value)
    if not value or value != value.strip():
        raise rejected("value empty or padded")
    if len(value) > _MAX_TEXT:
        raise rejected("value too long")
    if has_placeholder(value):
        raise rejected("unfilled placeholder")


def valid_relative_path(value, maximum, directory=False):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        return False
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", value):
        return False
    parts = value.split("/")
    if directory and parts[-1] == "":
        parts.pop()
    return bool(parts) and all(part not in ("", "..") for part in parts)


def _normalized_relative_path(value):
    return "/".join(part for part in value.split("/") if part and part != ".") or "."


def _overflow_value(key, value):
    if key == "enabled":
        valid = type(value) is bool
    elif key in ("prepaid_only", "require_approval"):
        valid = value is True
    elif key == "allowed_sensitivity":
        valid = (
            type(value) is list
            and len(value) <= len(OVERFLOW_SENSITIVITY)
            and all(item in OVERFLOW_SENSITIVITY for item in value)
            and len(set(value)) == len(value)
        )
    else:
        low, high = OVERFLOW_LIMITS[key]
        valid = type(value) is int and low <= value <= high
    if not valid:
        raise rejected("overflow: invalid setting")
    return value


def overflow_settings(section):
    """Apply the same strict checks to a standalone project section."""
    if not isinstance(section, Mapping) or set(section) - OVERFLOW_DEFAULTS.keys():
        raise rejected("overflow: invalid section")
    return {
        key: _overflow_value(key, section.get(key, default))
        for key, default in OVERFLOW_DEFAULTS.items()
    }


def valid_unload_path(value, model):
    """Bind the route to one literal model identifier, never a path."""
    return (
        type(value) is str
        and type(model) is str
        and _MODEL_NAME.fullmatch(model) is not None
        and "/" not in model
        and value == f"/api/models/unload/{model}"
    )


def _check_local_nodes(value):
    if not isinstance(value, list) or len(value) > 16:
        raise rejected("local_model: nodes must be a list of up to 16 tables")
    seen = set()
    nodes = []
    for node in value:
        if not isinstance(node, dict) or node.keys() - _NODE_SETTINGS.keys() - {"id"}:
            raise rejected("local_model: invalid node settings")
        name = node.get("id")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", name)
            or name in seen
        ):
            raise rejected("local_model: invalid or duplicate node id")
        seen.add(name)
        # Preserve omissions so the client can inherit the parent settings.
        clean = {"id": name}
        for key, kind in _NODE_SETTINGS.items():
            if key in node:
                clean[key] = _check_value(kind, node[key])
        nodes.append(clean)
    return nodes


def _check_value(kind, value):
    if kind.startswith("overflow_"):
        return _overflow_value(kind.removeprefix("overflow_"), value)
    if kind in (
        "gate_files",
        "grammar_interpreters",
        "grammar_flags",
        "grammar_setup_installers",
    ):
        limit = 8 if kind == "grammar_setup_installers" else 16
        if not isinstance(value, list) or len(value) > limit:
            raise rejected("merge_watch: invalid grammar list")
        for item in value:
            if kind == "gate_files":
                valid = valid_relative_path(item, 200) and item.split("/")[-1] != "."
            elif kind == "grammar_setup_installers":
                if not isinstance(item, str) or item not in SETUP_INSTALLERS:
                    raise rejected(
                        "merge_watch: installers allowed: apt, apt-get, aptitude, dnf, yum, zypper, apk"
                    )
                valid = True
            elif kind == "grammar_flags":
                valid = (
                    isinstance(item, str)
                    and bool(re.fullmatch(r"(?:-[A-Za-z0-9]|--[a-z][a-z0-9-]*)", item))
                    and len(item) <= 64
                    and item not in _GRAMMAR_DENIED_FLAGS
                )
            else:
                valid = isinstance(item, str) and bool(_SLUG.fullmatch(item))
                if kind == "grammar_interpreters":
                    valid = valid and item not in _GRAMMAR_DENIED_INTERPRETERS
            if not valid:
                raise rejected("merge_watch: invalid grammar list")
        if len(set(value)) != len(value):
            raise rejected("merge_watch: duplicate grammar entry")
        return list(value)
    if kind in ("grammar_max_bytes", "grammar_max_lines"):
        low, high = (1024, 262144) if kind == "grammar_max_bytes" else (10, 20000)
        if type(value) is not int or not low <= value <= high:
            raise rejected("merge_watch: invalid grammar limit")
        return value
    if kind == "protect_paths":
        if (
            not isinstance(value, list)
            or len(value) > 64
            or any(not valid_relative_path(path, 200, directory=True) for path in value)
            or len(set(value)) != len(value)
        ):
            raise rejected("merge_watch: invalid protected paths")
        return list(value)
    if kind == "merge_wait":
        if type(value) is not int or not 1 <= value <= 3600:
            raise rejected("merge_watch: wait_seconds must be 1 to 3600")
        return value
    if kind in ("merge_method", "thread_rule"):
        allowed = (
            ("merge", "squash", "rebase")
            if kind == "merge_method"
            else ("refuse", "ignore")
        )
        if not isinstance(value, str) or value not in allowed:
            raise rejected("merge_watch: invalid setting")
        return value
    if kind == "env_names":
        if not isinstance(value, list) or len(value) > 32:
            raise rejected("merge_watch: env_pass must be a list of at most 32 names")
        for name in value:
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name)
                or name.startswith(("LD_", "PYTHON"))
                or name in ("PATH", "HOME")
            ):
                raise rejected("merge_watch: invalid environment name")
        if len(set(value)) != len(value):
            raise rejected("merge_watch: duplicate environment name")
        return list(value)
    if kind == "check_names":
        if not isinstance(value, list) or not value or len(value) > 64:
            raise rejected("merge_watch: required_checks must be a non-empty list")
        for item in value:
            _check_value("check_name", item)
        if len(set(value)) != len(value):
            raise rejected("merge_watch: duplicate check")
        return list(value)
    if kind == "int1":
        if type(value) is not int or value != 1:
            raise rejected("schema_version: must be the integer 1")
        return value
    if kind == "bool":
        if type(value) is not bool:
            raise rejected("value must be true or false")
        return value
    if kind == "window":
        if type(value) is not int or value not in _CONTEXT_WINDOWS:
            raise rejected("context_tokens: must be 32768 or 65536")
        return value
    if kind in ("pace_age", "quota_age"):
        if type(value) is not int or not 0 <= value <= 10000000:
            section = "quota" if kind == "quota_age" else "pace_guard"
            raise rejected(
                f"{section}: max_age_seconds must be an integer from 0 to 10000000"
            )
        return value
    if kind == "pace":
        if (
            type(value) not in (int, float)
            or value < 0
            or value > sys.float_info.max
            or not math.isfinite(value)
        ):
            raise rejected("pace_guard: threshold must be a non-negative finite number")
        return value
    if kind == "percent":
        if (
            type(value) not in (int, float)
            or (type(value) is float and not math.isfinite(value))
            or not 0 <= value <= 100
        ):
            raise rejected(
                "pace_guard: min_elapsed_percent and min_used_percent must be finite numbers from 0 to 100"
            )
        return value
    if kind == "guard_mode":
        if value not in ("warn", "block"):
            raise rejected("text_guard: mode must be warn or block")
        return value
    if kind == "guard_chars":
        if type(value) is not int or not 1 <= value <= 1_000_000:
            raise rejected("text_guard: max_chars must be an integer from 1 to 1000000")
        return value
    if kind in ("guard_commands", "guard_words"):
        pattern = _GUARD_COMMAND if kind == "guard_commands" else _GUARD_WORD
        limit = 16 if kind == "guard_commands" else 32
        if not isinstance(value, list) or not 1 <= len(value) <= limit:
            raise rejected(f"text_guard: {kind[6:]} must be a non-empty list")
        for item in value:
            if not isinstance(item, str) or not pattern.fullmatch(item):
                raise rejected(f"text_guard: invalid entry in {kind[6:]}")
        if len(set(value)) != len(value):
            raise rejected(f"text_guard: duplicate entry in {kind[6:]}")
        return list(value)
    if kind == "guard_word":
        if not isinstance(value, str) or not _GUARD_WORD.fullmatch(value):
            raise rejected("text_guard: marker must be a lowercase word")
        return value
    if kind == "weight":
        if type(value) is not int or not 0 <= value <= _MAX_WEIGHT:
            raise rejected("yardstick: weight must be an integer from 0 to 1000")
        return value
    if kind == "limit":
        if type(value) is not int or not 1 <= value <= _MAX_LIMIT:
            raise rejected("limits: must be an integer from 1 to 10000000")
        return value
    if kind == "approval_timeout":
        if type(value) is not int or not 1 <= value <= 300:
            raise rejected(
                "approval: prompt_timeout_seconds must be an integer from 1 to 300"
            )
        return value
    if kind == "approval_days":
        if type(value) is not int or not 1 <= value <= 365:
            raise rejected("approval: no_key_ack_days must be an integer from 1 to 365")
        return value
    if kind in ("dispatch_limit", "dispatch_seconds"):
        ceiling = 1000 if kind == "dispatch_limit" else 3600
        if type(value) is not int or not 1 <= value <= ceiling:
            raise rejected(
                f"dispatch: {kind[9:]} must be an integer from 1 to {ceiling}"
            )
        return value
    if kind == "dispatch_task_class":
        if not isinstance(value, str) or value not in routing.TASK_CLASSES:
            raise rejected("dispatch: task_class must be a known task class")
        return value
    if kind == "dispatch_lease_seconds":
        if type(value) is not int or not 60 <= value <= 86400:
            raise rejected(
                "dispatch: lease_seconds must be an integer from 60 to 86400"
            )
        return value
    if kind == "run_adapter":
        if not isinstance(value, str) or value not in (
            "antigravity",
            "prompt",
            "codex",
            "claude",
            "copilot",
        ):
            raise rejected("run: unknown adapter")
        return value
    if kind == "dispatch_export_dir":
        if (
            not isinstance(value, str)
            or not os.path.isabs(value)
            or ".." in value.split("/")
        ):
            raise rejected("dispatch: export_dir must be an absolute path")
        return value
    if kind == "run_timeout":
        if type(value) is not int or not 1 <= value <= 86400:
            raise rejected("run: timeout must be an integer from 1 to 86400")
        return value
    if kind == "timeout":
        if type(value) is not int or not 0 <= value <= 600000:
            raise rejected("store: busy_timeout_ms must be an integer from 0 to 600000")
        return value
    if kind == "idlemode":
        if value not in _IDLE_MODES:
            raise rejected("idle: mode must be off, warn or block")
        return value
    if kind == "idlesource":
        if value not in _IDLE_SOURCES:
            raise rejected("idle: source must be queue or file")
        return value
    if kind == "capacity":
        if type(value) is not int or not 1 <= value <= 1000:
            raise rejected("idle: capacity must be an integer from 1 to 1000")
        return value
    if kind == "gap":
        if type(value) is not int or not 0 <= value <= 86400:
            raise rejected("idle: min_gap_seconds must be an integer from 0 to 86400")
        return value
    if kind == "blocks":
        if type(value) is not int or not 0 <= value <= 1000:
            raise rejected(
                "idle: max_blocks_per_hour must be an integer from 0 to 1000"
            )
        return value
    if kind == "endpoint":
        if value != "" and parse_endpoint(value) is None:
            raise rejected("local_model: endpoint must be a plain http or https URL")
        return value
    if kind == "local_nodes":
        return _check_local_nodes(value)
    if kind == "local_backend":
        if value not in LOCAL_BACKENDS:
            raise rejected(
                "local_model: backend must be ollama, llama-cpp or llama-swap"
            )
        return value
    if kind == "local_unload_path":
        if type(value) is not str:
            raise rejected("local_model: invalid unload_path")
        return value
    if kind == "local_extended_timeout":
        if type(value) is not int or not 0 <= value <= 3600:
            raise rejected(
                "local_model: extended timeout must be an integer from 0 to 3600"
            )
        return value
    if kind == "model_name":
        if type(value) is not str or not _MODEL_NAME.fullmatch(value):
            raise rejected("local_model: model must be a model name")
        return value
    if kind in ("local_timeout", "local_prompt", "local_response", "local_output"):
        low, high, key = {
            "local_timeout": (1, 300, "timeout_seconds"),
            "local_prompt": (1, 1048576, "max_prompt_bytes"),
            "local_response": (1024, 1048576, "max_response_bytes"),
            "local_output": (16, 4096, "max_output_tokens"),
        }[kind]
        if type(value) is not int or not low <= value <= high:
            raise rejected(
                f"local_model: {key} must be an integer from {low} to {high}"
            )
        return value
    if kind == "digest_threshold":
        if type(value) is not int or not 1 <= value <= _MAX_LIMIT:
            raise rejected(
                "digest: threshold_bytes must be an integer from 1 to 10000000"
            )
        return value
    if kind == "digest_max":
        if type(value) is not int or not 1024 <= value <= 65536:
            raise rejected(
                "digest: max_output_bytes must be an integer from 1024 to 65536"
            )
        return value
    if kind == "digest_terms":
        if (
            not isinstance(value, list)
            or len(value) > 64
            or any(
                not isinstance(term, str)
                or not 1 <= len(term) <= 128
                or not term.strip()
                or any(unicodedata.category(c) == "Cc" for c in term)
                for term in value
            )
        ):
            raise rejected(
                "digest: digest_highlight_terms must be a list of up to 64 valid terms containing non-whitespace"
            )
        return value
    if kind == "digest_mode":
        if value not in _DIGEST_MODES:
            raise rejected("digest: mode must be deterministic or local")
        return value
    if kind == "model_bytes":
        if type(value) is not int or not 1 <= value <= _MAX_LIMIT:
            raise rejected(
                "model_output: max_bytes must be an integer from 1 to 10000000"
            )
        return value
    if kind == "model_depth":
        if type(value) is not int or not 1 <= value <= 100:
            raise rejected("model_output: max_depth must be an integer from 1 to 100")
        return value
    if kind == "model_reject_mode":
        if value not in _MODEL_REJECT_MODES:
            raise rejected("model_output: on_reject must be block or flag")
        return value
    if kind in ("dc_slugs", "dc_slugs_opt"):
        limit = _DC_MAX_SLUGS if kind == "dc_slugs" else _DC_MAX_SECURITY_KINDS
        allow_empty = kind == "dc_slugs_opt"
        if (
            type(value) is not list
            or len(value) > limit
            or (not allow_empty and not value)
        ):
            raise rejected("dispatch_check: invalid slug list")
        for item in value:
            if type(item) is not str or not _SLUG.fullmatch(item):
                raise rejected("dispatch_check: invalid slug")
        if len(set(value)) != len(value):
            raise rejected("dispatch_check: duplicate slug")
        return list(value)
    if kind == "dc_model_list":
        if type(value) is not list or len(value) > _MAX_MODELS:
            raise rejected("dispatch_check: invalid model list")
        for item in value:
            if type(item) is not str or len(item) > _DC_MAX_MODEL_CHARS:
                raise rejected("dispatch_check: invalid model name")
            _check_str(item)
            if item in routing.SENTINELS:
                raise rejected("dispatch_check: model name is reserved")
        if len(set(value)) != len(value):
            raise rejected("dispatch_check: duplicate model name")
        return list(value)
    if kind == "dc_allowed_models":
        if type(value) is not dict or len(value) > _DC_MAX_SLUGS:
            raise rejected("dispatch_check: allowed_models must be a table")
        clean_allowed = {}
        for scope, names in value.items():
            if type(scope) is not str or (scope != "*" and not _SLUG.fullmatch(scope)):
                raise rejected("dispatch_check: invalid allowed_models key")
            if type(names) is not list or not 1 <= len(names) <= _MAX_MODELS:
                raise rejected("dispatch_check: invalid model list")
            for item in names:
                if type(item) is not str or len(item) > _DC_MAX_MODEL_CHARS:
                    raise rejected("dispatch_check: invalid model name")
                _check_str(item)
                if item in routing.SENTINELS:
                    raise rejected("dispatch_check: model name is reserved")
            if len(set(names)) != len(names):
                raise rejected("dispatch_check: duplicate model name")
            clean_allowed[scope] = list(names)
        return clean_allowed
    if kind == "dc_issue_patterns":
        if type(value) is not list or not 1 <= len(value) <= _DC_MAX_PATTERNS:
            raise rejected("dispatch_check: issue_patterns must be a non-empty list")
        clean_patterns = [validate_issue_pattern(item) for item in value]
        if len(set(clean_patterns)) != len(clean_patterns):
            raise rejected("dispatch_check: duplicate issue pattern")
        return clean_patterns
    if kind == "dc_header_lines":
        if type(value) is not int or not 0 <= value <= 50:
            raise rejected(
                "dispatch_check: issue_ref_header_lines must be an integer from 0 to 50"
            )
        return value
    if kind == "dc_issue_lookup":
        if type(value) is not str or value not in _DC_ISSUE_LOOKUPS:
            raise rejected(
                "dispatch_check: issue_lookup must be store, file or pattern_only"
            )
        return value
    if kind == "dc_issue_file":
        if (
            type(value) is not str
            or not _LOG.fullmatch(value)
            or ".." in value.split("/")
        ):
            raise rejected("dispatch_check: issue_file must stay under .shit")
        return value
    if kind == "dc_brief_bytes":
        if type(value) is not int or not 1 <= value <= _DC_MAX_BRIEF_BYTES:
            raise rejected(
                "dispatch_check: max_brief_bytes must be an integer from 1 to 262144"
            )
        return value
    if kind == "dc_require_capabilities":
        if type(value) is not dict or len(value) > _DC_MAX_SLUGS:
            raise rejected("dispatch_check: require_capabilities must be a table")
        valid_controls = frozenset(adapters.CONTROLS)
        clean_caps = {}
        for scope, controls in value.items():
            if type(scope) is not str or (scope != "*" and not _SLUG.fullmatch(scope)):
                raise rejected("dispatch_check: invalid require_capabilities key")
            if type(controls) is not list or not 1 <= len(controls) <= len(
                adapters.CONTROLS
            ):
                raise rejected("dispatch_check: invalid required capability list")
            for control in controls:
                if type(control) is not str or control not in valid_controls:
                    raise rejected("dispatch_check: unknown control capability")
            if len(set(controls)) != len(controls):
                raise rejected("dispatch_check: duplicate control capability")
            clean_caps[scope] = list(controls)
        return clean_caps
    if kind == "backend":
        if value not in _BACKENDS:
            raise rejected("store: backend is not recognized")
        return value
    if kind == "mode":
        if value not in _MODES:
            raise rejected("limits: on_exceed must be warn or fail")
        return value
    if kind == "slugs":
        if not isinstance(value, list) or not value or len(value) > _MAX_ROLES:
            raise rejected("roles: must be a non-empty list of names")
        for item in value:
            if not isinstance(item, str) or not _SLUG.fullmatch(item):
                raise rejected("roles: names must be lowercase slugs")
        if len(set(value)) != len(value):
            raise rejected("roles: duplicate name")
        return list(value)
    _check_str(value)
    if kind == "forge_slug" and not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value):
        raise rejected("merge_watch: invalid forge CLI")
    if kind == "check_name" and (
        len(value) > 100 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ./_-]*", value)
    ):
        raise rejected("merge_watch: invalid check name")
    if kind == "line" and "\n" in value:
        raise rejected("value must be a single line")
    if kind == "slug" and not _SLUG.fullmatch(value):
        raise rejected("name must be a lowercase slug")
    if kind == "repo" and not _REPO.fullmatch(value):
        raise rejected("tracker: repository must be owner/repo")
    if kind == "host" and (not _HOST.fullmatch(value) or len(value) > 253):
        raise rejected("tracker: host must be a host name")
    if kind == "root" and value != ".shit":
        raise rejected("storage: root must be .shit")
    if kind == "worktree_root" and (
        not value.startswith("/")
        or "\n" in value
        or any(part in ("", ".", "..") for part in value.split("/")[1:])
    ):
        raise rejected("worktree: root must be an absolute path without traversal")
    if kind == "worktree_mode" and value not in ("0700", "0750"):
        raise rejected("worktree: mode must be 0700 or 0750")
    if kind == "ready" and (not _LOG.fullmatch(value) or ".." in value.split("/")):
        raise rejected("idle: ready_file must stay under .shit")
    if kind == "log" and (not _LOG.fullmatch(value) or ".." in value.split("/")):
        raise rejected("log: file must stay under .shit")
    return value


def _check_model_list(
    value, *, allow_empty=True, barred=None, pinned=None, task_class=None
):
    """Validate a model list. With `barred` set, a name that folds to it (case, padding,
    punctuation, Unicode) is refused for the class. With `pinned` set (security rows), only that exact id passes."""
    if (
        not isinstance(value, list)
        or len(value) > _MAX_MODELS
        or (not allow_empty and not value)
    ):
        raise rejected("routing: model list is invalid")
    clean = []
    for item in value:
        if barred is not None and routing.same_model(item, barred):
            raise rejected(
                f"routing: {task_class}: the cyber model is limited to security work"
            )
        if pinned is not None and not routing.is_cyber_model(item, pinned):
            raise rejected(
                f"routing: {task_class}: a security route must list the exact cyber model only"
            )
        _check_str(item)
        if item in routing.SENTINELS:
            raise rejected("routing: model name is reserved")
        clean.append(item)
    if len(set(clean)) != len(clean):
        raise rejected("routing: duplicate model name")
    return clean


# Keys the [routing] table and each [routing.tasks.CLASS] table accept (docs/config.md lists exactly these).
ROUTING_KEYS = frozenset(
    {
        "models",
        "local_models",
        "cyber_model",
        "gated_models",
        "pace_threshold",
        "tasks",
        "web_read_roles",
        "live_host_roles",
        "no_network_models",
    }
)
ROUTE_KEYS = frozenset({"models", "fallbacks", "pace_models", "evidence"})


def _check_routing(value):
    if not isinstance(value, dict):
        raise rejected("routing: must be a table")
    if any(key not in ROUTING_KEYS for key in value):
        raise rejected("unknown key")
    models = _check_model_list(value.get("models", []))
    cyber_model = value.get("cyber_model")
    if cyber_model is not None:
        _check_str(cyber_model)
        if cyber_model not in models:
            raise rejected("routing: cyber model is not listed")
    local_models = _check_model_list(
        value.get("local_models", []), barred=cyber_model, task_class="local_models"
    )
    if any(name not in models for name in local_models):
        raise rejected("routing: local model is not listed")
    gated_models = value.get("gated_models", {})
    if not isinstance(gated_models, dict) or len(gated_models) > _MAX_MODELS:
        raise rejected("routing: gated models must be a table")
    clean_gated = {}
    for name, reason in gated_models.items():
        _check_str(name)
        _check_str(reason)
        if name not in models:
            raise rejected("routing: gated model is not listed")
        clean_gated[name] = reason
    if cyber_model in clean_gated:
        raise rejected("routing: cyber model cannot be gated")
    pace = value.get("pace_threshold")
    if pace is not None and (
        type(pace) not in (int, float)
        or (type(pace) is float and not math.isfinite(pace))
        or pace < 0
    ):
        raise rejected("routing: pace threshold must be a non-negative number")
    roles = value.get("web_read_roles", [])
    if (
        not isinstance(roles, list)
        or len(roles) > _MAX_MODELS
        or any(
            not isinstance(role, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", role)
            for role in roles
        )
        or len(set(roles)) != len(roles)
    ):
        raise rejected("routing: web-read roles must be unique lowercase slugs")
    live_roles = value.get("live_host_roles", [])
    if (
        not isinstance(live_roles, list)
        or len(live_roles) > _MAX_MODELS
        or any(
            not isinstance(role, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", role)
            for role in live_roles
        )
        or len(set(live_roles)) != len(live_roles)
    ):
        raise rejected("routing: live-host roles must be unique lowercase slugs")
    no_network = _check_model_list(value.get("no_network_models", []))
    if any(name not in models for name in no_network):
        raise rejected("routing: no-network model is not listed")
    tasks = value.get("tasks", {})
    if not isinstance(tasks, dict):
        raise rejected("routing: tasks must be a table")
    clean_tasks = {}
    for task_class, route in tasks.items():
        if task_class not in routing.TASK_CLASSES:
            raise rejected("routing: unknown task class")
        if not isinstance(route, dict) or any(key not in ROUTE_KEYS for key in route):
            raise rejected("routing: task route is invalid")
        # Security classes may use the cyber model; every other class (and any class added later) may not.
        barred = None if routing.cyber_allowed(task_class) else cyber_model
        # Security rows (every list the resolver can draw from) must be the exact cyber id when one is configured.
        pinned = cyber_model if routing.cyber_allowed(task_class) else None
        kw = {"barred": barred, "pinned": pinned, "task_class": task_class}
        primary = _check_model_list(route.get("models", []), **kw)
        fallbacks = _check_model_list(route.get("fallbacks", []), **kw)
        pace_models = _check_model_list(route.get("pace_models", []), **kw)
        if any(name not in models for name in primary + fallbacks + pace_models):
            raise rejected("routing: task model is not listed")
        if task_class == "live-host" and not (primary + fallbacks + pace_models):
            raise rejected("routing: live-host: the route is empty; no degraded mode")
        if task_class == "live-host" and any(
            name in no_network for name in primary + fallbacks + pace_models
        ):
            raise rejected("routing: live-host: the route lists a no-network model")
        evidence = route.get("evidence")
        if evidence is not None:
            _check_str(evidence)
        # Every security row, not one: the exact cyber model is the only primary, and it must exist.
        if routing.cyber_allowed(task_class) and (
            cyber_model is None or primary != [cyber_model]
        ):
            raise rejected(
                f"routing: {task_class}: security route must use the cyber model"
            )
        clean_tasks[task_class] = {
            "models": primary,
            "fallbacks": fallbacks,
            "pace_models": pace_models,
            "evidence": evidence,
        }
    if cyber_model is not None and "adversarial-security-review" not in clean_tasks:
        raise rejected("routing: cyber model needs a security route")
    return {
        "models": models,
        "local_models": local_models,
        "cyber_model": cyber_model,
        "gated_models": clean_gated,
        "pace_threshold": pace,
        "tasks": clean_tasks,
        "web_read_roles": roles,
        "live_host_roles": live_roles,
        "no_network_models": no_network,
    }


def _check_pool_guard(value):
    """Validate the optional [pool_guard] table (shit/pool_guard.py owns the rules) into a plain dict."""
    from shit import (
        pool_guard,
    )  # local import: pool_guard needs dispatch_check, which imports this module

    try:
        return pool_guard.policy_to_dict(pool_guard.validate_policy(value))
    except pool_guard.PolicyError as exc:
        raise rejected(exc.reason) from None


def _check_dlp(value, *, known_local_nodes=None):
    """Validate the optional [dlp] table (shit/dlp_policy.py owns the rules) into a plain dict."""
    from shit import dlp_policy

    return dlp_policy.policy_to_dict(
        dlp_policy.validate_policy(value, known_local_nodes=known_local_nodes)
    )


def _check_budgets(value):
    """Validate the optional [budgets] table (shit/budgets.py owns the rules) into a plain dict."""
    from shit import budgets

    return budgets.policy_to_dict(budgets.validate_config(value))


def _check_secrets(value):
    if not isinstance(value, dict) or len(value) > 64:
        raise rejected("secrets: must be a table of at most 64 providers")
    clean = {}
    for provider, entry in value.items():
        if not _SLUG.fullmatch(provider):
            raise rejected("secrets: provider must be a lowercase slug")
        if not isinstance(entry, dict) or set(entry) - {
            "backend",
            "reference",
            "project",
            "config",
        }:
            raise rejected("secrets: provider configuration is invalid")
        backend = entry.get("backend")
        if not isinstance(backend, str) or backend not in SECRET_BACKENDS:
            raise rejected("secrets: backend is not recognized")
        reference = entry.get("reference")
        if (
            not isinstance(reference, str)
            or not _SECRET_REF.fullmatch(reference)
            or _SECRET_LITERAL.search(reference)
            or ".." in reference.split("/")
            or any(len(part) > 64 for part in reference.split("/"))
        ):
            raise rejected(
                "secrets: reference must be a safe ref/ path, not a secret value"
            )
        if backend == "doppler":
            if set(entry) != {"backend", "reference", "project", "config"}:
                raise rejected("secrets: doppler requires project and config")
            for key in ("project", "config"):
                if not isinstance(entry[key], str) or not _SLUG.fullmatch(entry[key]):
                    raise rejected(
                        "secrets: project and config must be lowercase slugs"
                    )
        elif set(entry) != {"backend", "reference"}:
            raise rejected("secrets: unexpected provider fields")
        clean[provider] = dict(entry)
    return clean


@dataclass(frozen=True)
class QueueProviderPolicy:
    """Immutable policy derived from one validated configuration snapshot."""

    instances: tuple[str, ...]
    caps: Mapping[str, int]
    caps_enabled: bool
    fingerprint: str


def _check_queue_providers(value):
    try:
        if (
            type(value) is not dict
            or any(type(key) is not str for key in value)
            or set(value) - {"instances", "caps"}
        ):
            raise rejected("queue_providers: invalid table or keys")
        instances = value.get("instances", [])
        if type(instances) is not list or len(instances) > 64:
            raise rejected("queue_providers: invalid instance list")
        if any(
            type(item) is not str or not _SLUG.fullmatch(item) for item in instances
        ):
            raise rejected("queue_providers: invalid instance slug")
        if len(set(instances)) != len(instances):
            raise rejected("queue_providers: duplicate instance")
        caps = value.get("caps", {})
        if type(caps) is not dict:
            raise rejected("queue_providers: caps must be a table")
        if any(type(key) is not str or key not in instances for key in caps):
            raise rejected("queue_providers: unknown capped instance")
        if any(type(cap) is not int or not 0 <= cap <= 1000 for cap in caps.values()):
            raise rejected("queue_providers: invalid cap")
        return {"instances": list(instances), "caps": dict(caps)}
    except ContractError as error:
        if (
            type(error) is ContractError
            and type(error.code) is int
            and error.code == 3
            and len(error.args) == 1
            and type(error.args[0]) is str
            and error.args[0]
            in {
                "queue_providers: invalid table or keys",
                "queue_providers: invalid instance list",
                "queue_providers: invalid instance slug",
                "queue_providers: duplicate instance",
                "queue_providers: caps must be a table",
                "queue_providers: unknown capped instance",
                "queue_providers: invalid cap",
            }
        ):
            raise error from None
        raise rejected("queue_providers: invalid table or keys") from None
    except BaseException:  # noqa: BLE001 - boundary must hide unexpected exception details
        raise rejected("queue_providers: invalid table or keys") from None


def queue_providers(cfg):
    """Build a policy from a validated snapshot without reading configuration again."""
    section = cfg["queue_providers"]
    instances = tuple(section["instances"])
    caps = dict(section["caps"])
    canonical = json.dumps(
        ["queue-providers-v1", sorted(instances), sorted(caps.items())],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    return QueueProviderPolicy(
        instances,
        caps.keys().mapping,
        bool(caps),
        hashlib.sha256(canonical).hexdigest(),
    )


_CUSTOM_TABLES = {
    "routing",
    "secrets",
    "queue_providers",
    "pool_guard",
    "context_rot",
    "router",
    "dlp",
    "budgets",
}


def parse(text, *, dispatch_defaults=True):
    """Validate configuration text and return a dict of tables. Raises ContractError."""
    return _validate_config(_parse_toml(text), dispatch_defaults=dispatch_defaults)


def _parse_toml(text):
    if not isinstance(text, str):
        raise rejected("input must be text")
    check_size(text, MAX_BYTES)
    check_text(text)
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise rejected("configuration is not valid TOML") from None

    return raw


def _validate_config(raw, *, dispatch_defaults, standalone=False):
    for name, value in raw.items():
        if name in SCHEMA:
            if not isinstance(value, dict):
                raise rejected(f"{name}: must be a table")
        elif name not in _CUSTOM_TABLES and name not in SCHEMA[""]:
            raise rejected("unknown key or table")
    for table, keys in SCHEMA.items():
        section = raw if table == "" else raw.get(table, {})
        for key in section:
            if table == "" and (key in SCHEMA or key in _CUSTOM_TABLES):
                continue
            if key not in keys:
                raise rejected("unknown key")

    out = {}
    for table, keys in SCHEMA.items():
        if standalone and table not in ("", "pace_guard"):
            continue
        section = raw if table == "" else raw.get(table, {})
        clean = {}
        for key, kind in keys.items():
            if key not in section:
                if key in REQUIRED.get(table, []):
                    raise rejected(f"{key}: required")
                if key in DEFAULTS.get(table, {}) and not (
                    table == "dispatch"
                    and key in ("limit", "max_seconds")
                    and not dispatch_defaults
                ):
                    default_val = DEFAULTS[table][key]
                    if isinstance(default_val, list):
                        clean[key] = list(default_val)
                    elif isinstance(default_val, dict):
                        clean[key] = {
                            k: list(v) if isinstance(v, list) else v
                            for k, v in default_val.items()
                        }
                    else:
                        clean[key] = default_val
                continue
            clean[key] = _check_value(kind, section[key])
        if table == "":
            out.update(clean)
        else:
            out[table] = clean
    pace = out["pace_guard"]
    if pace.get("pace_file") and os.path.realpath(
        pace["pace_file"]
    ) == os.path.realpath(pace["log_path"]):
        raise rejected("pace_guard: pace_file and log_path must differ")
    thresholds = [pace[k + "_threshold"] for k in ("shift", "lean", "hard", "lockdown")]
    if thresholds != sorted(thresholds) or len(set(thresholds)) != 4:
        raise rejected("pace_guard: thresholds must increase")
    if standalone:
        out["router"] = _check_router(raw["router"])
        return out
    for table, defaults in DEFAULTS.items():
        if table not in out:
            out[table] = dict(defaults)
    if "merge_watch" in raw:
        watch = out["merge_watch"]
        if not {"gate", "method", "forge_cli", "required_checks"} <= watch.keys():
            raise rejected("merge_watch: required setting missing")
        if watch["gate_files"]:
            if any(
                not any(
                    _normalized_relative_path(path)
                    == _normalized_relative_path(protected)
                    or (
                        protected.endswith("/")
                        and (
                            _normalized_relative_path(protected) == "."
                            or _normalized_relative_path(path).startswith(
                                _normalized_relative_path(protected) + "/"
                            )
                        )
                    )
                    for protected in watch["protect_paths"]
                )
                for path in watch["gate_files"]
            ):
                raise rejected("merge_watch: gate files must be protected")
            for key, default in (
                ("grammar_interpreters", ["python3", "bash"]),
                ("grammar_flags", ["-e"]),
                ("grammar_setup_installers", []),
                ("grammar_max_bytes", 65536),
                ("grammar_max_lines", 2000),
            ):
                watch.setdefault(key, default)
        if watch["gate"] not in watch["required_checks"]:
            raise rejected("merge_watch: gate must be required")
    if out["digest"]["threshold_bytes"] > out["digest"]["max_output_bytes"]:
        raise rejected("digest: threshold_bytes must not exceed max_output_bytes")
    local = out["local_model"]
    if not local["model"] and any("model" not in node for node in local["nodes"]):
        raise rejected("local_model: each node must specify or inherit a model")
    for node in [local, *local["nodes"]]:
        path = node.get("unload_path", local["unload_path"])
        if path and not valid_unload_path(path, node.get("model", local["model"])):
            raise rejected("local_model: unload_path must target the configured model")
    # `enabled`, `endpoint` and `allow_cleartext` are not used from a file (shit/local_model.py `resolve`), so
    # a file that sets `enabled = true` without an endpoint is accepted here and ignored by the digest.
    # One byte is at least one token, so a byte cap under the window minus the reply can never overflow it.
    if local["max_prompt_bytes"] > local["context_tokens"] - local["max_output_tokens"]:
        raise rejected("local_model: max_prompt_bytes does not fit the context window")
    if out["idle"]["source"] == "file" and "ready_file" not in out["idle"]:
        raise rejected("idle: ready_file is required when source is file")
    if out["idle"]["source"] == "file" and out["idle"]["dispatch"]:
        raise rejected("idle: dispatch requires source queue")
    dc = out["dispatch_check"]
    if dc["issue_lookup"] == "file" and "issue_file" not in dc:
        raise rejected(
            "dispatch_check: issue_file is required when issue_lookup is file"
        )
    allowed_model_scopes = {"*", *dc["clients"], *dc["worker_kinds"]}
    if any(scope not in allowed_model_scopes for scope in dc["allowed_models"]):
        raise rejected(
            "dispatch_check: allowed_models key must be *, a client, or a worker kind"
        )
    cap_scopes = {"*", *dc["worker_kinds"]}
    if any(scope not in cap_scopes for scope in dc["require_capabilities"]):
        raise rejected(
            "dispatch_check: require_capabilities key must be * or a worker kind"
        )
    out["queue_providers"] = _check_queue_providers(raw.get("queue_providers", {}))
    out["secrets"] = _check_secrets(raw.get("secrets", {}))
    out["routing"] = _check_routing(raw.get("routing", {}))
    from .context_rot import validate_config

    out["router"] = _check_router(raw.get("router", {}), out["routing"]["cyber_model"])

    try:
        out["context_rot"] = validate_config(raw.get("context_rot", {}))
    except ValueError:
        raise rejected("context_rot: invalid monitor settings") from None
    if "pool_guard" in raw:
        out["pool_guard"] = _check_pool_guard(raw["pool_guard"])
    if "dlp" in raw:
        known_nodes = (
            frozenset(node["id"] for node in local["nodes"]) if local["nodes"] else None
        )
        out["dlp"] = _check_dlp(raw["dlp"], known_local_nodes=known_nodes)
    if "budgets" in raw:
        out["budgets"] = _check_budgets(raw["budgets"])
    return out


def check_host(value):
    """Validate a `[tracker] host` value on its own (used when a request plan carries the host)."""
    return _check_value("host", value)


def read_in(project, name="config.toml", *, dispatch_defaults=True):
    """Validated settings from a file below the project's validated root, or None when the file is absent.

    The file is read from the root handle (no link followed), never by a path built from the root."""
    data = project.root_read(name, MAX_BYTES)
    return (
        None
        if data is None
        else parse(decode(data), dispatch_defaults=dispatch_defaults)
    )


def read(path, base=None):
    """Read at most MAX_BYTES + 1 bytes from a regular file (no symlink, no FIFO) and validate it."""
    data = read_bounded(path, MAX_BYTES, base)
    return parse(decode(data))


def _check_router(raw, cyber_model=None):
    from .router import validate_router

    try:
        return validate_router(raw, cyber_model=cyber_model)
    except ValueError:
        raise rejected("router: invalid settings") from None


def read_router(path, base=None):
    """Read one bounded snapshot of a standalone [router] or a full project file."""
    raw = _parse_toml(decode(read_bounded(path, MAX_BYTES, base)))
    standalone = "router" in raw and raw.keys() <= {
        "router",
        "pace_guard",
        "schema_version",
    }
    if standalone:
        raw.setdefault("schema_version", 1)
    settings = _validate_config(raw, dispatch_defaults=True, standalone=standalone)
    return {key: settings[key] for key in ("router", "pace_guard")}
