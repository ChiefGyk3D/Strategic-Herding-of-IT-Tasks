"""Optional adapters between a SHIT brief and a worker's tool (issue #12).

Adapters are chosen by configuration, one per worker, and never required: a brief and a report header
work by hand. `get(name)` finds one, `names()` lists them, `doctor()` describes each (what it needs and
what it never does).
"""

from collections.abc import Mapping

from shit.adapters.antigravity import AntigravityAdapter
from shit.adapters.base import (
    CAPABILITY_LEVELS,
    CONTROLS,
    Adapter,
    Plan,
    clean_env,
    validate_adapter_controls,
)
from shit.adapters.claude import ClaudeAdapter
from shit.adapters.codex import CodexAdapter
from shit.adapters.copilot import CopilotAdapter
from shit.adapters.prompt import PromptAdapter
from shit.errors import USAGE, ContractError


def _build_registry(items):
    registry = {}
    for adapter in items:
        if (
            not isinstance(adapter, Adapter)
            or not isinstance(adapter.name, str)
            or not adapter.name
            or adapter.name in registry
        ):
            raise ContractError(USAGE, "invalid adapter registration")
        validate_adapter_controls(adapter.controls)
        registry[adapter.name] = adapter
    return registry


_REGISTRY = _build_registry(
    (
        AntigravityAdapter(),
        ClaudeAdapter(),
        CodexAdapter(),
        CopilotAdapter(),
        PromptAdapter(),
    )
)

__all__ = [
    "CAPABILITY_LEVELS",
    "CONTROLS",
    "Adapter",
    "Plan",
    "capabilities",
    "clean_env",
    "doctor",
    "get",
    "names",
    "validate_capabilities",
]


def names():
    return sorted(_REGISTRY)


def get(name):
    if not isinstance(name, str) or name not in _REGISTRY:
        raise ContractError(USAGE, "unknown adapter")
    return _REGISTRY[name]


def validate_capabilities(table):
    """Validate a per-client capability table strictly, with no silent defaults."""
    if not isinstance(table, Mapping) or not table:
        raise ContractError(USAGE, "capability table must be a non-empty mapping")
    if any(not isinstance(client, str) or client not in _REGISTRY for client in table):
        raise ContractError(USAGE, "unknown adapter")
    return {
        client: validate_adapter_controls(table[client]) for client in sorted(table)
    }


def capabilities(overrides=None):
    """Return validated control capabilities for every adapter, with optional strict overrides."""
    table = {
        name: validate_adapter_controls(_REGISTRY[name].controls) for name in names()
    }
    if overrides is not None:
        table.update(validate_capabilities(overrides))
    return table


def doctor():
    """Self-description of every adapter, in name order."""
    return [_REGISTRY[n].info() for n in names()]
