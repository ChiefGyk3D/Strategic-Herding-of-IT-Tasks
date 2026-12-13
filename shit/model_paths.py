"""Registry of package code paths that send untrusted text to a model.

The one row is the optional local model client (issue #25). Everything else in this edition prepares text
and command plans and does not invoke a model, launch a process or open a network connection. Any future
call site must add one row here.
"""

from dataclasses import dataclass

CLOSED = "CLOSED"
OPEN = "OPEN"


@dataclass(frozen=True)
class ModelPath:
    """One exact function where untrusted text can cross a model boundary."""

    id: str
    module: str
    function: str
    trigger: str
    untrusted_inputs: tuple[str, ...]
    model_kind: str
    tools: bool
    write: bool
    secrets: bool
    guard: str
    status: str
    reason: str


MODEL_PATHS: tuple[ModelPath, ...] = (
    ModelPath(
        id="local-model-generate",
        module="shit.local_model",
        function="_post",
        trigger="`shit digest` in mode local with [local_model] enabled, only for output that is digested",
        untrusted_inputs=("captured command output as framed by the digest wrapper",),
        model_kind="self-hosted Ollama-compatible endpoint set in configuration",
        tools=False,
        write=False,
        secrets=False,
        guard=(
            "off by default; prompt capped and privacy-scanned before sending; no proxy, redirect or "
            "credential; deadline and byte caps; reply parsed by shit.modelout (parse_json_reply and "
            "bounded_text) and printed only inside the digest frame; any failure falls back to the "
            "deterministic digest"
        ),
        status=CLOSED,
        reason="text-in text-out only; no tools, no writes, no secrets; docs/design/local-model-tier.md",
    ),
)
