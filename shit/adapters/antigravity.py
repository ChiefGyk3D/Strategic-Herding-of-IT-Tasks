"""Antigravity adapter: argument array for `agy` in plan mode with sandbox enabled.

Non-interactive print mode passes `--mode plan`, `--sandbox`, and `--output-format text`, with the brief as
one `-p` argument and standard input empty (verified on Antigravity CLI 1.5.31, where headless `--sandbox`
defaults to false and `-p` reads its value from the argument rather than stdin). The prompt is a single
array element that always starts with fixed text, so it is never empty and cannot be read as a flag.
Nothing here starts the tool. Check flags with `agy --help`.
"""

from types import MappingProxyType

from shit.adapters.base import Adapter


class AntigravityAdapter(Adapter):
    name = "antigravity"
    executable = "agy"
    needs = (
        "the agy command installed by the worker",
        "a brief file that passes the brief contract",
    )
    default_permissions = (
        "plan mode with terminal sandbox enabled "
        "(read and propose only; no auto-edits, no unlisted network)"
    )
    safe_extra_args = frozenset({"--disable-slash-commands"})
    controls = MappingProxyType(
        {
            "pre_action_hook": "prevention",
            "hook_fail_closed": "detection",
            "agent_identity": "prevention",
            "write_surface_gate": "prevention",
            "dispatch_brief_gate": "prevention",
            "sandbox_network_off": "prevention",
            "usage_meter": "detection",
        }
    )

    def command(self, fields, prompt, extra):
        argv = ["agy", "--mode", "plan", "--sandbox", "--output-format", "text"]
        if "model" in fields:
            argv += ["--model", fields["model"]]
        argv += list(extra)
        argv += ["-p", prompt]
        return tuple(argv), ""
