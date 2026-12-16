"""Codex adapter: argument array for `codex exec`, brief on standard input (the `-` argument).

Default is the read-only sandbox. Nothing here starts the tool. Flags follow the vendor's command-line
reference at the time of writing; check them with `codex exec --help`.
"""

from types import MappingProxyType

from shit.adapters.base import Adapter


class CodexAdapter(Adapter):
    name = "codex"
    executable = "codex"
    needs = ("the codex command installed by the worker", "a brief file that passes the brief contract")
    default_permissions = "read-only sandbox (no writes, no network from the tool's sandbox)"
    safe_extra_args = frozenset({"--skip-git-repo-check"})
    controls = MappingProxyType(
        {
            "pre_action_hook": "unsupported",
            "hook_fail_closed": "unsupported",
            "agent_identity": "detection",
            "write_surface_gate": "prevention",
            "dispatch_brief_gate": "detection",
            "sandbox_network_off": "prevention",
            "usage_meter": "detection",
        }
    )

    def command(self, fields, prompt, extra):
        argv = ["codex", "exec", "--sandbox", "read-only"]
        if "model" in fields:
            argv += ["--model", fields["model"]]
        argv += list(extra)
        argv.append("-")
        return tuple(argv), prompt
