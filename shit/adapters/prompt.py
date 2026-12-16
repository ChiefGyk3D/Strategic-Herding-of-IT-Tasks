"""Paste-in adapter: for a worker with no AI tool, or a managed computer where none may be installed.

It renders the brief as one bounded block of plain text to copy, and parses a pasted answer. It has no
command at all, so there is nothing to run and nothing to send.
"""

from types import MappingProxyType

from shit.adapters.base import Adapter


class PromptAdapter(Adapter):
    name = "prompt"
    executable = None
    needs = ("a brief file that passes the brief contract", "a person to copy the text and paste the answer back")
    default_permissions = "none (text only; the adapter has no command)"
    takes_extra_args = False
    controls = MappingProxyType(
        {
            "pre_action_hook": "unsupported",
            "hook_fail_closed": "unsupported",
            "agent_identity": "unsupported",
            "write_surface_gate": "unsupported",
            "dispatch_brief_gate": "detection",
            "sandbox_network_off": "unsupported",
            "usage_meter": "unsupported",
        }
    )

    def command(self, fields, prompt, extra):
        return None, ""
