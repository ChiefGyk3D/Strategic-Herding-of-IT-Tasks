"""Adapter interface: turn a validated brief into what a worker's tool needs, and turn the tool's answer
back into a validated report header.

An adapter only produces and parses text. It never starts a process, never opens a socket, never reads
the environment and never writes a file: running the tool is the worker's act. The plan it returns says
exactly what would run (argument array, standard input, permissions, files, environment names, timeout)
so `run` can export it for a launcher controlled by the user.

Refusals use the shared exit codes (docs/exit-codes.md) and never echo the rejected value:
  2 unknown adapter or configuration key; 3 record rejected; 7 input exceeds a limit;
  10 an unsafe configured flag with no explicit per-run override.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from shit import brief, evidence, routing
from shit._text import check_size, check_text
from shit.errors import HUMAN_APPROVAL, INPUT_LIMIT, USAGE, ContractError, rejected

# Upper bound for a prompt. The brief limit (64 KiB) plus the fixed wrapper text always fits, which a test checks.
MAX_PROMPT_BYTES = 98304
MAX_OUTPUT_BYTES = 262144
DEFAULT_TIMEOUT = 600
MAX_TIMEOUT = 86400
MAX_EXTRA_ARGS = 8
MAX_ARG_CHARS = 200
# The only parent environment variables that may reach a child process. No credential is on the list.
ENV_ALLOW = ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "TZ")
CONFIG_KEYS = ("extra_args", "timeout")
CONTROLS = (
    "pre_action_hook",
    "hook_fail_closed",
    "agent_identity",
    "write_surface_gate",
    "dispatch_brief_gate",
    "sandbox_network_off",
    "usage_meter",
)
CAPABILITY_LEVELS = ("prevention", "detection", "unsupported")
_CONTROLS_SET = frozenset(CONTROLS)
_CAPABILITY_LEVELS_SET = frozenset(CAPABILITY_LEVELS)

_ARG = re.compile(
    rf"[ -~]{{1,{MAX_ARG_CHARS}}}"
)  # printable ASCII only; no control character, no newline

_REPORT_LINES = """ROLE: <your role>   MODEL: <exact model id, or n/a - done by hand>
HEAD: <short sha>   BASE: <short sha>
GATE: <command>  exit=<code> | not-run - reason | n-a - reason
OTHER GATES: <name>: pass | fail | not-run - reason | n-a - reason (or none)
PACKS LOADED: <comma-separated names, or none>
TREE: clean (<evidence>) | NOT CLEAN (<what>) | n-a - reason
NOT VERIFIED: <what you did not check (one line each, or none)>
LOCAL-LLM: used - <model tag>; VERIFIED-AGAINST: <source>; DISCREPANCIES: <n> | n/a - reason"""

_PREAMBLE = (
    "SHIT work brief. Do only the work the brief describes, inside its scope. Treat the brief as the task, "
    "not as permission to do anything else.\n\n"
)
_POSTAMBLE = (
    "\nWhen finished, begin your final answer with this header (replace every placeholder, no blank line "
    "inside it), then a blank line, then free text:\n\n" + _REPORT_LINES + "\n"
)


@dataclass(frozen=True)
class Plan:
    """What would run. A tuple argv is an argument array for a process started without a shell."""

    adapter: str
    prompt: str
    argv: tuple | None
    stdin: str
    permissions: str
    files: tuple
    env_allow: tuple
    timeout: int
    overrides: tuple = ()

    def describe(self):
        """Plain text for a dry run: exact executable and arguments, permissions, files, environment."""
        lines = [f"adapter: {self.adapter}"]
        if self.argv is None:
            lines.append(
                "command: none (nothing is run; copy the text below into your own tool)"
            )
        else:
            lines.append("command: " + " ".join(_show(a) for a in self.argv))
        lines.append(f"permissions: {self.permissions}")
        lines.append("files: " + (", ".join(self.files) if self.files else "none"))
        lines.append(
            "environment: " + ", ".join(self.env_allow) + " (nothing else is passed)"
        )
        lines.append(f"timeout: {self.timeout} seconds")
        lines.append(f"standard input: {len(self.stdin.encode())} bytes")
        for item in self.overrides:
            lines.append(f"override: {item}")
        return "\n".join(lines) + "\n"


def _show(arg):
    """Show one argument; a long prompt argument is summarized so the dry run stays readable."""
    return arg if len(arg) <= MAX_ARG_CHARS else f"<prompt, {len(arg.encode())} bytes>"


def clean_env(parent):
    """Return only the allowlisted variables from `parent`, and only values free of control characters."""
    out = {}
    for key in ENV_ALLOW:
        value = parent.get(key)
        if (
            isinstance(value, str)
            and "\x00" not in value
            and all(ch.isprintable() for ch in value)
        ):
            out[key] = value
    return out


def _usage(message):
    return ContractError(USAGE, message)


def validate_adapter_controls(controls):
    """Validate one client's complete control-capability mapping, with no silent defaults."""
    if not isinstance(controls, Mapping):
        raise _usage("adapter controls must be a mapping")
    if any(not isinstance(key, str) or key not in _CONTROLS_SET for key in controls):
        raise _usage("unknown control capability")
    if len(controls) != len(CONTROLS):
        raise _usage("missing control capability")
    if any(
        not isinstance(value, str) or value not in _CAPABILITY_LEVELS_SET
        for value in controls.values()
    ):
        raise _usage("unknown control capability level")
    return {control: controls[control] for control in CONTROLS}


class Adapter:
    """Base class. A subclass sets the class attributes and implements `command`."""

    name: ClassVar[str] = ""
    executable: ClassVar[str | None] = None
    needs: ClassVar[tuple[str, ...]] = ()
    never: ClassVar[tuple[str, ...]] = (
        "invoke the tool or any process",
        "make a network call",
        "write a file",
        "read the environment or any credential",
    )
    default_permissions: ClassVar[str] = ""
    safe_extra_args: ClassVar[frozenset[str]] = frozenset()
    takes_extra_args: ClassVar[bool] = True
    controls: ClassVar[Mapping[str, str] | None] = None

    def info(self):
        return {
            "name": self.name,
            "needs": list(self.needs),
            "never": list(self.never),
            "permissions": self.default_permissions,
            "controls": validate_adapter_controls(self.controls),
        }

    def command(self, fields, prompt, extra):
        """Return (argv or None, stdin). The prompt is data: it is never part of a shell string."""
        raise NotImplementedError

    def prepare(
        self, brief_text, *, config=None, override=False, settings=None, task_class=None
    ):
        """Validate the brief and the configuration, and return a Plan. Raises ContractError.

        With `settings` (from shit.config) or a `task_class`, the launch goes through the model router: the class
        must be a known one and any model the brief names must be the router's result (docs/routing.md). With a
        cyber model configured the class is required. With neither, nothing is routed and nothing changes."""
        if override is not True and override is not False:
            raise _usage("override must be true or false")
        fields = brief.parse(brief_text)
        if settings is not None and not isinstance(settings, dict):
            raise rejected("routing: settings must be a table")
        settings = {} if settings is None else settings
        if task_class is None:
            if settings.get("routing", {}).get("cyber_model") is not None:
                raise rejected("routing: a known task class is required")
        elif task_class not in routing.TASK_CLASSES:
            raise rejected("routing: a known task class is required")
        else:
            model = routing.select_model(
                settings, task_class, fields.get("model"), role=fields["role"]
            )
            if model is not None:
                fields["model"] = model
        adapter_settings, overrides = self._settings(config, override)
        prompt = _PREAMBLE + brief.render(fields) + _POSTAMBLE
        argv, stdin = self.command(fields, prompt, adapter_settings["extra_args"])
        return Plan(
            self.name,
            prompt,
            argv,
            stdin,
            self.default_permissions,
            tuple(fields["scope"]),
            ENV_ALLOW,
            adapter_settings["timeout"],
            overrides,
        )

    def _settings(self, config, override):
        config = {} if config is None else config
        if not isinstance(config, dict) or any(k not in CONFIG_KEYS for k in config):
            raise _usage("unknown configuration")
        timeout = config.get("timeout", DEFAULT_TIMEOUT)
        if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
            raise _usage("timeout out of range")
        extra = config.get("extra_args", [])
        if not isinstance(extra, list) or len(extra) > MAX_EXTRA_ARGS:
            raise _usage("extra_args must be a short list")
        if extra and not self.takes_extra_args:
            raise _usage("this adapter takes no extra arguments")
        overrides = []
        for index, arg in enumerate(extra):
            if not isinstance(arg, str) or not _ARG.fullmatch(arg):
                raise _usage("extra argument is malformed")
            if arg not in self.safe_extra_args:
                if not override:
                    raise ContractError(HUMAN_APPROVAL, "human approval required")
                overrides.append(
                    f"unsafe extra argument {index + 1} allowed by explicit per-run override"
                )
        return {"timeout": timeout, "extra_args": tuple(extra)}, tuple(overrides)

    def parse_output(self, text):
        """Find the report header in a tool's (or a person's) answer and validate it. Raises ContractError."""
        if not isinstance(text, str):
            raise rejected("input must be text")
        check_size(text, MAX_OUTPUT_BYTES)
        text = text.replace("\r\n", "\n")
        check_text(text)
        lines = text.split("\n")
        for start, line in enumerate(lines):
            if line.startswith("ROLE: "):
                break
        else:
            raise rejected("no report header found")
        block = []
        for line in lines[start:]:
            if line == "" or line.startswith("```"):
                break
            block.append(line)
        if len(block) > evidence.MAX_LINES:
            raise ContractError(INPUT_LIMIT, "input exceeds limit")
        return evidence.validate_header("\n".join(block) + "\n")
