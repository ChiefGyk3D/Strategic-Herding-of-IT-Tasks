# SPDX-License-Identifier: Apache-2.0
"""Pure configuration, verdict judging, and protocol formatting for the fail-closed hook wrapper (#343).

This module performs no process execution and no network I/O (see tests/test_hostile.py H-29d and H-29f).
The executable process-launching wrapper lives outside the package in scripts/failclosed_run.py.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .gate_preflight import handoff
from .trust import unsafe_write

FALLBACK_DENY_EXIT = 2
DENY_PREFIX = "shit fail-closed: denied: "
_ASK_HANDOFF = json.dumps(handoff("no-handler"))
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_CLIENTS = 64
MAX_GUARD_ARGS = 128
MAX_PASS_ENV = 64
POLICY_CATEGORIES = frozenset(
    {"git-credential-helper-unallowlisted", "worktree-policy-denied"}
)
DIAGNOSTIC_CATEGORIES = POLICY_CATEGORIES | frozenset(
    {
        "hook-denied",
        "hook-missing",
        "hook-not-executable",
        "hook-unsafe-path",
        "hook-timeout",
        "hook-invalid-json",
        "hook-invalid-answer",
        "hook-no-answer",
        "hook-no-decision",
        "hook-failed",
        "hook-closed-stdin",
        "hook-output-limit",
        "wrapper-event-timeout",
        "wrapper-event-limit",
        "wrapper-terminated",
        "wrapper-write-failed",
        "wrapper-failed",
        "wrapper-invalid-settings",
    }
)
_HOOK_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")

DEFAULT_TIMEOUT = 25.0
CLIENT_HOOK_TIMEOUT = 600.0
DEFAULT_TIMEOUT_CEILING = CLIENT_HOOK_TIMEOUT - 30.0
ANTIGRAVITY_DEFAULT_TIMEOUT = 10.0
ANTIGRAVITY_TIMEOUT_CEILING = 120.0
MAX_CONFIG_TIMEOUT_CEILING = 3600.0
WRITE_GRACE = 5.0
DENY_WRITE_GRACE = 1.0

DENY_FORMATS = frozenset({"stderr", "antigravity_json", "claude_json"})
STDOUT_DENY_FORMATS = frozenset({"antigravity_json", "claude_json"})
ALLOW_FORMATS = frozenset({"passthrough", "antigravity_json"})
ALLOW_OBJECT = json.dumps({"decision": "allow"}) + "\n"

# Fields that make fail-open clients mark a hook as failed and run the tool anyway.
UNSUPPORTED_ALLOW_KEYS = ("continue", "stopReason", "suppressOutput")
# An allow answer uses only these fields; anything else (such as an error object) is denied.
ALLOW_KEYS = frozenset({"hookSpecificOutput", "systemMessage"})
HOOK_ALLOW_KEYS = frozenset(
    {
        "hookEventName",
        "permissionDecision",
        "permissionDecisionReason",
        "updatedInput",
        "additionalContext",
    }
)

ENV_ALLOW_EXACT = frozenset(
    {
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "TERM",
        "TZ",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    }
)
ENV_ALLOW_PREFIXES = ("LC_",)
ENV_FORBIDDEN_PREFIXES = ("LD_", "DYLD_", "PYTHON")

_CONFIG_KEYS = frozenset(
    {
        "schema_version",
        "default_timeout",
        "silent_allow",
        "guard",
        "pass_env",
        "diagnostic_hooks",
        "diagnostic_categories",
        "clients",
    }
)
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_CLIENT_KEYS = frozenset(
    {
        "deny_exit",
        "deny_format",
        "allow_format",
        "timeout_ceiling",
        "default_timeout",
        "silent_allow",
    }
)
_REQUIRED_CLIENT_KEYS = frozenset(
    {"deny_exit", "deny_format", "allow_format", "timeout_ceiling"}
)
_CLIENT_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
try:
    _DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    _CONFIG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
except AttributeError:
    # Import remains safe on platforms without descriptor-relative Unix opens.
    _DIR_OPEN_FLAGS = _CONFIG_OPEN_FLAGS = None


class Denied(Exception):
    """The guard or wrapper rejected the call; `reason` is the fixed diagnostic detail."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class PartialWriteError(Denied):
    """A stdout write failed after sending at least one byte, so stdout already holds partial output."""


@dataclass(frozen=True)
class ClientProfile:
    """Protocol and timeout settings for one AI client."""

    name: str
    deny_exit: int
    deny_format: str
    allow_format: str
    timeout_ceiling: float
    default_timeout: float | None = None
    silent_allow: bool | None = None


@dataclass(frozen=True)
class WrapperConfig:
    """Validated fail-closed wrapper configuration."""

    clients: dict[str, ClientProfile]
    default_timeout: float | None = None
    silent_allow: bool = False
    guard: tuple[str, ...] = ()
    pass_env: tuple[str, ...] = ()
    diagnostic_hooks: tuple[str, ...] = ()
    diagnostic_categories: frozenset[str] = DIAGNOSTIC_CATEGORIES


@dataclass(frozen=True)
class ParsedInvocation:
    """Resolved wrapper options for one hook run."""

    profile: ClientProfile
    timeout: float
    silent_allow: bool
    guard: tuple[str, ...]
    pass_env: tuple[str, ...] = ()


CODEX_PROFILE = ClientProfile(
    name="codex",
    deny_exit=2,
    deny_format="stderr",
    allow_format="passthrough",
    timeout_ceiling=DEFAULT_TIMEOUT_CEILING,
    default_timeout=DEFAULT_TIMEOUT,
)
ANTIGRAVITY_PROFILE = ClientProfile(
    name="antigravity",
    deny_exit=0,
    deny_format="antigravity_json",
    allow_format="antigravity_json",
    timeout_ceiling=ANTIGRAVITY_TIMEOUT_CEILING,
    default_timeout=ANTIGRAVITY_DEFAULT_TIMEOUT,
)
CLAUDE_JSON_FALLBACK_PROFILE = ClientProfile(
    name="claude_json",
    deny_exit=0,
    deny_format="claude_json",
    allow_format="passthrough",
    timeout_ceiling=DEFAULT_TIMEOUT_CEILING,
    default_timeout=DEFAULT_TIMEOUT,
)
DEFAULT_CLIENTS: dict[str, ClientProfile] = {
    "codex": CODEX_PROFILE,
    "antigravity": ANTIGRAVITY_PROFILE,
}


def default_config() -> WrapperConfig:
    """Return a fresh copy of the built-in default configuration."""
    return WrapperConfig(clients=dict(DEFAULT_CLIENTS))


def fallback_profile_for_protocol(deny_protocol: str) -> ClientProfile | None:
    """Return a fallback profile matching an install-time `--deny-protocol` value."""
    if deny_protocol == "stderr":
        return CODEX_PROFILE
    if deny_protocol == "antigravity_json":
        return ANTIGRAVITY_PROFILE
    if deny_protocol == "claude_json":
        return CLAUDE_JSON_FALLBACK_PROFILE
    return None


def deny_line(
    reason: str, config: WrapperConfig | None = None, guard: tuple[str, ...] = ()
) -> str:
    """Select only known categories and explicitly published configured names."""
    # Clients parse the entire handoff as JSON, even when hook names are enabled.
    if reason == _ASK_HANDOFF:
        return DENY_PREFIX + _ASK_HANDOFF
    category = reason if reason in DIAGNOSTIC_CATEGORIES else "wrapper-invalid-settings"
    if config is not None:
        if category not in config.diagnostic_categories:
            category = "hook-denied"
        if guard and guard == config.guard:
            name = os.path.basename(config.guard[0])
            if name in config.diagnostic_hooks and _HOOK_NAME.fullmatch(name):
                category += f" hook={name}"
    return DENY_PREFIX + category


def deny_stdout(
    profile: ClientProfile,
    reason: str,
    config: WrapperConfig | None = None,
    guard: tuple[str, ...] = (),
) -> str | None:
    """Return the stdout payload for a denial under `profile`, or None for stderr-only clients."""
    line = deny_line(reason, config, guard)
    if profile.deny_format == "stderr":
        return None
    if profile.deny_format == "antigravity_json":
        return json.dumps({"decision": "deny", "reason": line}) + "\n"
    if profile.deny_format == "claude_json":
        payload = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": line,
            }
        }
        return json.dumps(payload) + "\n"
    return None


def deny_exit_code(profile: ClientProfile, *, delivered: bool = True) -> int:
    """Return the exit code for a denial, refusing to exit 0 if a stdout deny was not delivered."""
    if profile.deny_format in STDOUT_DENY_FORMATS and not delivered:
        return profile.deny_exit if profile.deny_exit != 0 else FALLBACK_DENY_EXIT
    return profile.deny_exit


def format_allow_output(profile: ClientProfile, judged_text: str) -> str:
    """Format an allow answer for `profile`."""
    if profile.allow_format == "antigravity_json":
        return ALLOW_OBJECT
    return judged_text


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys because parsers disagree on first-wins versus last-wins."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    """Reject NaN and Infinity because strict JSON clients fail on them and may fail open."""
    raise ValueError(name)


def _check_structured_value(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Validate UTF-8 strings, finite floats, and nesting depth iteratively without recursion."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("nesting depth exceeded")
        kind = type(current)
        if kind is str:
            current.encode("utf-8")
        elif kind is float:
            if not math.isfinite(current):
                raise ValueError("non-finite float")
        elif kind is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise ValueError("non-string key")
                key.encode("utf-8")
                stack.append((item, depth + 1))
        elif kind is list:
            for item in current:
                stack.append((item, depth + 1))


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        return None


def _check_positive_timeout(value: Any, ceiling: float, label: str) -> float:
    if type(value) not in (int, float):
        raise Denied(f"the wrapper config {label} must be a number")
    num = float(value)
    if not math.isfinite(num) or not 0 < num <= ceiling:
        raise Denied(
            f"the wrapper config {label} must be above 0 and at most {ceiling:g}"
        )
    return num


def _check_guard_argv(value: Any) -> tuple[str, ...]:
    if type(value) is not list or not 1 <= len(value) <= MAX_GUARD_ARGS:
        raise Denied("the wrapper config guard must be a non-empty list of arguments")
    items: list[str] = []
    for index, item in enumerate(value):
        if type(item) is not str or "\x00" in item:
            raise Denied("the wrapper config guard arguments must be text without NUL")
        try:
            item.encode("utf-8")
        except UnicodeError:
            raise Denied(
                "the wrapper config guard arguments must be valid UTF-8"
            ) from None
        if index == 0 and not os.path.isabs(item):
            raise Denied("hook-unsafe-path")
        items.append(item)
    return tuple(items)


def _check_pass_env(value: Any) -> tuple[str, ...]:
    if type(value) is not list or len(value) > MAX_PASS_ENV:
        raise Denied("the wrapper config pass_env must be a bounded list of names")
    seen: set[str] = set()
    items: list[str] = []
    for item in value:
        if type(item) is not str or not _ENV_NAME_RE.fullmatch(item):
            raise Denied("the wrapper config pass_env contains an invalid name")
        if item.upper().startswith(ENV_FORBIDDEN_PREFIXES):
            raise Denied("the wrapper config pass_env contains a forbidden name")
        if item in seen:
            raise Denied("the wrapper config pass_env contains a duplicate name")
        seen.add(item)
        items.append(item)
    return tuple(items)


def build_guard_env(
    environ: Mapping[str, str], pass_env: Sequence[str] = ()
) -> dict[str, str]:
    """Build an allowlisted environment for the guard subprocess without leaking secrets."""
    allowed_extra = frozenset(pass_env)
    out: dict[str, str] = {}
    for key, value in environ.items():
        if type(key) is not str or type(value) is not str:
            continue
        if key.upper().startswith(ENV_FORBIDDEN_PREFIXES):
            continue
        if (
            key in ENV_ALLOW_EXACT
            or key.startswith(ENV_ALLOW_PREFIXES)
            or key in allowed_extra
        ):
            out[key] = value
    # Even an explicit pass_env entry must not control helper lookup.
    out["PATH"] = "/usr/bin:/bin"
    return out


def _validate_client_profile(name: Any, spec: Any) -> ClientProfile:
    if type(name) is not str or not _CLIENT_NAME_RE.fullmatch(name):
        raise Denied("the wrapper config has an invalid client name")
    if type(spec) is not dict:
        raise Denied("the wrapper config client entry must be an object")
    if set(spec) - _CLIENT_KEYS:
        raise Denied("the wrapper config has an unknown client setting")
    if _REQUIRED_CLIENT_KEYS - set(spec):
        raise Denied("the wrapper config is missing a required client setting")

    raw_exit = spec["deny_exit"]
    if type(raw_exit) is not int or not 0 <= raw_exit <= 255:
        raise Denied("the wrapper config deny_exit must be an integer from 0 to 255")

    deny_format = spec["deny_format"]
    if type(deny_format) is not str or deny_format not in DENY_FORMATS:
        raise Denied("the wrapper config deny_format is not supported")

    allow_format = spec["allow_format"]
    if type(allow_format) is not str or allow_format not in ALLOW_FORMATS:
        raise Denied("the wrapper config allow_format is not supported")

    if deny_format == "stderr" and raw_exit == 0:
        raise Denied("a stderr deny_format requires a non-zero deny_exit")

    builtin = DEFAULT_CLIENTS.get(name)
    if builtin is not None and (
        raw_exit != builtin.deny_exit
        or deny_format != builtin.deny_format
        or allow_format != builtin.allow_format
    ):
        raise Denied(
            "a built-in client profile cannot change deny_exit, deny_format, or allow_format"
        )

    timeout_ceiling = _check_positive_timeout(
        spec["timeout_ceiling"], MAX_CONFIG_TIMEOUT_CEILING, "timeout_ceiling"
    )

    client_default_timeout: float | None = None
    if "default_timeout" in spec:
        client_default_timeout = _check_positive_timeout(
            spec["default_timeout"], timeout_ceiling, "default_timeout"
        )

    client_silent: bool | None = None
    if "silent_allow" in spec:
        raw_silent = spec["silent_allow"]
        if type(raw_silent) is not bool:
            raise Denied("the wrapper config silent_allow must be a boolean")
        client_silent = raw_silent

    return ClientProfile(
        name=name,
        deny_exit=raw_exit,
        deny_format=deny_format,
        allow_format=allow_format,
        timeout_ceiling=timeout_ceiling,
        default_timeout=client_default_timeout,
        silent_allow=client_silent,
    )


def validate_config(data: Any) -> WrapperConfig:
    """Validate parsed TOML or JSON config data into a strict WrapperConfig."""
    if type(data) is not dict:
        raise Denied("the wrapper config must be an object")
    if set(data) - _CONFIG_KEYS:
        raise Denied("the wrapper config has an unknown setting")

    if "schema_version" in data:
        version = data["schema_version"]
        if type(version) is not int or version != 1:
            raise Denied("the wrapper config schema_version must be 1")

    default_timeout: float | None = (
        _check_positive_timeout(
            data["default_timeout"], MAX_CONFIG_TIMEOUT_CEILING, "default_timeout"
        )
        if "default_timeout" in data
        else None
    )

    silent_allow = False
    if "silent_allow" in data:
        raw_silent = data["silent_allow"]
        if type(raw_silent) is not bool:
            raise Denied("the wrapper config silent_allow must be a boolean")
        silent_allow = raw_silent

    guard = _check_guard_argv(data["guard"]) if "guard" in data else ()
    pass_env = _check_pass_env(data["pass_env"]) if "pass_env" in data else ()

    names = data.get("diagnostic_hooks", [])
    if (
        type(names) is not list
        or len(names) > 64
        or any(
            type(name) is not str or not _HOOK_NAME.fullmatch(name) for name in names
        )
        or len(set(names)) != len(names)
    ):
        raise Denied("the wrapper config has invalid diagnostic_hooks")
    categories = data.get("diagnostic_categories", list(DIAGNOSTIC_CATEGORIES))
    if (
        type(categories) is not list
        or len(categories) > len(DIAGNOSTIC_CATEGORIES)
        or any(
            type(item) is not str or item not in DIAGNOSTIC_CATEGORIES
            for item in categories
        )
        or len(set(categories)) != len(categories)
    ):
        raise Denied("the wrapper config has invalid diagnostic_categories")

    clients = dict(DEFAULT_CLIENTS)
    if "clients" in data:
        raw_clients = data["clients"]
        if type(raw_clients) is not dict:
            raise Denied("the wrapper config clients must be a table")
        if len(raw_clients) > MAX_CLIENTS:
            raise Denied("the wrapper config has too many clients")
        for name, spec in raw_clients.items():
            profile = _validate_client_profile(name, spec)
            clients[profile.name] = profile

    return WrapperConfig(
        clients=clients,
        default_timeout=default_timeout,
        silent_allow=silent_allow,
        guard=guard,
        pass_env=pass_env,
        diagnostic_hooks=tuple(names),
        diagnostic_categories=frozenset(categories),
    )


def parse_config_bytes(raw: bytes, fmt: str) -> WrapperConfig:
    """Strictly parse bounded TOML or JSON bytes into a WrapperConfig."""
    if type(raw) is not bytes:
        raise Denied("the wrapper config must be bytes")
    if len(raw) > MAX_CONFIG_BYTES:
        raise Denied("the wrapper config is larger than the wrapper accepts")
    text = _text(raw)
    if text is None:
        raise Denied("the wrapper config is not valid UTF-8")
    if fmt == "toml":
        try:
            parsed: Any = tomllib.loads(text)
            _check_structured_value(parsed, max_depth=MAX_JSON_DEPTH)
        except (tomllib.TOMLDecodeError, ValueError, UnicodeError, RecursionError):
            raise Denied("the wrapper config is not valid TOML") from None
    elif fmt == "json":
        try:
            parsed = json.loads(
                text, parse_constant=_reject_constant, object_pairs_hook=_unique_object
            )
            _check_structured_value(parsed, max_depth=MAX_JSON_DEPTH)
        except (ValueError, UnicodeError, RecursionError):
            raise Denied("the wrapper config is not valid JSON") from None
    else:
        raise Denied("the wrapper config must be a .toml or .json file")
    return validate_config(parsed)


def _split_path_components(text: str) -> list[str]:
    parts: list[str] = []
    for part in text.split(os.sep):
        if part in ("", "."):
            continue
        if part == "..":
            raise Denied("the wrapper config path must not contain '..'")
        parts.append(part)
    return parts


def _check_config_directory(
    fd: int, uid: int, cwd: tuple[int, int] | None, *, intermediate: bool
) -> None:
    parent = os.fstat(fd)
    if cwd is not None:
        if (parent.st_dev, parent.st_ino) == cwd:
            raise Denied("user config inside the working directory is not trusted")
        try:
            os.stat(".git", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Denied("user config inside a checkout is not trusted")
        if not intermediate and (
            parent.st_uid != uid or stat.S_IMODE(parent.st_mode) != 0o700
        ):
            raise Denied("the user config directory must be private")
    # Only the opt-in user policy permits a sticky shared ancestor such as /tmp.
    sticky = (
        cwd is not None
        and intermediate
        and parent.st_uid == 0
        and parent.st_mode & stat.S_ISVTX
    )
    writable = unsafe_write(parent) if cwd is not None else parent.st_mode & 0o022
    if parent.st_uid not in (0, uid) or (writable and not sticky):
        raise Denied("the wrapper config directory is not trusted")


def read_config_bytes(
    path: str | Path, *, allow_user_owned: bool = False
) -> tuple[bytes, str]:
    """Open a regular config file by walking every component from `/` with O_NOFOLLOW."""
    try:
        text = os.fspath(path)
    except TypeError:
        raise Denied("the wrapper config path must be text") from None
    if type(text) is not str or not text or "\x00" in text or not text.isprintable():
        raise Denied("the wrapper config path is not valid")
    if text.endswith(".toml"):
        fmt = "toml"
    elif text.endswith(".json"):
        fmt = "json"
    else:
        raise Denied("the wrapper config must be a .toml or .json file")

    if os.path.isabs(text):
        components = _split_path_components(text)
    else:
        try:
            base = os.getcwd()
        except OSError:
            raise Denied("the wrapper config could not be read") from None
        components = _split_path_components(base) + _split_path_components(text)
    if not components:
        raise Denied("the wrapper config path is not valid")

    if _DIR_OPEN_FLAGS is None or _CONFIG_OPEN_FLAGS is None:
        raise Denied("secure wrapper config access is unavailable")
    try:
        uid = os.geteuid() if allow_user_owned else 0
        here = os.stat(".") if allow_user_owned else None
        cwd = (here.st_dev, here.st_ino) if here is not None else None
        dfd = os.open(os.sep, _DIR_OPEN_FLAGS)
        try:
            for part in components[:-1]:
                _check_config_directory(dfd, uid, cwd, intermediate=True)
                previous = dfd
                dfd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=previous)
                os.close(previous)
            _check_config_directory(dfd, uid, cwd, intermediate=False)
            fd = os.open(components[-1], _CONFIG_OPEN_FLAGS, dir_fd=dfd)
        finally:
            os.close(dfd)
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid != uid
                or (allow_user_owned and stat.S_IMODE(st.st_mode) != 0o600)
                or st.st_mode & 0o022
            ):
                raise Denied("the wrapper config is not a trusted regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                raw = handle.read(MAX_CONFIG_BYTES + 1)
        finally:
            os.close(fd)
    except (AttributeError, OSError, NotImplementedError):
        raise Denied("the wrapper config could not be read") from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise Denied("the wrapper config is larger than the wrapper accepts")
    return raw, fmt


def load_config(path: str | Path, *, allow_user_owned: bool = False) -> WrapperConfig:
    """Read, size-cap, and validate a TOML or JSON fail-closed wrapper config file."""
    raw, fmt = read_config_bytes(path, allow_user_owned=allow_user_owned)
    return parse_config_bytes(raw, fmt)


def extract_config_path(argv: Sequence[str]) -> str | None:
    return extract_config_source(argv)[0]


def extract_config_source(argv: Sequence[str]) -> tuple[str | None, bool]:
    """Bind the trust policy to the single config option before the guard command."""
    user_owned = False
    limit = argv.index("--") if "--" in argv else len(argv)
    found: str | None = None
    i = 0
    while i < limit:
        word = argv[i]
        if word in ("--config", "--user-config"):
            user_owned = word == "--user-config"
            if found is not None:
                raise Denied("the wrapper was given --config more than once")
            if i + 1 >= limit or argv[i + 1].startswith("-"):
                raise Denied("the wrapper was given --config without a path")
            found = argv[i + 1]
            i += 2
            continue
        if word.startswith(("--config=", "--user-config=")):
            raise Denied("the wrapper was started with an argument it does not know")
        if (
            word in ("--client", "--timeout", "--deny-protocol")
            and i + 1 < limit
            and not argv[i + 1].startswith("-")
        ):
            i += 2
            continue
        i += 1
    return found, user_owned


def detect_client_profile(
    argv: Sequence[str], clients: Mapping[str, ClientProfile] = DEFAULT_CLIENTS
) -> ClientProfile:
    """Bind fallback error protocol to the FIRST `--client` or `--deny-protocol` before `--`.

    Binding to the first option prevents a later injected `--client antigravity` or
    `--deny-protocol antigravity_json` from switching a Codex installation to exit 0, while
    still letting an install-time `--deny-protocol` keep custom exit-0 clients fail-closed
    even when `--config` cannot be read.
    """
    limit = argv.index("--") if "--" in argv else len(argv)
    first_client: tuple[int, str] | None = None
    first_protocol: tuple[int, str] | None = None
    i = 0
    while i < limit:
        word = argv[i]
        if word == "--client":
            if i + 1 < limit and not argv[i + 1].startswith("-"):
                if first_client is None:
                    first_client = (i, argv[i + 1])
                i += 2
                continue
            i += 1
            continue
        if word.startswith("--client="):
            if first_client is None:
                first_client = (i, word.split("=", 1)[1])
            i += 1
            continue
        if word == "--deny-protocol":
            if i + 1 < limit and not argv[i + 1].startswith("-"):
                if first_protocol is None:
                    first_protocol = (i, argv[i + 1])
                i += 2
                continue
            i += 1
            continue
        if word.startswith("--deny-protocol="):
            if first_protocol is None:
                first_protocol = (i, word.split("=", 1)[1])
            i += 1
            continue
        if (
            word in ("--config", "--user-config", "--timeout")
            and i + 1 < limit
            and not argv[i + 1].startswith("-")
        ):
            i += 2
            continue
        i += 1

    client_profile = clients.get(first_client[1]) if first_client is not None else None
    protocol_profile = (
        fallback_profile_for_protocol(first_protocol[1])
        if first_protocol is not None
        else None
    )

    client_pos = first_client[0] if first_client is not None else -1
    protocol_pos = first_protocol[0] if first_protocol is not None else -1
    if client_profile is not None and protocol_profile is not None:
        if client_profile.deny_format == protocol_profile.deny_format:
            return client_profile
        return client_profile if client_pos < protocol_pos else protocol_profile
    if client_profile is not None:
        return client_profile
    if protocol_profile is not None:
        return protocol_profile
    return clients.get("codex", CODEX_PROFILE)


def parse_args(
    argv: Sequence[str], config: WrapperConfig | None = None
) -> ParsedInvocation:
    """Hand-parse wrapper arguments without argparse so every bad invocation fails closed."""
    cfg = config if config is not None else default_config()
    client: str | None = None
    timeout: float | None = None
    deny_protocol: str | None = None
    config_seen = False
    cli_silent = False
    saw_separator = False
    rest = list(argv)
    cli_guard: list[str] = []

    while rest:
        word = rest.pop(0)
        if word == "--":
            saw_separator = True
            cli_guard = rest
            break
        if word == "--silent-allow":
            cli_silent = True
        elif word == "--client" and rest:
            value = rest.pop(0)
            if client is not None:
                raise Denied("the wrapper was given --client more than once")
            client = value
        elif word == "--timeout" and rest:
            value = rest.pop(0)
            if timeout is not None:
                raise Denied("the wrapper was given --timeout more than once")
            try:
                timeout = float(value)
            except ValueError:
                raise Denied("the wrapper timeout is not a number") from None
        elif word == "--deny-protocol" and rest:
            value = rest.pop(0)
            if deny_protocol is not None:
                raise Denied("the wrapper was given --deny-protocol more than once")
            if value not in DENY_FORMATS:
                raise Denied("the wrapper --deny-protocol is not supported")
            deny_protocol = value
        elif word in ("--config", "--user-config") and rest:
            rest.pop(0)
            if config_seen:
                raise Denied("the wrapper was given --config more than once")
            config_seen = True
        else:
            raise Denied("the wrapper was started with an argument it does not know")

    if client is None or client not in cfg.clients:
        raise Denied("the wrapper needs a configured --client name")
    profile = cfg.clients[client]

    if deny_protocol is not None and deny_protocol != profile.deny_format:
        raise Denied(
            "the wrapper --deny-protocol does not match the client deny_format"
        )

    if (
        profile.deny_exit == 0
        and profile.name not in DEFAULT_CLIENTS
        and deny_protocol is None
    ):
        raise Denied(
            "a custom exit-0 client requires --deny-protocol on the command line"
        )

    if timeout is not None:
        effective_timeout = timeout
    elif cfg.default_timeout is not None:
        effective_timeout = cfg.default_timeout
    elif profile.default_timeout is not None:
        effective_timeout = profile.default_timeout
    else:
        effective_timeout = DEFAULT_TIMEOUT

    if (
        not math.isfinite(effective_timeout)
        or not 0 < effective_timeout <= profile.timeout_ceiling
    ):
        raise Denied(
            f"the wrapper timeout must be above 0 and at most {profile.timeout_ceiling:g} seconds"
        )

    if cli_silent:
        effective_silent = True
    elif profile.silent_allow is not None:
        effective_silent = profile.silent_allow
    else:
        effective_silent = cfg.silent_allow

    if saw_separator:
        if not cli_guard:
            raise Denied("the wrapper was given no guard command")
        guard = tuple(cli_guard)
    elif cfg.guard:
        guard = cfg.guard
    else:
        raise Denied("the wrapper was given no guard command")

    if not os.path.isabs(guard[0]) or any("\x00" in arg for arg in guard):
        raise Denied("hook-unsafe-path")
    return ParsedInvocation(
        profile=profile,
        timeout=effective_timeout,
        silent_allow=effective_silent,
        guard=guard,
        pass_env=cfg.pass_env,
    )


def _policy_category(value: object) -> str:
    """Recognize only exact policy codes, never prose or fragments of a message."""
    if type(value) is str and value in POLICY_CATEGORIES:
        return value
    return "hook-denied"


def judge(
    code: int,
    stdout: bytes,
    stderr: bytes,
    silent_allow: bool,
    *,
    allow_format: str = "passthrough",
    guard_deny_exit: int = FALLBACK_DENY_EXIT,
) -> str:
    """Return the validated allow text on an explicit allow; raise Denied otherwise."""
    if code < 0:
        raise Denied("hook-failed")
    if code == guard_deny_exit:
        raise Denied(_policy_category(_text(stderr.removesuffix(b"\n"))))
    if code != 0:
        raise Denied("hook-failed")
    text = _text(stdout)
    if text is None:
        raise Denied("hook-invalid-json")
    if text == "" and silent_allow:
        return ""
    if not text.strip():
        raise Denied("hook-no-answer")
    try:
        data: Any = json.loads(
            text, parse_constant=_reject_constant, object_pairs_hook=_unique_object
        )
        _check_structured_value(data, max_depth=MAX_JSON_DEPTH)
    except (ValueError, UnicodeError, RecursionError):
        raise Denied("hook-invalid-json") from None
    if type(data) is not dict:
        raise Denied("hook-invalid-answer")
    if "hookSpecificOutput" in data and type(data["hookSpecificOutput"]) is not dict:
        raise Denied("hook-invalid-answer")
    hook: dict[str, Any] = data.get("hookSpecificOutput", {})
    if hook.get("permissionDecision") == "ask" or data.get("decision") == "ask":
        # The wrapper has no prompt channel. Discard any guard-supplied reason.
        raise Denied(_ASK_HANDOFF)
    if hook.get("permissionDecision") == "deny" or data.get("decision") in (
        "block",
        "deny",
    ):
        raise Denied(
            _policy_category(hook.get("permissionDecisionReason", data.get("reason")))
        )
    if "decision" in data:
        if allow_format == "antigravity_json" and data == {"decision": "allow"}:
            return text
        raise Denied("hook-invalid-answer")
    if set(data) - ALLOW_KEYS or set(hook) - HOOK_ALLOW_KEYS:
        raise Denied("hook-invalid-answer")
    if any(key in data for key in UNSUPPORTED_ALLOW_KEYS):
        raise Denied("hook-invalid-answer")
    permission = hook.get("permissionDecision")
    if permission is None:
        raise Denied("hook-no-decision")
    if permission != "allow":
        raise Denied("hook-invalid-answer")
    if "systemMessage" in data and type(data["systemMessage"]) is not str:
        raise Denied("hook-invalid-answer")
    for str_key in ("hookEventName", "permissionDecisionReason", "additionalContext"):
        if str_key in hook and type(hook[str_key]) is not str:
            raise Denied("hook-invalid-answer")
    if "updatedInput" in hook and type(hook["updatedInput"]) is not dict:
        raise Denied("hook-invalid-answer")
    return text
