# SPDX-License-Identifier: Apache-2.0
"""Closed read-only diagnostic probe allowlist and closed lease-gated exec allowlist."""

from __future__ import annotations

import re
import shlex
from collections.abc import Collection, Sequence

from shit.approval_leases import _ISSUE as ISSUE_RE

PROBES: frozenset[str] = frozenset(
    {
        "uptime",
        "disk",
        "memory",
        "sockets",
        "service-status",
        "journal",
        "routes",
        "dns",
    }
)

UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$")
MIN_JOURNAL_LINES = 1
MAX_JOURNAL_LINES = 500
DEFAULT_JOURNAL_LINES = 50

ALLOWED_SERVICE_VERBS: frozenset[str] = frozenset({"status", "reload", "restart"})
WRITE_SERVICE_VERBS: frozenset[str] = frozenset({"reload", "restart"})

# Any unit name containing these substrings is never permitted for write/maintenance actions.
FORBIDDEN_UNIT_SUBSTRINGS: tuple[str, ...] = (
    "reboot",
    "poweroff",
    "halt",
    "shutdown",
    "kexec",
    "rescue",
    "emergency",
    "suspend",
    "hibernate",
    "hybrid-sleep",
    "docker",
    "sshd",
    "ssh",
)

JOURNALCTL_VACUUM_RE = re.compile(
    r"^--vacuum-(?:time=[1-9][0-9]{0,3}[smhdw]|size=[1-9][0-9]{0,4}[KMG])$"
)
LOGROTATE_CONF_RE = re.compile(r"^/etc/logrotate\.d/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

SHELL_META_RE = re.compile(r"[;&|`$><\r\n\x00]")


class ProbeError(ValueError):
    """Raised when a probe name, unit, or exec command violates policy."""


def validate_unit(unit: str) -> str:
    if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit) or ".." in unit:
        raise ProbeError(
            "invalid systemd unit name (allowed: ^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$ without '..')"
        )
    return unit


def validate_write_unit_name(unit: str) -> str:
    """Validate a unit name eligible for allowed_units or write operations."""
    clean = validate_unit(unit)
    lowered = clean.lower()
    for forbidden in FORBIDDEN_UNIT_SUBSTRINGS:
        if forbidden in lowered:
            raise ProbeError(
                f"unit '{clean}' is blocked by policy (forbidden substring '{forbidden}')"
            )
    return clean


def _validate_write_unit_allowed(unit: str, allowed_units: Collection[str]) -> str:
    clean = validate_write_unit_name(unit)
    if clean not in allowed_units:
        raise ProbeError(
            f"unit '{clean}' is not in target allowed_units; configure --allowed-unit to permit write operations"
        )
    return clean


def validate_issue(issue: str) -> str:
    if not isinstance(issue, str) or len(issue) > 160 or not ISSUE_RE.fullmatch(issue):
        raise ProbeError("issue must match OWNER/REPO#N")
    return issue


def build_probe_command(
    probe: str,
    *,
    unit: str | None = None,
    lines: int = DEFAULT_JOURNAL_LINES,
) -> list[str]:
    """Return the exact remote argv list for a closed read-only diagnostic probe."""
    if probe not in PROBES:
        raise ProbeError(
            f"unknown diagnostic probe {probe!r}; allowed: {', '.join(sorted(PROBES))}"
        )
    if probe == "uptime":
        if unit is not None:
            raise ProbeError("probe 'uptime' does not accept a unit argument")
        return ["uptime"]
    if probe == "disk":
        if unit is not None:
            raise ProbeError("probe 'disk' does not accept a unit argument")
        return ["df", "-hP"]
    if probe == "memory":
        if unit is not None:
            raise ProbeError("probe 'memory' does not accept a unit argument")
        return ["free", "-m"]
    if probe == "sockets":
        if unit is not None:
            raise ProbeError("probe 'sockets' does not accept a unit argument")
        return ["ss", "-tulpn"]
    if probe == "routes":
        if unit is not None:
            raise ProbeError("probe 'routes' does not accept a unit argument")
        return ["ip", "route", "show"]
    if probe == "dns":
        if unit is not None:
            raise ProbeError("probe 'dns' does not accept a unit argument")
        return ["resolvectl", "status"]
    if probe == "service-status":
        if not unit:
            raise ProbeError("probe 'service-status' requires a <unit> argument")
        clean_unit = validate_unit(unit)
        return ["systemctl", "status", "--no-pager", "--", clean_unit]
    if probe == "journal":
        if not unit:
            raise ProbeError("probe 'journal' requires a <unit> argument")
        clean_unit = validate_unit(unit)
        if type(lines) is not int or not (
            MIN_JOURNAL_LINES <= lines <= MAX_JOURNAL_LINES
        ):
            raise ProbeError(
                f"journal --lines must be an integer between {MIN_JOURNAL_LINES} and {MAX_JOURNAL_LINES}"
            )
        return ["journalctl", "--no-pager", "-u", clean_unit, "-n", str(lines)]
    raise ProbeError(f"unsupported probe {probe!r}")


def validate_exec_command(
    argv: Sequence[str],
    *,
    allowed_units: Collection[str] = (),
) -> list[str]:
    """Validate an exec argv list against a closed allowlist of safe operational maintenance commands.

    Rejects all interpreters, multicall binaries, shells, container/root escalation tools,
    destructive utilities, and any unlisted command even when a valid write lease is held.
    Service reload/restart operations additionally require the unit to appear in target allowed_units.
    """
    if not argv:
        raise ProbeError("exec requires a remote command after '--'")
    cleaned: list[str] = []
    for token in argv:
        if not isinstance(token, str) or not token:
            raise ProbeError("exec command arguments must be non-empty strings")
        if SHELL_META_RE.search(token) or any(
            ord(ch) < 32 or ord(ch) == 127 for ch in token
        ):
            raise ProbeError(
                "shell metacharacters and control characters are forbidden in exec arguments"
            )
        if "docker.sock" in token:
            raise ProbeError("access to docker.sock is blocked by policy")
        cleaned.append(token)

    cmd = cleaned[0]
    if "/" in cmd:
        raise ProbeError(
            "path-qualified binaries are not allowed in exec; use an allowlisted command name"
        )

    if cmd == "systemctl":
        if len(cleaned) != 3 or cleaned[1] not in ALLOWED_SERVICE_VERBS:
            raise ProbeError(
                "systemctl exec is restricted to: systemctl <status|reload|restart> <unit>"
            )
        verb = cleaned[1]
        if verb in WRITE_SERVICE_VERBS:
            unit = _validate_write_unit_allowed(cleaned[2], allowed_units)
        else:
            unit = validate_unit(cleaned[2])
        return ["systemctl", verb, "--", unit]

    if cmd == "service":
        if len(cleaned) != 3 or cleaned[2] not in ALLOWED_SERVICE_VERBS:
            raise ProbeError(
                "service exec is restricted to: service <unit> <status|reload|restart>"
            )
        verb = cleaned[2]
        if verb in WRITE_SERVICE_VERBS:
            unit = _validate_write_unit_allowed(cleaned[1], allowed_units)
        else:
            unit = validate_unit(cleaned[1])
        return ["service", unit, verb]

    if cmd == "journalctl":
        if len(cleaned) != 2 or not JOURNALCTL_VACUUM_RE.fullmatch(cleaned[1]):
            raise ProbeError(
                "journalctl exec is restricted to: journalctl --vacuum-time=<N[smhdw]> or --vacuum-size=<N[KMG]>"
            )
        return ["journalctl", cleaned[1]]

    if cmd == "apt-get":
        if cleaned != ["apt-get", "update"]:
            raise ProbeError("apt-get exec is restricted to: apt-get update")
        return ["apt-get", "update"]

    if cmd == "logrotate":
        if (
            len(cleaned) != 3
            or cleaned[1] != "-f"
            or not LOGROTATE_CONF_RE.fullmatch(cleaned[2])
            or ".." in cleaned[2]
        ):
            raise ProbeError(
                "logrotate exec is restricted to: logrotate -f /etc/logrotate.d/<name>"
            )
        return ["logrotate", "-f", cleaned[2]]

    raise ProbeError(
        f"command {cmd!r} is not in the closed exec allowlist "
        "(allowed: systemctl, service, journalctl, apt-get update, logrotate)"
    )


def format_remote_command(argv: Sequence[str]) -> str:
    """Safely shell-quote an already validated argv list for SSH remote command execution."""
    return shlex.join(argv)
