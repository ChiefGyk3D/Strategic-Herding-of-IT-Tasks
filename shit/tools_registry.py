# SPDX-License-Identifier: Apache-2.0
"""Portable tool-version pins, cooldown update advisory, API-registry checks,
post-upgrade CLI contract evaluation, and approved-artifact SHA-256 verification.

Pure offline Tier-0 package module (zero subprocesses, zero network calls):
- Strict 0600 file hygiene: descriptor-relative ancestor walk from '/' with
  O_NOFOLLOW and O_NONBLOCK, fstat verification (regular file, owner-only,
  st_nlink == 1, mode 0600), bounded reads, before/after stat snapshot checks,
  and atomic locked temp+fsync+rename writes.
- Strict JSON validation via shit.records.parse_value: rejects duplicate keys,
  BOM, non-finite numbers, lone surrogates, deep nesting, oversize payloads,
  unknown fields, and hostile control/bidi characters.
- Offline fast path (`shit tools advisory`): zero network, zero subprocesses,
  zero writes, non-blocking, silent when cache is absent/current/within
  cooldown, fail-safe on corrupt or untrusted cache.
- Offline digest verification (`shit registry verify`): hashes every pinned
  skill, hook, plugin, MCP definition, and binary via descriptor-relative
  O_NOFOLLOW | O_NONBLOCK opens with st_nlink == 1 and constant-time comparison.
- Hardware-agnostic 6-state availability model (`disabled`, `unconfigured`,
  `ready`, `busy`, `unavailable`, `unknown`) with zero local-GPU assumption.
- Live upstream queries (`tools check`) and live CLI probes (`tools verify`)
  execute outside the package through `scripts/tools_run.py`.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from . import _text, records
from .errors import (
    CONFINEMENT,
    FAILED_CLOSED,
    INPUT_LIMIT,
    OK,
    PRECONDITION,
    REJECTED,
    USAGE,
    ContractError,
    ShitError,
)
from .trust import unsafe_write

# ---------------------------------------------------------------------------
# Constants and closed vocabularies
# ---------------------------------------------------------------------------

SCHEMA_VERSION = 1
DEFAULT_COOLDOWN_DAYS = 7
MAX_COOLDOWN_DAYS = 365
DEFAULT_PRICING_MAX_AGE_DAYS = 30
MAX_MANIFEST_BYTES = 262_144
MAX_CACHE_BYTES = 262_144
MAX_RESPONSE_BYTES = 1_048_576
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_PROBE_OUTPUT_BYTES = 131_072
MAX_JSON_DEPTH = 12
DEFAULT_HTTP_TIMEOUT_SECONDS = 10.0
MIN_HTTP_TIMEOUT_SECONDS = 1.0
MAX_HTTP_TIMEOUT_SECONDS = 30.0
PROBE_TIMEOUT_SECONDS = 5.0
MAX_REDIRECTS = 3
MAX_TOOLS = 128
MAX_ARTIFACTS = 512
MAX_API_REGISTRIES = 64

ENV_MANIFEST = "SHIT_APPROVED_TOOLS"
ENV_CACHE = "SHIT_TOOLS_CACHE"

AvailabilityState = Literal[
    "disabled", "unconfigured", "ready", "busy", "unavailable", "unknown"
]
_AVAILABILITY_MAP: dict[str, AvailabilityState] = {
    "disabled": "disabled",
    "unconfigured": "unconfigured",
    "ready": "ready",
    "busy": "busy",
    "unavailable": "unavailable",
    "unknown": "unknown",
}
AVAILABILITY_STATES: tuple[AvailabilityState, ...] = tuple(_AVAILABILITY_MAP.values())

VerdictKind = Literal["approved", "pending", "rejected"]
_VERDICT_MAP: dict[str, VerdictKind] = {
    "approved": "approved",
    "pending": "pending",
    "rejected": "rejected",
}
VERDICT_VALUES: tuple[VerdictKind, ...] = tuple(_VERDICT_MAP.values())

ArtifactKind = Literal["skill", "hook", "plugin", "mcp", "binary"]
_ARTIFACT_KIND_MAP: dict[str, ArtifactKind] = {
    "skill": "skill",
    "hook": "hook",
    "plugin": "plugin",
    "mcp": "mcp",
    "binary": "binary",
}
ARTIFACT_KINDS: tuple[ArtifactKind, ...] = tuple(_ARTIFACT_KIND_MAP.values())

UpstreamKind = Literal["github_release", "pypi", "npm", "custom_json"]
_UPSTREAM_KIND_MAP: dict[str, UpstreamKind] = {
    "github_release": "github_release",
    "pypi": "pypi",
    "npm": "npm",
    "custom_json": "custom_json",
}
UPSTREAM_KINDS: tuple[UpstreamKind, ...] = tuple(_UPSTREAM_KIND_MAP.values())

SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_CLOEXEC = os.O_CLOEXEC
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ARTIFACT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GITHUB_REPO_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
_PACKAGE_RE = re.compile(r"^(@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SEMVER_RE = re.compile(
    r"^v?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_SEMVER_SEARCH_RE = re.compile(
    r"(?<![0-9A-Za-z])v?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?![0-9A-Za-z])"
)
_RANGE_PART_RE = re.compile(r"^(>=|<=|==|!=|>|<)\s*(\S+)$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_URL_RE = re.compile(
    r"^(?P<scheme>https?)://"
    r"(?P<authority>[^/?#]+)"
    r"(?P<path>/[^?#]*)?"
    r"(?:\?(?P<query>[^#]*))?"
    r"(?:#(?P<fragment>.*))?$",
    re.IGNORECASE,
)
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)

_MANIFEST_KEYS = frozenset(
    {"schema_version", "cooldown_days", "tools", "artifacts", "api_registries"}
)
_TOOL_KEYS = frozenset(
    {
        "binary",
        "required",
        "min_version",
        "approved_versions",
        "approved_ranges",
        "approval_verdict",
        "upstream",
        "verify_contract",
        "availability",
        "binary_sha256",
    }
)
_VERDICT_KEYS = frozenset({"verdict", "ref", "pinned_version", "reviewed_at"})
_UPSTREAM_KEYS = frozenset({"kind", "repo", "package", "url"})
_CONTRACT_KEYS = frozenset({"version_args", "help_checks"})
_HELP_CHECK_KEYS = frozenset({"args", "required_tokens", "expected_exit"})
_ARTIFACT_KEYS = frozenset({"id", "kind", "path", "sha256", "verdict_ref", "required"})
_API_REGISTRY_KEYS = frozenset(
    {
        "availability",
        "pricing_updated_at",
        "max_pricing_age_days",
        "configured_models",
        "deprecated_models",
        "remaining_budget_microdollars",
        "low_budget_threshold_microdollars",
    }
)
_CACHE_KEYS = frozenset({"schema_version", "checked_at", "cooldown_days", "tools"})
_CACHE_TOOL_KEYS = frozenset(
    {
        "installed_version",
        "binary_path",
        "binary_mtime_ns",
        "binary_size",
        "latest_version",
        "published_at",
        "source",
        "status",
        "availability",
        "error",
    }
)

_LOOPBACK4 = ipaddress.ip_network("127.0.0.0/8")
_LOOPBACK6 = ipaddress.ip_address("::1")
_METADATA_HOSTS = frozenset(
    ipaddress.ip_address(addr)
    for addr in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_BROADCAST4 = ipaddress.ip_address("255.255.255.255")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")


# ---------------------------------------------------------------------------
# Errors and text sanitization
# ---------------------------------------------------------------------------


class ToolsRegistryError(ShitError):
    """Typed error for tool registry, cache, URL, and verification failures."""

    def __init__(self, code: int, detail: str) -> None:
        self.detail = sanitize_text(detail, max_len=240)
        super().__init__(code, self.detail)


def sanitize_text(text: str, *, max_len: int = 240) -> str:
    """Strip control characters and newlines so untrusted text stays on one safe line."""
    cleaned = _CTRL_RE.sub(" ", text).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:max_len]


def _check_clean_str(
    value: Any, label: str, *, allow_empty: bool = False, max_len: int = 512
) -> str:
    if type(value) is not str:
        raise ToolsRegistryError(REJECTED, f"{label}: expected a string")
    if _CTRL_RE.search(value):
        raise ToolsRegistryError(REJECTED, f"{label}: contains control characters")
    try:
        _text.check_text(value)
    except ContractError:
        raise ToolsRegistryError(
            REJECTED, f"{label}: contains forbidden Unicode characters"
        ) from None
    if "\n" in value:
        raise ToolsRegistryError(REJECTED, f"{label}: must be single-line text")
    if not allow_empty and not value:
        raise ToolsRegistryError(REJECTED, f"{label}: must not be empty")
    if len(value) > max_len:
        raise ToolsRegistryError(
            INPUT_LIMIT, f"{label}: exceeds maximum length ({max_len})"
        )
    return value


def _check_int(
    value: Any, label: str, *, minimum: int = 0, maximum: int = 10**12
) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise ToolsRegistryError(
            REJECTED, f"{label}: expected integer in [{minimum}, {maximum}]"
        )
    return value


def _check_bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        raise ToolsRegistryError(REJECTED, f"{label}: expected a boolean")
    return value


def _check_keys(obj: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = set(obj) - allowed
    if extra:
        raise ToolsRegistryError(
            REJECTED, f"{label}: unexpected field(s) ({len(extra)})"
        )


def validate_timeout(timeout: float) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) < MIN_HTTP_TIMEOUT_SECONDS
        or float(timeout) > MAX_HTTP_TIMEOUT_SECONDS
    ):
        raise ToolsRegistryError(
            USAGE,
            f"timeout must be between {MIN_HTTP_TIMEOUT_SECONDS:g} and {MAX_HTTP_TIMEOUT_SECONDS:g} s",
        )
    return float(timeout)


# ---------------------------------------------------------------------------
# Pure URL parsing and IP destination classification (zero urllib/socket)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    fragment: str

    @property
    def origin(self) -> tuple[str, str, int]:
        default_port = 443 if self.scheme == "https" else 80
        return (
            self.scheme,
            self.host,
            self.port if self.port is not None else default_port,
        )

    @property
    def target_path(self) -> str:
        base = self.path or "/"
        return f"{base}?{self.query}" if self.query else base

    def sanitized_source(self) -> str:
        host_fmt = f"[{self.host}]" if ":" in self.host else self.host
        default_port = 443 if self.scheme == "https" else 80
        netloc = (
            f"{host_fmt}:{self.port}"
            if self.port is not None and self.port != default_port
            else host_fmt
        )
        return f"{self.scheme}://{netloc}{self.path or '/'}"


def _embedded_addresses(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    found: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [address]
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            found.append(address.ipv4_mapped)
        if address.sixtofour is not None:
            found.append(address.sixtofour)
        if address.teredo is not None:
            found.append(address.teredo[0])
            found.append(address.teredo[1])
        if (
            address in _NAT64
            or address in _IPV4_TRANSLATED
            or (int(address) < 2**32 and address != _LOOPBACK6)
        ):
            found.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    return tuple(found)


def is_loopback_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for literal IPv4 127.0.0.0/8 or exact ::1 (never transition forms)."""
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _LOOPBACK4
    return addr == _LOOPBACK6


def is_public_global_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable public IPs; blocks private, CGNAT, metadata, transition traps."""
    if isinstance(addr, ipaddress.IPv6Address) and addr in _NAT64_LOCAL:
        return False
    for candidate in _embedded_addresses(addr):
        if (
            candidate in _METADATA_HOSTS
            or candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
            or not candidate.is_global
        ):
            return False
        if isinstance(candidate, ipaddress.IPv4Address) and (
            candidate in _CGNAT
            or candidate in _THIS_NETWORK
            or candidate == _BROADCAST4
        ):
            return False
    return True


def is_allowed_fetch_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool = False
) -> bool:
    if allow_loopback and is_loopback_ip(addr):
        return True
    return is_public_global_ip(addr)


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def validate_fetch_url(url: str, *, allow_loopback: bool = False) -> ParsedUrl:
    """Validate an HTTP(S) URL strictly without urllib: https only unless allow_loopback is True."""
    if type(url) is not str or _CTRL_RE.search(url) or len(url) > 2048:
        raise ToolsRegistryError(REJECTED, "upstream URL is malformed")
    match = _URL_RE.fullmatch(url)
    if match is None:
        raise ToolsRegistryError(REJECTED, "upstream URL must be a valid http(s) URL")
    scheme = match.group("scheme").lower()
    authority = match.group("authority")
    path = match.group("path") or "/"
    query = match.group("query") or ""
    fragment = match.group("fragment") or ""

    if "@" in authority:
        raise ToolsRegistryError(
            REJECTED, "upstream URL must not contain userinfo credentials"
        )
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket <= 1:
            raise ToolsRegistryError(REJECTED, "upstream URL has malformed IPv6 host")
        host = authority[1:end_bracket].lower()
        rest = authority[end_bracket + 1 :]
        if not rest:
            port_str = ""
        elif rest.startswith(":"):
            port_str = rest[1:]
        else:
            raise ToolsRegistryError(REJECTED, "upstream URL has malformed authority")
    else:
        if authority.count(":") > 1:
            raise ToolsRegistryError(REJECTED, "upstream URL has malformed authority")
        if ":" in authority:
            host_raw, port_str = authority.split(":", 1)
        else:
            host_raw, port_str = authority, ""
        host = host_raw.lower()

    port: int | None = None
    if port_str:
        if not port_str.isascii() or not port_str.isdigit() or len(port_str) > 5:
            raise ToolsRegistryError(REJECTED, "upstream URL has an invalid port")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ToolsRegistryError(REJECTED, "upstream URL port out of range")

    if not host:
        raise ToolsRegistryError(REJECTED, "upstream URL must specify a hostname")

    ip = parse_ip_literal(host)
    if ip is None and not _HOSTNAME_RE.fullmatch(host):
        raise ToolsRegistryError(REJECTED, "upstream URL hostname is invalid")

    if scheme == "https":
        if ip is not None and not is_allowed_fetch_ip(
            ip, allow_loopback=allow_loopback
        ):
            raise ToolsRegistryError(
                REJECTED, "upstream URL host is not a public address"
            )
        return ParsedUrl(scheme, host, port, path, query, fragment)

    if scheme == "http" and allow_loopback and host in LOOPBACK_HOSTS:
        return ParsedUrl(scheme, host, port, path, query, fragment)

    raise ToolsRegistryError(
        REJECTED,
        "upstream URL must use https (plain http is allowed for loopback tests only)",
    )


def _encode_npm_package(package: str) -> str:
    # _PACKAGE_RE allows only [A-Za-z0-9._-], optional leading @scope/
    return package


# ---------------------------------------------------------------------------
# SemVer parsing, comparison, and range evaluation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            return f"{base}-{'.'.join(self.prerelease)}"
        return base

    def _sort_key(
        self,
    ) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
        if not self.prerelease:
            return (self.major, self.minor, self.patch, 1, ())
        parts: list[tuple[int, int | str]] = []
        for ident in self.prerelease:
            if ident.isdigit():
                parts.append((0, int(ident)))
            else:
                parts.append((1, ident))
        return (self.major, self.minor, self.patch, 0, tuple(parts))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._sort_key() < other._sort_key()

    def __le__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._sort_key() <= other._sort_key()

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._sort_key() > other._sort_key()

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._sort_key() >= other._sort_key()


def parse_semver(raw: str) -> SemVer:
    """Strictly parse a semantic version string (optional leading 'v')."""
    text = _check_clean_str(raw, "version", max_len=64).strip()
    match = _SEMVER_RE.fullmatch(text)
    if match is None:
        raise ToolsRegistryError(
            REJECTED,
            f"invalid semantic version: {sanitize_text(text, max_len=40)!r}",
        )
    pre = tuple(match.group(4).split(".")) if match.group(4) else ()
    for ident in pre:
        if len(ident) > 1 and ident.isdigit() and ident.startswith("0"):
            raise ToolsRegistryError(
                REJECTED,
                "invalid semantic version: numeric prerelease identifier has leading zero",
            )
    return SemVer(int(match.group(1)), int(match.group(2)), int(match.group(3)), pre)


def extract_semver(text: str) -> SemVer | None:
    """Extract the first semantic version from `--version` output or a release tag."""
    if not isinstance(text, str):
        return None
    cleaned = _CTRL_RE.sub(" ", text[:4096])
    match = _SEMVER_SEARCH_RE.search(cleaned)
    if match is None:
        return None
    pre_raw = match.group(4)
    pre = tuple(pre_raw.split(".")) if pre_raw else ()
    for ident in pre:
        if len(ident) > 1 and ident.isdigit() and ident.startswith("0"):
            return None
    return SemVer(int(match.group(1)), int(match.group(2)), int(match.group(3)), pre)


def _eval_comparator(version: SemVer, op: str, target: SemVer) -> bool:
    if op == ">=":
        return version >= target
    if op == "<=":
        return version <= target
    if op == ">":
        return version > target
    if op == "<":
        return version < target
    if op == "==":
        return version == target
    if op == "!=":
        return version != target
    raise ToolsRegistryError(REJECTED, f"unsupported semver operator: {op!r}")


def validate_semver_range(expr: str) -> tuple[tuple[str, SemVer], ...]:
    """Parse a comma-separated semver comparator range such as '>=0.164.0,<1.0.0'."""
    text = _check_clean_str(expr, "approved_range", max_len=128)
    parts = [part.strip() for part in text.split(",")]
    if not parts or any(not p for p in parts) or len(parts) > 8:
        raise ToolsRegistryError(
            REJECTED, "approved_range: expected 1 to 8 comma-separated comparators"
        )
    compiled: list[tuple[str, SemVer]] = []
    for part in parts:
        match = _RANGE_PART_RE.fullmatch(part)
        if match is None:
            raise ToolsRegistryError(
                REJECTED,
                f"approved_range: invalid comparator {sanitize_text(part, max_len=32)!r}",
            )
        compiled.append((match.group(1), parse_semver(match.group(2))))
    return tuple(compiled)


def matches_semver_range(version: SemVer, expr: str) -> bool:
    compiled = validate_semver_range(expr)
    return all(_eval_comparator(version, op, target) for op, target in compiled)


def parse_utc_timestamp(raw: str, label: str = "timestamp") -> dt.datetime:
    """Parse an ISO-8601 UTC timestamp (or YYYY-MM-DD date) into an aware UTC datetime."""
    text = _check_clean_str(raw, label, max_len=64).strip()
    if _ISO_DATE_RE.fullmatch(text):
        try:
            parsed_date = dt.date.fromisoformat(text)
        except ValueError as exc:
            raise ToolsRegistryError(REJECTED, f"{label}: invalid ISO date") from exc
        return dt.datetime(
            parsed_date.year, parsed_date.month, parsed_date.day, tzinfo=dt.UTC
        )
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ToolsRegistryError(
            REJECTED, f"{label}: invalid ISO-8601 timestamp"
        ) from exc
    if parsed.tzinfo is None:
        raise ToolsRegistryError(
            REJECTED, f"{label}: timestamp must include timezone (UTC 'Z' or offset)"
        )
    return parsed.astimezone(dt.UTC)


def format_utc_timestamp(moment: dt.datetime) -> str:
    return moment.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_availability(raw: object, *, strict: bool = False) -> AvailabilityState:
    """Validate against the hardware-agnostic 6-state availability model."""
    if isinstance(raw, str):
        found = _AVAILABILITY_MAP.get(raw)
        if found is not None:
            return found
    if strict:
        raise ToolsRegistryError(
            REJECTED,
            f"availability must be one of {', '.join(AVAILABILITY_STATES)}",
        )
    return "unknown"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovalVerdict:
    verdict: VerdictKind
    ref: str
    pinned_version: str | None = None
    reviewed_at: str | None = None


@dataclass(frozen=True)
class UpstreamSource:
    kind: UpstreamKind
    repo: str | None = None
    package: str | None = None
    url: str | None = None

    def target_url(self) -> str:
        if self.kind == "github_release":
            if not self.repo:
                raise ToolsRegistryError(
                    REJECTED, "github_release upstream requires 'repo'"
                )
            return f"https://api.github.com/repos/{self.repo}/releases/latest"
        if self.kind == "pypi":
            if not self.package:
                raise ToolsRegistryError(REJECTED, "pypi upstream requires 'package'")
            return f"https://pypi.org/pypi/{self.package}/json"
        if self.kind == "npm":
            if not self.package:
                raise ToolsRegistryError(REJECTED, "npm upstream requires 'package'")
            return f"https://registry.npmjs.org/{_encode_npm_package(self.package)}"
        if self.kind == "custom_json":
            if not self.url:
                raise ToolsRegistryError(
                    REJECTED, "custom_json upstream requires 'url'"
                )
            parts = validate_fetch_url(self.url, allow_loopback=True)
            if parts.query or parts.fragment:
                raise ToolsRegistryError(
                    REJECTED,
                    "custom_json upstream URL must not include query string or fragment",
                )
            return self.url
        raise ToolsRegistryError(REJECTED, f"unsupported upstream kind: {self.kind}")


@dataclass(frozen=True)
class HelpCheck:
    args: tuple[str, ...]
    required_tokens: tuple[str, ...]
    expected_exit: int | None = 0


@dataclass(frozen=True)
class VerifyContract:
    version_args: tuple[str, ...] = ("--version",)
    help_checks: tuple[HelpCheck, ...] = ()


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    required: bool = False
    min_version: str | None = None
    approved_versions: tuple[str, ...] = ()
    approved_ranges: tuple[str, ...] = ()
    approval_verdict: ApprovalVerdict | None = None
    upstream: UpstreamSource | None = None
    verify_contract: VerifyContract | None = None
    availability: AvailabilityState | None = None
    binary_sha256: str | None = None

    def is_version_rejected(self, version: SemVer) -> bool:
        verdict = self.approval_verdict
        if verdict is None or verdict.verdict != "rejected":
            return False
        if verdict.pinned_version is None:
            return True
        return parse_semver(verdict.pinned_version) == version

    def is_version_approved(self, version: SemVer) -> bool:
        if self.is_version_rejected(version):
            return False
        if self.min_version is not None and version < parse_semver(self.min_version):
            return False
        if any(parse_semver(v) == version for v in self.approved_versions):
            return True
        if any(matches_semver_range(version, expr) for expr in self.approved_ranges):
            return True
        verdict = self.approval_verdict
        if (
            verdict is not None
            and verdict.verdict == "approved"
            and verdict.pinned_version is not None
        ):
            return parse_semver(verdict.pinned_version) == version
        return False

    def has_approval_policy(self) -> bool:
        return bool(
            self.approved_versions
            or self.approved_ranges
            or (
                self.approval_verdict is not None
                and self.approval_verdict.verdict == "approved"
            )
        )


@dataclass(frozen=True)
class ArtifactPin:
    id: str
    kind: ArtifactKind
    path: str
    sha256: str
    verdict_ref: str = ""
    required: bool = True


@dataclass(frozen=True)
class ApiRegistryEntry:
    name: str
    availability: AvailabilityState = "unknown"
    pricing_updated_at: str | None = None
    max_pricing_age_days: int = DEFAULT_PRICING_MAX_AGE_DAYS
    configured_models: tuple[str, ...] = ()
    deprecated_models: tuple[str, ...] = ()
    remaining_budget_microdollars: int | None = None
    low_budget_threshold_microdollars: int | None = None


@dataclass(frozen=True)
class ToolManifest:
    schema_version: int = SCHEMA_VERSION
    cooldown_days: int = DEFAULT_COOLDOWN_DAYS
    tools: dict[str, ToolSpec] = field(default_factory=dict)
    artifacts: tuple[ArtifactPin, ...] = ()
    api_registries: dict[str, ApiRegistryEntry] = field(default_factory=dict)
    from_file: bool = False


@dataclass(frozen=True)
class CachedToolEntry:
    name: str
    installed_version: str | None = None
    binary_path: str | None = None
    binary_mtime_ns: int | None = None
    binary_size: int | None = None
    latest_version: str | None = None
    published_at: str | None = None
    source: str = ""
    status: str = "unknown"
    availability: AvailabilityState | None = None
    error: str = ""


@dataclass(frozen=True)
class ToolUpdatesCache:
    schema_version: int
    checked_at: str
    cooldown_days: int
    tools: dict[str, CachedToolEntry]


@dataclass(frozen=True)
class AdvisoryItem:
    kind: Literal["tool_update", "api_registry"]
    name: str
    state: str
    summary: str
    installed_version: str | None = None
    latest_version: str | None = None
    published_at: str | None = None
    cooldown_days: int | None = None


@dataclass(frozen=True)
class AdvisoryReport:
    status: Literal["ok", "no_cache", "cache_untrusted", "manifest_untrusted"]
    advisories: tuple[AdvisoryItem, ...]
    line: str
    diagnostic: str = ""


@dataclass(frozen=True)
class ToolVerifyResult:
    name: str
    status: Literal[
        "ok", "drift", "missing", "unreadable", "unconfigured", "disabled", "plan_ready"
    ]
    binary_path: str | None = None
    installed_version: str | None = None
    min_version: str | None = None
    availability: AvailabilityState | None = None
    missing_flags: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class ArtifactVerifyResult:
    id: str
    kind: str
    path: str
    status: Literal["ok", "drift", "missing", "unreadable"]
    expected_sha256: str
    actual_sha256: str | None = None
    detail: str = ""
    required: bool = True


# ---------------------------------------------------------------------------
# Portable starter tool catalog (100% provider-neutral, overrideable by manifest)
# ---------------------------------------------------------------------------

DEFAULT_TOOLS: dict[str, ToolSpec] = {
    "git": ToolSpec(
        name="git",
        binary="git",
        required=True,
        min_version="2.5.0",
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("worktree", "-h"),
                    required_tokens=("worktree",),
                    expected_exit=None,
                ),
            ),
        ),
    ),
    "gh": ToolSpec(
        name="gh",
        binary="gh",
        required=False,
        min_version="2.57.0",
        upstream=UpstreamSource(kind="github_release", repo="cli/cli"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("auth", "status", "--help"),
                    required_tokens=("--active",),
                    expected_exit=0,
                ),
            ),
        ),
    ),
    "shit": ToolSpec(
        name="shit",
        binary="shit",
        required=False,
        min_version="0.1.0",
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("--help",),
                    required_tokens=("doctor", "tools", "registry", "audit"),
                    expected_exit=0,
                ),
            ),
        ),
    ),
    "codex": ToolSpec(
        name="codex",
        binary="codex",
        required=False,
        upstream=UpstreamSource(kind="npm", package="@openai/codex"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(args=("--help",), required_tokens=("exec",), expected_exit=0),
                HelpCheck(
                    args=("exec", "--help"),
                    required_tokens=("--sandbox",),
                    expected_exit=0,
                ),
            ),
        ),
    ),
    "agy": ToolSpec(
        name="agy",
        binary="agy",
        required=False,
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("--help",), required_tokens=("--help",), expected_exit=0
                ),
            ),
        ),
    ),
    "git-bouncer": ToolSpec(
        name="git-bouncer",
        binary="bouncer",
        required=False,
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("scan", "--help"),
                    required_tokens=("--ref", "--json"),
                    expected_exit=0,
                ),
            ),
        ),
    ),
    "podman": ToolSpec(
        name="podman",
        binary="podman",
        required=False,
        upstream=UpstreamSource(kind="github_release", repo="containers/podman"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("run", "--help"),
                    required_tokens=("--default-mounts-file",),
                    expected_exit=0,
                ),
            ),
        ),
    ),
    "bwrap": ToolSpec(
        name="bwrap",
        binary="bwrap",
        required=False,
        upstream=UpstreamSource(kind="github_release", repo="containers/bubblewrap"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("--help",), required_tokens=("--bind-fd",), expected_exit=0
                ),
            ),
        ),
    ),
    "llama-swap": ToolSpec(
        name="llama-swap",
        binary="llama-swap",
        required=False,
        availability="unconfigured",
        upstream=UpstreamSource(kind="github_release", repo="mostlygeek/llama-swap"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("--help",), required_tokens=("--config",), expected_exit=0
                ),
            ),
        ),
    ),
    "ollama": ToolSpec(
        name="ollama",
        binary="ollama",
        required=False,
        availability="unconfigured",
        upstream=UpstreamSource(kind="github_release", repo="ollama/ollama"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(
                    args=("--help",), required_tokens=("serve",), expected_exit=0
                ),
            ),
        ),
    ),
}


# ---------------------------------------------------------------------------
# Paths and descriptor-relative 0600 file hygiene
# ---------------------------------------------------------------------------


def _stat_snapshot(info: Any) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
    )


def _xdg_base(env: Mapping[str, str], var: str, fallback: tuple[str, ...]) -> Path:
    raw = env.get(var, "").strip()
    if raw:
        _check_clean_str(raw, var, max_len=1024)
        candidate = Path(raw)
        if candidate.is_absolute() and ".." not in candidate.parts:
            return candidate
    home = env.get("HOME", "").strip()
    if not home:
        raise ToolsRegistryError(PRECONDITION, "HOME is not set")
    _check_clean_str(home, "HOME", max_len=1024)
    home_path = Path(home)
    if not home_path.is_absolute() or ".." in home_path.parts:
        raise ToolsRegistryError(
            CONFINEMENT, "HOME must be an absolute path without '..'"
        )
    return home_path.joinpath(*fallback)


def default_manifest_path(env: Mapping[str, str]) -> Path:
    override = env.get(ENV_MANIFEST, "").strip()
    if override:
        return validate_file_path(override, ENV_MANIFEST, env=env)
    return (
        _xdg_base(env, "XDG_CONFIG_HOME", (".config",)) / "shit" / "approved-tools.json"
    )


def default_cache_path(env: Mapping[str, str]) -> Path:
    override = env.get(ENV_CACHE, "").strip()
    if override:
        return validate_file_path(override, ENV_CACHE, env=env)
    return (
        _xdg_base(env, "XDG_STATE_HOME", (".local", "state"))
        / "shit"
        / "tool-updates-cache.json"
    )


def validate_file_path(
    raw: str | Path, label: str, *, env: Mapping[str, str] | None = None
) -> Path:
    text = _check_clean_str(str(raw), label, max_len=1024)
    if text.startswith("~/"):
        if env is None or not env.get("HOME", "").strip():
            raise ToolsRegistryError(
                PRECONDITION, f"{label}: '~/' requires HOME to be set"
            )
        home = _check_clean_str(env["HOME"].strip(), "HOME", max_len=1024)
        home_path = Path(home)
        if not home_path.is_absolute() or ".." in home_path.parts:
            raise ToolsRegistryError(
                CONFINEMENT, "HOME must be an absolute path without '..'"
            )
        path = home_path / text[2:]
    else:
        path = Path(text)
    if not path.is_absolute():
        raise ToolsRegistryError(CONFINEMENT, f"{label}: expected an absolute path")
    if ".." in path.parts:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: path traversal ('..') is not allowed"
        )
    if len(path.parts) < 2:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: path must name a file below '/'"
        )
    return path


def _check_ancestor_dir(
    fd: int, *, is_immediate_parent: bool, label: str, owner_only_parent: bool = True
) -> None:
    info = os.fstat(fd)
    euid = os.geteuid()
    if not stat.S_ISDIR(info.st_mode):
        raise ToolsRegistryError(CONFINEMENT, f"{label}: ancestor is not a directory")
    sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
    if is_immediate_parent:
        if owner_only_parent:
            if info.st_uid != euid or (info.st_mode & _GROUP_OR_OTHER_WRITE):
                raise ToolsRegistryError(
                    CONFINEMENT,
                    f"{label}: directory must be owned by current user and not group/world writable",
                )
            return
        if info.st_uid not in (euid, 0):
            raise ToolsRegistryError(
                CONFINEMENT,
                f"{label}: parent directory is not owned by current user or root",
            )
        if info.st_mode & _GROUP_OR_OTHER_WRITE:
            raise ToolsRegistryError(
                CONFINEMENT,
                f"{label}: parent directory is writable by group or others",
            )
        return
    if info.st_uid not in (euid, 0):
        raise ToolsRegistryError(
            CONFINEMENT,
            f"{label}: ancestor directory is not owned by current user or root",
        )
    if unsafe_write(info) and not sticky_root:
        raise ToolsRegistryError(
            CONFINEMENT,
            f"{label}: ancestor directory is writable by group or others",
        )


def _open_trusted_0600_file(path: Path, *, label: str) -> tuple[int, Any] | None:
    """Walk every path component from '/' with O_NOFOLLOW and verify 0600 single-link regular file."""
    validate_file_path(path, label)
    parts = path.parts
    parents = parts[1:-1]
    leaf = parts[-1]
    dir_fd: int | None = None
    try:
        try:
            dir_fd = os.open(parts[0], _DIR_FLAGS)
        except OSError as exc:
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: root directory cannot be opened safely"
            ) from exc
        _check_ancestor_dir(
            dir_fd, is_immediate_parent=(len(parents) == 0), label=label
        )
        for idx, part in enumerate(parents):
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise ToolsRegistryError(
                    CONFINEMENT,
                    f"{label}: ancestor cannot be opened without following symlinks",
                ) from exc
            os.close(dir_fd)
            dir_fd = nxt
            _check_ancestor_dir(
                dir_fd, is_immediate_parent=(idx == len(parents) - 1), label=label
            )
        try:
            file_fd = os.open(leaf, _FILE_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ToolsRegistryError(
                CONFINEMENT,
                f"{label}: file cannot be opened without following symlinks",
            ) from exc
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ToolsRegistryError(CONFINEMENT, f"{label}: must be a regular file")
        if info.st_uid != os.geteuid():
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: must be owned by current user"
            )
        if info.st_nlink != 1:
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: hardlinked files are refused"
            )
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise ToolsRegistryError(
                CONFINEMENT,
                f"{label}: permissions must be 0600 (got {stat.S_IMODE(info.st_mode):04o})",
            )
    except BaseException:
        os.close(file_fd)
        raise
    return file_fd, info


def _read_fd_bounded(fd: int, before: Any, limit: int, *, label: str) -> bytes:
    """Read up to `limit` bytes from the verified descriptor and check snapshot consistency."""
    try:
        if before.st_size > limit:
            raise ToolsRegistryError(INPUT_LIMIT, f"{label}: exceeds {limit} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ToolsRegistryError(INPUT_LIMIT, f"{label}: exceeds {limit} bytes")
        after = os.fstat(fd)
    except ToolsRegistryError:
        raise
    except OSError as exc:
        raise ToolsRegistryError(CONFINEMENT, f"{label}: unreadable file") from exc
    finally:
        os.close(fd)
    if _stat_snapshot(before) != _stat_snapshot(after) or total != before.st_size:
        raise ToolsRegistryError(CONFINEMENT, f"{label}: file changed while being read")
    return b"".join(chunks)


def _open_or_create_trusted_parent_fd(folder: Path, *, label: str) -> int:
    """Walk ancestors without following symlinks, create missing tail dirs 0700, return verified dir_fd."""
    if not folder.is_absolute() or ".." in folder.parts or len(folder.parts) < 2:
        raise ToolsRegistryError(CONFINEMENT, f"{label}: invalid parent directory path")
    parts = folder.parts
    dir_fd = os.open(parts[0], _DIR_FLAGS)
    try:
        _check_ancestor_dir(dir_fd, is_immediate_parent=False, label=label)
        for idx, part in enumerate(parts[1:]):
            is_last = idx == len(parts) - 2
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=dir_fd)
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except OSError as exc:
                raise ToolsRegistryError(
                    CONFINEMENT,
                    f"{label}: parent directory cannot be opened without following symlinks",
                ) from exc
            os.close(dir_fd)
            dir_fd = nxt
            _check_ancestor_dir(dir_fd, is_immediate_parent=is_last, label=label)
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _check_write_target(parent_fd: int, leaf: str, *, label: str) -> None:
    try:
        st = os.lstat(leaf, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: cannot inspect target path"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: refusing to overwrite symlink or non-regular file"
        )
    if st.st_uid != os.geteuid():
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: refusing to overwrite file owned by another user"
        )
    if st.st_nlink != 1:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: refusing to overwrite hardlinked file"
        )


@contextlib.contextmanager
def _dir_file_lock(parent_fd: int, lock_name: str, *, timeout: float = 2.0, label: str):
    """Acquire an exclusive advisory flock on a 0600 regular file inside `parent_fd`."""
    try:
        try:
            lock_fd = os.open(
                lock_name,
                os.O_RDWR
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
                | os.O_NONBLOCK
                | _CLOEXEC,
                0o600,
                dir_fd=parent_fd,
            )
            os.fchmod(lock_fd, 0o600)
        except FileExistsError:
            lock_fd = os.open(
                lock_name,
                os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC,
                dir_fd=parent_fd,
            )
    except OSError as exc:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: cannot open lock file safely"
        ) from exc
    try:
        info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: lock file must be user-owned 0600 regular file"
            )
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ToolsRegistryError(
                        INPUT_LIMIT, f"{label}: timed out waiting for cache lock"
                    ) from None
                time.sleep(min(remaining, 0.01))
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def _open_regular_nofollow_tree(path: Path, *, label: str) -> int:
    """Open `path` walking every ancestor from '/' with O_NOFOLLOW and ancestor trust checks."""
    parts = path.parts
    parents = parts[1:-1]
    leaf = parts[-1]
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        _check_ancestor_dir(
            dir_fd,
            is_immediate_parent=(len(parents) == 0),
            label=label,
            owner_only_parent=False,
        )
        for idx, part in enumerate(parents):
            nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            _check_ancestor_dir(
                dir_fd,
                is_immediate_parent=(idx == len(parents) - 1),
                label=label,
                owner_only_parent=False,
            )
        return os.open(leaf, _FILE_FLAGS, dir_fd=dir_fd)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def sha256_regular_file(
    path: Path, *, max_bytes: int = MAX_ARTIFACT_BYTES, label: str = "file"
) -> str:
    """Hash a single-link regular file via descriptor-relative O_NOFOLLOW | O_NONBLOCK opens."""
    validate_file_path(path, label)
    try:
        fd = _open_regular_nofollow_tree(path, label=label)
    except FileNotFoundError:
        raise
    except ToolsRegistryError:
        raise
    except OSError as exc:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}: cannot open regular file without following symlinks"
        ) from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ToolsRegistryError(CONFINEMENT, f"{label}: not a regular file")
        if before.st_nlink != 1:
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: hardlinked files are refused"
            )
        if before.st_uid not in (0, os.geteuid()):
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: file is not owned by current user or root"
            )
        if before.st_mode & _GROUP_OR_OTHER_WRITE:
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: file must not be group or world writable"
            )
        if before.st_size > max_bytes:
            raise ToolsRegistryError(
                INPUT_LIMIT, f"{label}: exceeds maximum size ({max_bytes} bytes)"
            )
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ToolsRegistryError(
                    INPUT_LIMIT, f"{label}: exceeds maximum size ({max_bytes} bytes)"
                )
            hasher.update(chunk)
        after = os.fstat(fd)
        if _stat_snapshot(before) != _stat_snapshot(after) or total != before.st_size:
            raise ToolsRegistryError(
                CONFINEMENT, f"{label}: file changed while hashing"
            )
        return hasher.hexdigest()
    finally:
        os.close(fd)


def find_trusted_binary(
    name: str, env: Mapping[str, str], *, exclude_cwd: bool = True
) -> str | None:
    """Resolve a plain executable name on PATH, verifying ancestor and target trust without subprocesses."""
    if not name or not _TOOL_NAME_RE.fullmatch(name):
        return None
    cwd = os.path.realpath(os.getcwd()) if exclude_cwd else ""
    euid = os.geteuid()
    for entry in env.get("PATH", "").split(":"):
        if not entry or not os.path.isabs(entry) or ".." in Path(entry).parts:
            continue
        candidate_str = os.path.join(entry, name)
        try:
            resolved_str = os.path.realpath(candidate_str)
        except OSError:
            continue
        if cwd and cwd != "/":
            try:
                if (
                    os.path.commonpath([cwd, os.path.abspath(candidate_str)]) == cwd
                    or os.path.commonpath([cwd, resolved_str]) == cwd
                ):
                    continue
            except ValueError:
                pass
        # Verify the PATH entry directory chain (allowing trusted root/user symlinks such as /bin -> /usr/bin)
        # and the resolved target's canonical chain.
        cand_parent = Path(entry)
        resolved_path = Path(resolved_str)
        try:
            p_fd = _open_trusted_path_entry(cand_parent, label=f"PATH entry {entry}")
            try:
                cand_lst = os.lstat(name, dir_fd=p_fd)
                if stat.S_ISLNK(cand_lst.st_mode) and cand_lst.st_uid not in (0, euid):
                    continue
            finally:
                os.close(p_fd)
            fd = _open_regular_nofollow_tree(resolved_path, label=f"binary {name}")
        except (OSError, ToolsRegistryError):
            continue
        try:
            info = os.fstat(fd)
            if (
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_uid in (0, euid)
                and (info.st_mode & _GROUP_OR_OTHER_WRITE) == 0
                and (info.st_mode & 0o111) != 0
            ):
                return resolved_str
        finally:
            os.close(fd)
    return None


def _open_trusted_path_entry(folder: Path, *, label: str) -> int:
    """Verify a PATH directory entry, allowing trusted symlinks owned by root or current user."""
    if not folder.is_absolute() or ".." in folder.parts:
        raise ToolsRegistryError(CONFINEMENT, f"{label}: invalid directory")
    euid = os.geteuid()
    current = folder
    for _ in range(8):
        parts = current.parts
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        rewritten: Path | None = None
        try:
            _check_ancestor_dir(
                dir_fd,
                is_immediate_parent=(len(parts) == 1),
                label=label,
                owner_only_parent=False,
            )
            prefix = Path(parts[0])
            for idx, part in enumerate(parts[1:]):
                prefix = prefix / part
                lst = os.lstat(part, dir_fd=dir_fd)
                if stat.S_ISLNK(lst.st_mode):
                    if lst.st_uid not in (0, euid):
                        raise ToolsRegistryError(
                            CONFINEMENT,
                            f"{label}: symlink is not owned by current user or root",
                        )
                    target_prefix = Path(os.path.realpath(str(prefix)))
                    tail = parts[idx + 2 :]
                    rewritten = target_prefix.joinpath(*tail) if tail else target_prefix
                    break
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = nxt
                _check_ancestor_dir(
                    dir_fd,
                    is_immediate_parent=(idx == len(parts) - 2),
                    label=label,
                    owner_only_parent=False,
                )
            if rewritten is None:
                return dir_fd
        except BaseException:
            os.close(dir_fd)
            raise
        os.close(dir_fd)
        current = rewritten
    raise ToolsRegistryError(CONFINEMENT, f"{label}: too many symlink hops")


# ---------------------------------------------------------------------------
# Manifest parsing and loading
# ---------------------------------------------------------------------------


def _decode_strict_json(raw: bytes, *, limit: int, label: str) -> Any:
    try:
        return records.parse_value(raw, limit, MAX_JSON_DEPTH)
    except ShitError as exc:
        raise ToolsRegistryError(
            exc.code,
            f"{label}: invalid JSON or exceeds size/depth limit",
        ) from None


def _parse_verdict(raw: Any, label: str) -> ApprovalVerdict:
    if not isinstance(raw, dict):
        raise ToolsRegistryError(REJECTED, f"{label}: expected an object")
    _check_keys(raw, _VERDICT_KEYS, label)
    verdict_str = _check_clean_str(raw.get("verdict"), f"{label}.verdict", max_len=32)
    verdict = _VERDICT_MAP.get(verdict_str)
    if verdict is None:
        raise ToolsRegistryError(
            REJECTED, f"{label}.verdict: must be one of {', '.join(VERDICT_VALUES)}"
        )
    ref = _check_clean_str(raw.get("ref"), f"{label}.ref", max_len=128)
    pinned: str | None = None
    if raw.get("pinned_version") is not None:
        pinned = str(
            parse_semver(
                _check_clean_str(
                    raw["pinned_version"], f"{label}.pinned_version", max_len=64
                )
            )
        )
    reviewed_at: str | None = None
    if raw.get("reviewed_at") is not None:
        raw_reviewed = _check_clean_str(
            raw["reviewed_at"], f"{label}.reviewed_at", max_len=64
        )
        parse_utc_timestamp(raw_reviewed, f"{label}.reviewed_at")
        reviewed_at = raw_reviewed
    return ApprovalVerdict(
        verdict=verdict,
        ref=ref,
        pinned_version=pinned,
        reviewed_at=reviewed_at,
    )


def _parse_upstream(raw: Any, label: str) -> UpstreamSource:
    if not isinstance(raw, dict):
        raise ToolsRegistryError(REJECTED, f"{label}: expected an object")
    _check_keys(raw, _UPSTREAM_KEYS, label)
    kind_str = _check_clean_str(raw.get("kind"), f"{label}.kind", max_len=32)
    kind = _UPSTREAM_KIND_MAP.get(kind_str)
    if kind is None:
        raise ToolsRegistryError(
            REJECTED, f"{label}.kind: must be one of {', '.join(UPSTREAM_KINDS)}"
        )
    repo: str | None = None
    package: str | None = None
    url: str | None = None
    if kind == "github_release":
        repo = _check_clean_str(raw.get("repo"), f"{label}.repo", max_len=200)
        if not _GITHUB_REPO_RE.fullmatch(repo):
            raise ToolsRegistryError(REJECTED, f"{label}.repo: expected owner/repo")
    elif kind in ("pypi", "npm"):
        package = _check_clean_str(raw.get("package"), f"{label}.package", max_len=160)
        if not _PACKAGE_RE.fullmatch(package):
            raise ToolsRegistryError(REJECTED, f"{label}.package: invalid package name")
    else:
        url = _check_clean_str(raw.get("url"), f"{label}.url", max_len=512)
        parts = validate_fetch_url(url, allow_loopback=True)
        if parts.query or parts.fragment:
            raise ToolsRegistryError(
                REJECTED, f"{label}.url: query strings and fragments are not allowed"
            )
    return UpstreamSource(kind=kind, repo=repo, package=package, url=url)


def _parse_contract(raw: Any, label: str) -> VerifyContract:
    if not isinstance(raw, dict):
        raise ToolsRegistryError(REJECTED, f"{label}: expected an object")
    _check_keys(raw, _CONTRACT_KEYS, label)
    version_args_raw = raw.get("version_args", ["--version"])
    if not isinstance(version_args_raw, list) or not (1 <= len(version_args_raw) <= 8):
        raise ToolsRegistryError(
            REJECTED, f"{label}.version_args: expected 1 to 8 arguments"
        )
    version_args = tuple(
        _check_clean_str(a, f"{label}.version_args", max_len=64)
        for a in version_args_raw
    )

    checks_raw = raw.get("help_checks", [])
    if not isinstance(checks_raw, list) or len(checks_raw) > 16:
        raise ToolsRegistryError(
            REJECTED, f"{label}.help_checks: expected a list of at most 16 checks"
        )
    checks: list[HelpCheck] = []
    for idx, item in enumerate(checks_raw):
        sub_label = f"{label}.help_checks[{idx}]"
        if not isinstance(item, dict):
            raise ToolsRegistryError(REJECTED, f"{sub_label}: expected an object")
        _check_keys(item, _HELP_CHECK_KEYS, sub_label)
        args_raw = item.get("args")
        if not isinstance(args_raw, list) or not (1 <= len(args_raw) <= 8):
            raise ToolsRegistryError(
                REJECTED, f"{sub_label}.args: expected 1 to 8 arguments"
            )
        args = tuple(
            _check_clean_str(a, f"{sub_label}.args", max_len=64) for a in args_raw
        )
        tokens_raw = item.get("required_tokens", [])
        if not isinstance(tokens_raw, list) or len(tokens_raw) > 32:
            raise ToolsRegistryError(
                REJECTED,
                f"{sub_label}.required_tokens: expected a list of at most 32 tokens",
            )
        tokens = tuple(
            _check_clean_str(t, f"{sub_label}.required_tokens", max_len=128)
            for t in tokens_raw
        )
        expected_exit: int | None = 0
        if "expected_exit" in item:
            if item["expected_exit"] is None:
                expected_exit = None
            else:
                expected_exit = _check_int(
                    item["expected_exit"],
                    f"{sub_label}.expected_exit",
                    minimum=0,
                    maximum=255,
                )
        checks.append(
            HelpCheck(args=args, required_tokens=tokens, expected_exit=expected_exit)
        )
    return VerifyContract(version_args=version_args, help_checks=tuple(checks))


def _parse_tool_spec(name: str, raw: Any, base: ToolSpec | None = None) -> ToolSpec:
    if not _TOOL_NAME_RE.fullmatch(name):
        raise ToolsRegistryError(
            REJECTED, f"tools.{sanitize_text(name, max_len=40)}: invalid tool name"
        )
    if not isinstance(raw, dict):
        raise ToolsRegistryError(REJECTED, f"tools.{name}: expected an object")
    _check_keys(raw, _TOOL_KEYS, f"tools.{name}")

    binary = base.binary if base else name
    if "binary" in raw:
        binary = _check_clean_str(raw["binary"], f"tools.{name}.binary", max_len=64)
        if not _TOOL_NAME_RE.fullmatch(binary) or Path(binary).name != binary:
            raise ToolsRegistryError(
                REJECTED, f"tools.{name}.binary: must be a plain executable name"
            )

    required = base.required if base else False
    if "required" in raw:
        required = _check_bool(raw["required"], f"tools.{name}.required")

    min_version = base.min_version if base else None
    if "min_version" in raw:
        if raw["min_version"] is None:
            min_version = None
        else:
            min_version = str(
                parse_semver(
                    _check_clean_str(raw["min_version"], f"tools.{name}.min_version")
                )
            )

    approved_versions = base.approved_versions if base else ()
    if "approved_versions" in raw:
        av_raw = raw["approved_versions"]
        if not isinstance(av_raw, list) or len(av_raw) > 64:
            raise ToolsRegistryError(
                REJECTED,
                f"tools.{name}.approved_versions: expected a list of at most 64 versions",
            )
        approved_versions = tuple(
            str(parse_semver(_check_clean_str(v, f"tools.{name}.approved_versions")))
            for v in av_raw
        )

    approved_ranges = base.approved_ranges if base else ()
    if "approved_ranges" in raw:
        ar_raw = raw["approved_ranges"]
        if not isinstance(ar_raw, list) or len(ar_raw) > 16:
            raise ToolsRegistryError(
                REJECTED,
                f"tools.{name}.approved_ranges: expected a list of at most 16 ranges",
            )
        parsed_ranges: list[str] = []
        for expr in ar_raw:
            expr_str = _check_clean_str(
                expr, f"tools.{name}.approved_ranges", max_len=128
            )
            validate_semver_range(expr_str)
            parsed_ranges.append(expr_str)
        approved_ranges = tuple(parsed_ranges)

    verdict = base.approval_verdict if base else None
    if "approval_verdict" in raw:
        if raw["approval_verdict"] is None:
            verdict = None
        else:
            verdict = _parse_verdict(
                raw["approval_verdict"], f"tools.{name}.approval_verdict"
            )

    upstream = base.upstream if base else None
    if "upstream" in raw:
        upstream = (
            None
            if raw["upstream"] is None
            else _parse_upstream(raw["upstream"], f"tools.{name}.upstream")
        )

    contract = base.verify_contract if base else None
    if "verify_contract" in raw:
        contract = (
            None
            if raw["verify_contract"] is None
            else _parse_contract(
                raw["verify_contract"], f"tools.{name}.verify_contract"
            )
        )

    availability = base.availability if base else None
    if "availability" in raw:
        availability = (
            None
            if raw["availability"] is None
            else classify_availability(raw["availability"], strict=True)
        )

    binary_sha256 = base.binary_sha256 if base else None
    if "binary_sha256" in raw:
        if raw["binary_sha256"] is None:
            binary_sha256 = None
        else:
            digest = _check_clean_str(
                raw["binary_sha256"], f"tools.{name}.binary_sha256", max_len=64
            )
            if not _SHA256_RE.fullmatch(digest):
                raise ToolsRegistryError(
                    REJECTED,
                    f"tools.{name}.binary_sha256: expected 64 lowercase hex characters",
                )
            binary_sha256 = digest

    return ToolSpec(
        name=name,
        binary=binary,
        required=required,
        min_version=min_version,
        approved_versions=approved_versions,
        approved_ranges=approved_ranges,
        approval_verdict=verdict,
        upstream=upstream,
        verify_contract=contract,
        availability=availability,
        binary_sha256=binary_sha256,
    )


def _parse_artifact_pin(raw: Any, idx: int) -> ArtifactPin:
    label = f"artifacts[{idx}]"
    if not isinstance(raw, dict):
        raise ToolsRegistryError(REJECTED, f"{label}: expected an object")
    _check_keys(raw, _ARTIFACT_KEYS, label)
    art_id = _check_clean_str(raw.get("id"), f"{label}.id", max_len=128)
    if not _ARTIFACT_ID_RE.fullmatch(art_id):
        raise ToolsRegistryError(REJECTED, f"{label}.id: invalid artifact identifier")
    kind_str = _check_clean_str(raw.get("kind"), f"{label}.kind", max_len=32)
    kind = _ARTIFACT_KIND_MAP.get(kind_str)
    if kind is None:
        raise ToolsRegistryError(
            REJECTED, f"{label}.kind: must be one of {', '.join(ARTIFACT_KINDS)}"
        )
    path_str = _check_clean_str(raw.get("path"), f"{label}.path", max_len=1024)
    if not path_str.startswith(("/", "~/")) or ".." in Path(path_str).parts:
        raise ToolsRegistryError(
            CONFINEMENT, f"{label}.path: must be an absolute or ~/ path without '..'"
        )
    sha256 = _check_clean_str(raw.get("sha256"), f"{label}.sha256", max_len=64)
    if not _SHA256_RE.fullmatch(sha256):
        raise ToolsRegistryError(
            REJECTED, f"{label}.sha256: expected 64 lowercase hex characters"
        )
    verdict_ref = ""
    if "verdict_ref" in raw and raw["verdict_ref"] is not None:
        verdict_ref = _check_clean_str(
            raw["verdict_ref"], f"{label}.verdict_ref", allow_empty=True, max_len=128
        )
    required = _check_bool(raw.get("required", True), f"{label}.required")
    return ArtifactPin(
        id=art_id,
        kind=kind,
        path=path_str,
        sha256=sha256,
        verdict_ref=verdict_ref,
        required=required,
    )


def _parse_api_registry(name: str, raw: Any) -> ApiRegistryEntry:
    if not _TOOL_NAME_RE.fullmatch(name):
        raise ToolsRegistryError(
            REJECTED,
            f"api_registries.{sanitize_text(name, max_len=40)}: invalid provider name",
        )
    if not isinstance(raw, dict):
        raise ToolsRegistryError(REJECTED, f"api_registries.{name}: expected an object")
    _check_keys(raw, _API_REGISTRY_KEYS, f"api_registries.{name}")
    availability = classify_availability(
        raw.get("availability", "unknown"), strict=True
    )
    pricing_updated_at: str | None = None
    if raw.get("pricing_updated_at") is not None:
        raw_ts = _check_clean_str(
            raw["pricing_updated_at"],
            f"api_registries.{name}.pricing_updated_at",
            max_len=64,
        )
        parse_utc_timestamp(raw_ts, f"api_registries.{name}.pricing_updated_at")
        pricing_updated_at = raw_ts
    max_age = _check_int(
        raw.get("max_pricing_age_days", DEFAULT_PRICING_MAX_AGE_DAYS),
        f"api_registries.{name}.max_pricing_age_days",
        minimum=1,
        maximum=365,
    )
    configured_raw = raw.get("configured_models", [])
    if not isinstance(configured_raw, list) or len(configured_raw) > 64:
        raise ToolsRegistryError(
            REJECTED,
            f"api_registries.{name}.configured_models: expected list of at most 64 model IDs",
        )
    configured = tuple(
        _check_clean_str(m, f"api_registries.{name}.configured_models", max_len=128)
        for m in configured_raw
    )
    deprecated_raw = raw.get("deprecated_models", [])
    if not isinstance(deprecated_raw, list) or len(deprecated_raw) > 128:
        raise ToolsRegistryError(
            REJECTED,
            f"api_registries.{name}.deprecated_models: expected list of at most 128 model IDs",
        )
    deprecated = tuple(
        _check_clean_str(m, f"api_registries.{name}.deprecated_models", max_len=128)
        for m in deprecated_raw
    )
    remaining: int | None = None
    if raw.get("remaining_budget_microdollars") is not None:
        remaining = _check_int(
            raw["remaining_budget_microdollars"],
            f"api_registries.{name}.remaining_budget_microdollars",
            minimum=0,
            maximum=10**15,
        )
    threshold: int | None = None
    if raw.get("low_budget_threshold_microdollars") is not None:
        threshold = _check_int(
            raw["low_budget_threshold_microdollars"],
            f"api_registries.{name}.low_budget_threshold_microdollars",
            minimum=0,
            maximum=10**15,
        )
    return ApiRegistryEntry(
        name=name,
        availability=availability,
        pricing_updated_at=pricing_updated_at,
        max_pricing_age_days=max_age,
        configured_models=configured,
        deprecated_models=deprecated,
        remaining_budget_microdollars=remaining,
        low_budget_threshold_microdollars=threshold,
    )


def parse_manifest(
    data: Any, *, include_defaults: bool = True, from_file: bool = True
) -> ToolManifest:
    """Validate a decoded JSON manifest object into a ToolManifest."""
    if not isinstance(data, dict):
        raise ToolsRegistryError(REJECTED, "manifest: expected a JSON object")
    _check_keys(data, _MANIFEST_KEYS, "manifest")
    version = _check_int(
        data.get("schema_version"), "manifest.schema_version", minimum=1, maximum=1
    )
    cooldown_days = _check_int(
        data.get("cooldown_days", DEFAULT_COOLDOWN_DAYS),
        "manifest.cooldown_days",
        minimum=0,
        maximum=MAX_COOLDOWN_DAYS,
    )

    tools: dict[str, ToolSpec] = dict(DEFAULT_TOOLS) if include_defaults else {}
    tools_raw = data.get("tools", {})
    if not isinstance(tools_raw, dict) or len(tools_raw) > MAX_TOOLS:
        raise ToolsRegistryError(
            REJECTED,
            f"manifest.tools: expected an object with at most {MAX_TOOLS} tools",
        )
    for name, raw_spec in tools_raw.items():
        if type(name) is not str:
            raise ToolsRegistryError(
                REJECTED, "manifest.tools: tool names must be strings"
            )
        tools[name] = _parse_tool_spec(name, raw_spec, base=tools.get(name))
    if len(tools) > MAX_TOOLS:
        raise ToolsRegistryError(
            INPUT_LIMIT,
            f"manifest.tools: merged tool count ({len(tools)}) exceeds maximum ({MAX_TOOLS})",
        )

    artifacts_raw = data.get("artifacts", [])
    if not isinstance(artifacts_raw, list) or len(artifacts_raw) > MAX_ARTIFACTS:
        raise ToolsRegistryError(
            REJECTED,
            f"manifest.artifacts: expected a list of at most {MAX_ARTIFACTS} artifacts",
        )
    seen_ids: set[str] = set()
    artifacts: list[ArtifactPin] = []
    for idx, item in enumerate(artifacts_raw):
        pin = _parse_artifact_pin(item, idx)
        if pin.id in seen_ids:
            raise ToolsRegistryError(
                REJECTED, f"manifest.artifacts: duplicate artifact id {pin.id!r}"
            )
        seen_ids.add(pin.id)
        artifacts.append(pin)

    api_raw = data.get("api_registries", {})
    if not isinstance(api_raw, dict) or len(api_raw) > MAX_API_REGISTRIES:
        raise ToolsRegistryError(
            REJECTED,
            f"manifest.api_registries: expected an object with at most {MAX_API_REGISTRIES} entries",
        )
    api_registries: dict[str, ApiRegistryEntry] = {}
    for provider, raw_entry in api_raw.items():
        if type(provider) is not str:
            raise ToolsRegistryError(
                REJECTED, "manifest.api_registries: provider names must be strings"
            )
        api_registries[provider] = _parse_api_registry(provider, raw_entry)

    return ToolManifest(
        schema_version=version,
        cooldown_days=cooldown_days,
        tools=tools,
        artifacts=tuple(artifacts),
        api_registries=api_registries,
        from_file=from_file,
    )


def default_manifest() -> ToolManifest:
    return ToolManifest(
        schema_version=SCHEMA_VERSION,
        cooldown_days=DEFAULT_COOLDOWN_DAYS,
        tools=dict(DEFAULT_TOOLS),
        artifacts=(),
        api_registries={},
        from_file=False,
    )


def load_manifest(
    path: Path,
    *,
    required: bool = False,
    include_defaults: bool = True,
) -> ToolManifest:
    """Read and validate an 0600 approved-tools manifest; returns defaults if absent and not required."""
    opened = _open_trusted_0600_file(path, label="manifest")
    if opened is None:
        if required:
            raise ToolsRegistryError(
                PRECONDITION, "manifest: approved-tools manifest file does not exist"
            )
        return default_manifest()
    fd, before = opened
    raw = _read_fd_bounded(fd, before, MAX_MANIFEST_BYTES, label="manifest")
    decoded = _decode_strict_json(raw, limit=MAX_MANIFEST_BYTES, label="manifest")
    return parse_manifest(decoded, include_defaults=include_defaults, from_file=True)


# ---------------------------------------------------------------------------
# Cache reading and atomic 0600 writing
# ---------------------------------------------------------------------------


def parse_cache(data: Any) -> ToolUpdatesCache:
    if not isinstance(data, dict):
        raise ToolsRegistryError(REJECTED, "cache: expected a JSON object")
    _check_keys(data, _CACHE_KEYS, "cache")
    version = _check_int(
        data.get("schema_version"), "cache.schema_version", minimum=1, maximum=1
    )
    checked_at = _check_clean_str(
        data.get("checked_at"), "cache.checked_at", max_len=64
    )
    parse_utc_timestamp(checked_at, "cache.checked_at")
    cooldown_days = _check_int(
        data.get("cooldown_days", DEFAULT_COOLDOWN_DAYS),
        "cache.cooldown_days",
        minimum=0,
        maximum=MAX_COOLDOWN_DAYS,
    )
    tools_raw = data.get("tools")
    if not isinstance(tools_raw, dict) or len(tools_raw) > MAX_TOOLS:
        raise ToolsRegistryError(
            REJECTED,
            f"cache.tools: expected an object with at most {MAX_TOOLS} entries",
        )

    tools: dict[str, CachedToolEntry] = {}
    for name, raw_entry in tools_raw.items():
        if type(name) is not str or not _TOOL_NAME_RE.fullmatch(name):
            raise ToolsRegistryError(REJECTED, "cache.tools: invalid tool name")
        if not isinstance(raw_entry, dict):
            raise ToolsRegistryError(
                REJECTED, f"cache.tools.{name}: expected an object"
            )
        _check_keys(raw_entry, _CACHE_TOOL_KEYS, f"cache.tools.{name}")

        installed: str | None = None
        if raw_entry.get("installed_version") is not None:
            installed = str(
                parse_semver(
                    _check_clean_str(
                        raw_entry["installed_version"],
                        f"cache.tools.{name}.installed_version",
                    )
                )
            )
        binary_path: str | None = None
        if raw_entry.get("binary_path") is not None:
            bp = _check_clean_str(
                raw_entry["binary_path"],
                f"cache.tools.{name}.binary_path",
                max_len=1024,
            )
            if not Path(bp).is_absolute() or ".." in Path(bp).parts:
                raise ToolsRegistryError(
                    CONFINEMENT,
                    f"cache.tools.{name}.binary_path: expected absolute path without '..'",
                )
            binary_path = bp
        mtime_ns: int | None = None
        if raw_entry.get("binary_mtime_ns") is not None:
            mtime_ns = _check_int(
                raw_entry["binary_mtime_ns"],
                f"cache.tools.{name}.binary_mtime_ns",
                minimum=0,
                maximum=10**20,
            )
        binary_size: int | None = None
        if raw_entry.get("binary_size") is not None:
            binary_size = _check_int(
                raw_entry["binary_size"],
                f"cache.tools.{name}.binary_size",
                minimum=0,
                maximum=10**12,
            )
        latest: str | None = None
        if raw_entry.get("latest_version") is not None:
            latest = str(
                parse_semver(
                    _check_clean_str(
                        raw_entry["latest_version"],
                        f"cache.tools.{name}.latest_version",
                    )
                )
            )
        published_at: str | None = None
        if raw_entry.get("published_at") is not None:
            pub = _check_clean_str(
                raw_entry["published_at"],
                f"cache.tools.{name}.published_at",
                max_len=64,
            )
            parse_utc_timestamp(pub, f"cache.tools.{name}.published_at")
            published_at = pub
        source = _check_clean_str(
            raw_entry.get("source", ""), f"cache.tools.{name}.source", allow_empty=True
        )
        status = _check_clean_str(
            raw_entry.get("status", "unknown"),
            f"cache.tools.{name}.status",
            max_len=64,
        )
        availability: AvailabilityState | None = None
        if raw_entry.get("availability") is not None:
            availability = classify_availability(raw_entry["availability"], strict=True)
        error = _check_clean_str(
            raw_entry.get("error", ""),
            f"cache.tools.{name}.error",
            allow_empty=True,
            max_len=256,
        )
        tools[name] = CachedToolEntry(
            name=name,
            installed_version=installed,
            binary_path=binary_path,
            binary_mtime_ns=mtime_ns,
            binary_size=binary_size,
            latest_version=latest,
            published_at=published_at,
            source=source,
            status=status,
            availability=availability,
            error=error,
        )
    return ToolUpdatesCache(
        schema_version=version,
        checked_at=checked_at,
        cooldown_days=cooldown_days,
        tools=tools,
    )


def read_cache(path: Path) -> ToolUpdatesCache | None:
    """Read and strictly validate the 0600 tool-updates cache file; None if missing."""
    opened = _open_trusted_0600_file(path, label="cache")
    if opened is None:
        return None
    fd, before = opened
    raw = _read_fd_bounded(fd, before, MAX_CACHE_BYTES, label="cache")
    decoded = _decode_strict_json(raw, limit=MAX_CACHE_BYTES, label="cache")
    return parse_cache(decoded)


def write_cache(
    path: Path,
    cache: ToolUpdatesCache,
    *,
    merge_existing: bool = False,
    preserve_prior_on_unavailable: bool = True,
) -> ToolUpdatesCache:
    """Atomically persist the tool-updates cache as a locked 0600 regular file."""
    validate_file_path(path, "cache")
    parent_fd = _open_or_create_trusted_parent_fd(path.parent, label="cache")
    leaf = path.name
    lock_name = f".{leaf}.lock"
    try:
        with _dir_file_lock(parent_fd, lock_name, timeout=2.0, label="cache"):
            existing: ToolUpdatesCache | None = None
            if merge_existing:
                existing = read_cache(path)
            elif preserve_prior_on_unavailable:
                with contextlib.suppress(ToolsRegistryError):
                    existing = read_cache(path)

            updated_tools: dict[str, CachedToolEntry] = {}
            for name, entry in cache.tools.items():
                if (
                    preserve_prior_on_unavailable
                    and existing is not None
                    and entry.status == "unavailable"
                    and entry.latest_version is None
                    and entry.published_at is None
                    and entry.installed_version is not None
                    and entry.binary_path is not None
                ):
                    prev = existing.tools.get(name)
                    if (
                        prev is not None
                        and prev.latest_version is not None
                        and prev.published_at is not None
                        and (
                            not prev.source
                            or not entry.source
                            or prev.source == entry.source
                        )
                    ):
                        entry = CachedToolEntry(
                            name=entry.name,
                            installed_version=entry.installed_version,
                            binary_path=entry.binary_path,
                            binary_mtime_ns=entry.binary_mtime_ns,
                            binary_size=entry.binary_size,
                            latest_version=prev.latest_version,
                            published_at=prev.published_at,
                            source=entry.source,
                            status=entry.status,
                            availability=entry.availability,
                            error=entry.error,
                        )
                updated_tools[name] = entry

            if merge_existing and existing is not None:
                merged_tools = dict(existing.tools)
                merged_tools.update(updated_tools)
            else:
                merged_tools = updated_tools

            final_cache = ToolUpdatesCache(
                schema_version=cache.schema_version,
                checked_at=cache.checked_at,
                cooldown_days=cache.cooldown_days,
                tools=merged_tools,
            )
            if len(final_cache.tools) > MAX_TOOLS:
                raise ToolsRegistryError(
                    INPUT_LIMIT,
                    f"cache: tool entry count ({len(final_cache.tools)}) exceeds maximum ({MAX_TOOLS})",
                )
            payload: dict[str, Any] = {
                "schema_version": final_cache.schema_version,
                "checked_at": final_cache.checked_at,
                "cooldown_days": final_cache.cooldown_days,
                "tools": {
                    name: {
                        "installed_version": entry.installed_version,
                        "binary_path": entry.binary_path,
                        "binary_mtime_ns": entry.binary_mtime_ns,
                        "binary_size": entry.binary_size,
                        "latest_version": entry.latest_version,
                        "published_at": entry.published_at,
                        "source": entry.source,
                        "status": entry.status,
                        "availability": entry.availability,
                        "error": entry.error,
                    }
                    for name, entry in sorted(final_cache.tools.items())
                },
            }
            raw_bytes = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode(
                "utf-8"
            )
            if len(raw_bytes) > MAX_CACHE_BYTES:
                raise ToolsRegistryError(
                    INPUT_LIMIT,
                    f"cache: serialized payload exceeds {MAX_CACHE_BYTES} bytes",
                )
            _check_write_target(parent_fd, leaf, label="cache")

            tmp_name: str | None = None
            tmp_fd: int | None = None
            for _ in range(16):
                candidate = f".{leaf}.{secrets.token_hex(8)}.tmp"
                try:
                    tmp_fd = os.open(
                        candidate,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC,
                        0o600,
                        dir_fd=parent_fd,
                    )
                    tmp_name = candidate
                    break
                except FileExistsError:
                    continue
            if tmp_fd is None or tmp_name is None:
                raise ToolsRegistryError(
                    CONFINEMENT, "cache: could not allocate temporary file"
                )
            renamed = False
            try:
                with os.fdopen(tmp_fd, "wb") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    handle.write(raw_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
                _check_write_target(parent_fd, leaf, label="cache")
                os.rename(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                renamed = True
                os.fsync(parent_fd)
            finally:
                if not renamed:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_name, dir_fd=parent_fd)
            return final_cache
    except ToolsRegistryError:
        raise
    except (OSError, ValueError) as exc:
        raise ToolsRegistryError(
            CONFINEMENT,
            f"cache: atomic write failed: {sanitize_text(str(exc), max_len=120)}",
        ) from exc
    finally:
        os.close(parent_fd)


# ---------------------------------------------------------------------------
# Upstream payload parsing, cooldown classification, and offline plans
# ---------------------------------------------------------------------------


def extract_release_info(
    kind: UpstreamKind, payload: Any
) -> tuple[SemVer, dt.datetime]:
    """Extract (latest_semver, published_at_utc) from a validated upstream JSON payload."""
    if not isinstance(payload, dict):
        raise ToolsRegistryError(REJECTED, "upstream payload must be a JSON object")

    if kind == "github_release":
        tag = payload.get("tag_name")
        pub = payload.get("published_at")
        if not isinstance(tag, str) or not isinstance(pub, str):
            raise ToolsRegistryError(
                REJECTED, "github_release payload missing tag_name or published_at"
            )
        ver = extract_semver(tag)
        if ver is None:
            raise ToolsRegistryError(
                REJECTED, "github_release tag_name is not a valid semver"
            )
        return ver, parse_utc_timestamp(pub, "published_at")

    if kind == "pypi":
        info = payload.get("info")
        releases = payload.get("releases")
        if not isinstance(info, dict) or not isinstance(releases, dict):
            raise ToolsRegistryError(REJECTED, "pypi payload missing info or releases")
        ver_str = info.get("version")
        if not isinstance(ver_str, str):
            raise ToolsRegistryError(REJECTED, "pypi payload missing info.version")
        ver = parse_semver(ver_str)
        files = releases.get(ver_str)
        if not isinstance(files, list) or not files:
            raise ToolsRegistryError(
                REJECTED, "pypi payload missing release upload metadata"
            )
        timestamps: list[dt.datetime] = []
        for entry in files:
            if isinstance(entry, dict):
                ts = entry.get("upload_time_iso_8601") or entry.get("upload_time")
                if isinstance(ts, str):
                    if not ts.endswith("Z") and "+" not in ts:
                        ts = ts + "Z"
                    timestamps.append(parse_utc_timestamp(ts, "upload_time"))
        if not timestamps:
            raise ToolsRegistryError(
                REJECTED, "pypi payload has no valid upload timestamp"
            )
        return ver, min(timestamps)

    if kind == "npm":
        dist_tags = payload.get("dist-tags")
        times = payload.get("time")
        if not isinstance(dist_tags, dict) or not isinstance(times, dict):
            raise ToolsRegistryError(REJECTED, "npm payload missing dist-tags or time")
        latest_tag = dist_tags.get("latest")
        if not isinstance(latest_tag, str):
            raise ToolsRegistryError(REJECTED, "npm payload missing dist-tags.latest")
        ver = parse_semver(latest_tag)
        pub = times.get(latest_tag)
        if not isinstance(pub, str):
            raise ToolsRegistryError(
                REJECTED, "npm payload missing publish time for latest version"
            )
        return ver, parse_utc_timestamp(pub, "published_at")

    ver_raw = payload.get("version")
    pub_raw = payload.get("published_at")
    if not isinstance(ver_raw, str) or not isinstance(pub_raw, str):
        raise ToolsRegistryError(
            REJECTED, "custom_json payload missing version or published_at"
        )
    return parse_semver(ver_raw), parse_utc_timestamp(pub_raw, "published_at")


def classify_update_state(
    spec: ToolSpec,
    *,
    installed_ver: SemVer | None,
    latest_ver: SemVer,
    published_at: dt.datetime,
    now: dt.datetime,
    cooldown_days: int,
) -> str:
    if installed_ver is None:
        return "not_installed"
    if latest_ver <= installed_ver:
        return "current"
    if spec.is_version_rejected(latest_ver):
        return "rejected"
    if published_at > now:
        return "within_cooldown"
    elapsed = now - published_at
    if elapsed < dt.timedelta(days=cooldown_days):
        return "within_cooldown"
    if spec.is_version_approved(latest_ver):
        return "approved_ready"
    return "needs_inspection"


def build_check_plan(
    manifest: ToolManifest,
    *,
    manifest_path: Path,
    cache_path: Path,
    cooldown_days: int | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    only_tools: Sequence[str] = (),
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Validate arguments and produce a deterministic execution plan for `scripts/tools_run.py check`."""
    effective_cooldown = (
        manifest.cooldown_days if cooldown_days is None else cooldown_days
    )
    _check_int(
        effective_cooldown, "cooldown_days", minimum=0, maximum=MAX_COOLDOWN_DAYS
    )
    effective_timeout = validate_timeout(timeout)

    selected = list(only_tools) if only_tools else sorted(manifest.tools)
    for name in selected:
        if name not in manifest.tools:
            raise ToolsRegistryError(
                USAGE, f"unknown tool: {sanitize_text(name, max_len=64)}"
            )

    planned: list[dict[str, Any]] = []
    for name in selected:
        spec = manifest.tools[name]
        source_url: str | None = None
        if spec.upstream is not None:
            raw_url = spec.upstream.target_url()
            parsed = validate_fetch_url(raw_url, allow_loopback=allow_loopback)
            source_url = parsed.sanitized_source()
        planned.append(
            {
                "name": spec.name,
                "binary": spec.binary,
                "availability": spec.availability,
                "upstream_kind": spec.upstream.kind if spec.upstream else None,
                "source_url": source_url,
                "binary_sha256_pinned": spec.binary_sha256 is not None,
            }
        )
    return {
        "schema": "shit-tools-check-plan",
        "schema_version": SCHEMA_VERSION,
        "manifest_path": str(manifest_path),
        "cache_path": str(cache_path),
        "cooldown_days": effective_cooldown,
        "timeout_seconds": effective_timeout,
        "tools": planned,
    }


# ---------------------------------------------------------------------------
# Strictly offline fast-path advisory (`shit tools advisory`)
# ---------------------------------------------------------------------------


def _evaluate_api_registries(
    manifest: ToolManifest, now: dt.datetime
) -> list[AdvisoryItem]:
    items: list[AdvisoryItem] = []
    for name in sorted(manifest.api_registries):
        entry = manifest.api_registries[name]
        if entry.availability in ("disabled", "unconfigured"):
            continue
        if entry.pricing_updated_at is not None:
            updated = parse_utc_timestamp(
                entry.pricing_updated_at, "pricing_updated_at"
            )
            elapsed = now - updated
            if elapsed > dt.timedelta(days=entry.max_pricing_age_days):
                age_days = elapsed.days
                items.append(
                    AdvisoryItem(
                        kind="api_registry",
                        name=name,
                        state="stale_pricing",
                        summary=(
                            f"{name} pricing table stale "
                            f"({age_days}d+ > {entry.max_pricing_age_days}d)"
                        ),
                    )
                )
        deprecated_set = set(entry.deprecated_models)
        hit = sorted(m for m in entry.configured_models if m in deprecated_set)
        if hit:
            shown = ", ".join(sanitize_text(m, max_len=48) for m in hit[:3])
            items.append(
                AdvisoryItem(
                    kind="api_registry",
                    name=name,
                    state="deprecated_model",
                    summary=f"{name} uses deprecated model(s): {shown}",
                )
            )
        if (
            entry.remaining_budget_microdollars is not None
            and entry.low_budget_threshold_microdollars is not None
            and entry.remaining_budget_microdollars
            <= entry.low_budget_threshold_microdollars
        ):
            dollars = entry.remaining_budget_microdollars / 1_000_000
            items.append(
                AdvisoryItem(
                    kind="api_registry",
                    name=name,
                    state="low_budget",
                    summary=f"{name} overflow budget low (${dollars:.2f} remaining)",
                )
            )
    return items


def _format_advisory_line(items: Sequence[AdvisoryItem]) -> str:
    if not items:
        return ""
    joined = "; ".join(sanitize_text(item.summary, max_len=160) for item in items)
    return f"Tools advisory: {joined}"


def read_advisory(
    *,
    manifest_path: Path,
    cache_path: Path,
    now: dt.datetime,
    cooldown_days: int | None = None,
) -> AdvisoryReport:
    """Strictly offline, non-blocking, fail-safe cache reader.

    Never touches the network, never spawns subprocesses, and never writes to disk.
    Silent when cache is absent, current, or within cooldown. Refuses corrupt,
    symlinked, or untrusted cache files without blocking startup.
    """
    try:
        manifest = load_manifest(manifest_path, required=False)
    except ToolsRegistryError as exc:
        return AdvisoryReport(
            status="manifest_untrusted",
            advisories=(),
            line="",
            diagnostic=sanitize_text(exc.detail, max_len=160),
        )

    if cooldown_days is not None:
        try:
            _check_int(
                cooldown_days, "cooldown_days", minimum=0, maximum=MAX_COOLDOWN_DAYS
            )
        except ToolsRegistryError as exc:
            return AdvisoryReport(
                status="manifest_untrusted",
                advisories=(),
                line="",
                diagnostic=sanitize_text(exc.detail, max_len=160),
            )

    api_items = _evaluate_api_registries(manifest, now)

    try:
        cache = read_cache(cache_path)
    except ToolsRegistryError as exc:
        return AdvisoryReport(
            status="cache_untrusted",
            advisories=tuple(api_items),
            line=_format_advisory_line(api_items),
            diagnostic=sanitize_text(exc.detail, max_len=160),
        )

    if cache is None:
        return AdvisoryReport(
            status="no_cache",
            advisories=tuple(api_items),
            line=_format_advisory_line(api_items),
        )

    if cooldown_days is not None:
        applied_cooldown = cooldown_days
    elif manifest.from_file:
        applied_cooldown = manifest.cooldown_days
    else:
        applied_cooldown = cache.cooldown_days

    items: list[AdvisoryItem] = []
    for name in sorted(cache.tools):
        entry = cache.tools[name]
        spec = manifest.tools.get(name) or ToolSpec(name=name, binary=name)
        if spec.availability in ("disabled", "unconfigured"):
            continue
        if (
            not entry.installed_version
            or not entry.latest_version
            or not entry.published_at
        ):
            continue
        if (
            entry.binary_path is None
            or entry.binary_mtime_ns is None
            or entry.binary_size is None
        ):
            continue
        try:
            st = os.lstat(entry.binary_path)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_mtime_ns != entry.binary_mtime_ns
                or st.st_size != entry.binary_size
            ):
                continue
        except OSError:
            continue

        installed_ver = parse_semver(entry.installed_version)
        latest_ver = parse_semver(entry.latest_version)
        pub_dt = parse_utc_timestamp(entry.published_at, "published_at")
        state = classify_update_state(
            spec,
            installed_ver=installed_ver,
            latest_ver=latest_ver,
            published_at=pub_dt,
            now=now,
            cooldown_days=applied_cooldown,
        )
        if state == "approved_ready":
            items.append(
                AdvisoryItem(
                    kind="tool_update",
                    name=name,
                    state=state,
                    summary=(
                        f"{name} {installed_ver} -> {latest_ver} "
                        f"(approved update ready; run shit tools verify {name})"
                    ),
                    installed_version=str(installed_ver),
                    latest_version=str(latest_ver),
                    published_at=entry.published_at,
                    cooldown_days=applied_cooldown,
                )
            )
        elif state == "needs_inspection":
            items.append(
                AdvisoryItem(
                    kind="tool_update",
                    name=name,
                    state=state,
                    summary=(
                        f"{name} {installed_ver} -> {latest_ver} "
                        f"(past {applied_cooldown}d cooldown, ready for inspection)"
                    ),
                    installed_version=str(installed_ver),
                    latest_version=str(latest_ver),
                    published_at=entry.published_at,
                    cooldown_days=applied_cooldown,
                )
            )

    all_items = [*items, *api_items]
    return AdvisoryReport(
        status="ok",
        advisories=tuple(all_items),
        line=_format_advisory_line(all_items),
    )


# ---------------------------------------------------------------------------
# Pure CLI contract evaluation and offline binary pre-verification
# ---------------------------------------------------------------------------


def token_present(text: str, token: str) -> bool:
    """Match a complete CLI flag or subcommand token with strict identifier boundaries."""
    pattern = rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])"
    return re.search(pattern, text) is not None


def verify_binary_sha256(spec: ToolSpec, resolved: str) -> str | None:
    """Verify `spec.binary_sha256` against `resolved` before running any probe; None if ok/unpinned."""
    if spec.binary_sha256 is None:
        return None
    try:
        actual_hash = sha256_regular_file(Path(resolved), label=f"binary {spec.name}")
    except (OSError, ToolsRegistryError) as exc:
        detail = exc.detail if isinstance(exc, ToolsRegistryError) else str(exc)
        return f"binary digest check failed: {sanitize_text(detail, max_len=120)}"
    if not hmac.compare_digest(actual_hash, spec.binary_sha256):
        return "binary SHA-256 digest mismatch"
    return None


def evaluate_tool_probes(
    spec: ToolSpec,
    *,
    resolved: str | None,
    version_exit: int | None,
    version_output: str,
    help_results: Sequence[tuple[HelpCheck, int | None, str]],
) -> ToolVerifyResult:
    """Evaluate collected version and help probe outputs against `spec` (pure, zero subprocess)."""
    if spec.availability == "disabled":
        return ToolVerifyResult(
            name=spec.name, status="disabled", availability="disabled"
        )
    if resolved is None:
        if spec.availability == "unconfigured":
            return ToolVerifyResult(
                name=spec.name, status="unconfigured", availability="unconfigured"
            )
        return ToolVerifyResult(
            name=spec.name,
            status="missing",
            min_version=spec.min_version,
            availability="unavailable" if spec.availability else None,
            issues=(f"binary {spec.binary!r} not found on trusted PATH",),
        )

    digest_error = verify_binary_sha256(spec, resolved)
    if digest_error is not None:
        return ToolVerifyResult(
            name=spec.name,
            status="drift",
            binary_path=resolved,
            min_version=spec.min_version,
            availability="unavailable" if spec.availability else None,
            issues=(digest_error,),
        )

    if version_exit is None or version_exit != 0:
        return ToolVerifyResult(
            name=spec.name,
            status="unreadable",
            binary_path=resolved,
            min_version=spec.min_version,
            availability="unavailable" if spec.availability else None,
            issues=(f"version probe failed (exit={version_exit})",),
        )

    installed = extract_semver(version_output)
    if installed is None:
        return ToolVerifyResult(
            name=spec.name,
            status="unreadable",
            binary_path=resolved,
            min_version=spec.min_version,
            availability="unavailable" if spec.availability else None,
            issues=("could not parse semantic version from output",),
        )

    issues: list[str] = []
    missing_flags: list[str] = []

    if spec.min_version is not None and installed < parse_semver(spec.min_version):
        issues.append(
            f"installed version {installed} is below minimum {spec.min_version}"
        )

    if spec.is_version_rejected(installed):
        issues.append(f"installed version {installed} is rejected by approval verdict")
    elif spec.has_approval_policy() and not spec.is_version_approved(installed):
        issues.append(
            f"installed version {installed} is not in approved versions/ranges"
        )

    for check, hcode, htext in help_results:
        if hcode is None:
            issues.append(f"help probe {' '.join(check.args)} failed to run")
            continue
        if check.expected_exit is not None and hcode != check.expected_exit:
            issues.append(
                f"help probe {' '.join(check.args)} exited {hcode} (expected {check.expected_exit})"
            )
        for token in check.required_tokens:
            if not token_present(htext, token):
                missing_flags.append(token)
                issues.append(
                    f"flag/subcommand drift: {token!r} missing from `{' '.join(check.args)}`"
                )

    status: Literal["ok", "drift"] = "drift" if issues else "ok"
    return ToolVerifyResult(
        name=spec.name,
        status=status,
        binary_path=resolved,
        installed_version=str(installed),
        min_version=spec.min_version,
        availability="ready"
        if status == "ok" and spec.availability
        else spec.availability,
        missing_flags=tuple(missing_flags),
        issues=tuple(issues),
    )


def verify_tools_offline(
    manifest: ToolManifest,
    env: Mapping[str, str],
    *,
    tool_names: Sequence[str] = (),
    finder: Callable[[str, Mapping[str, str]], str | None] = find_trusted_binary,
) -> tuple[list[ToolVerifyResult], int]:
    """Offline binary discovery and binary_sha256 pre-verification (zero subprocesses).

    Fails closed immediately on missing required/named tools or binary_sha256 drift.
    Live `--version` and `--help` flag probes run via `scripts/tools_run.py verify`.
    """
    selected = list(tool_names) if tool_names else sorted(manifest.tools)
    for name in selected:
        if name not in manifest.tools:
            raise ToolsRegistryError(
                USAGE, f"unknown tool: {sanitize_text(name, max_len=64)}"
            )

    results: list[ToolVerifyResult] = []
    for name in selected:
        spec = manifest.tools[name]
        if spec.availability == "disabled":
            results.append(
                ToolVerifyResult(name=name, status="disabled", availability="disabled")
            )
            continue
        resolved = finder(spec.binary, env)
        if resolved is None:
            if spec.availability == "unconfigured":
                results.append(
                    ToolVerifyResult(
                        name=name, status="unconfigured", availability="unconfigured"
                    )
                )
            else:
                results.append(
                    ToolVerifyResult(
                        name=name,
                        status="missing",
                        min_version=spec.min_version,
                        availability="unavailable" if spec.availability else None,
                        issues=(f"binary {spec.binary!r} not found on trusted PATH",),
                    )
                )
            continue
        digest_error = verify_binary_sha256(spec, resolved)
        if digest_error is not None:
            results.append(
                ToolVerifyResult(
                    name=name,
                    status="drift",
                    binary_path=resolved,
                    min_version=spec.min_version,
                    availability="unavailable" if spec.availability else None,
                    issues=(digest_error,),
                )
            )
            continue
        results.append(
            ToolVerifyResult(
                name=name,
                status="plan_ready",
                binary_path=resolved,
                min_version=spec.min_version,
                availability=spec.availability,
            )
        )

    failed = any(
        r.status in ("drift", "unreadable")
        or (
            r.status == "missing"
            and (manifest.tools[r.name].required or bool(tool_names))
        )
        for r in results
    )
    return results, FAILED_CLOSED if failed else OK


# ---------------------------------------------------------------------------
# Approved-artifact digest verification (`shit registry verify`)
# ---------------------------------------------------------------------------


def verify_registry(
    manifest: ToolManifest,
    env: Mapping[str, str],
    *,
    finder: Callable[[str, Mapping[str, str]], str | None] = find_trusted_binary,
) -> tuple[list[ArtifactVerifyResult], int]:
    """Verify SHA-256 digests of all pinned skills, hooks, plugins, MCP definitions, and binaries."""
    results: list[ArtifactVerifyResult] = []
    for pin in manifest.artifacts:
        try:
            target = validate_file_path(pin.path, f"artifact {pin.id}", env=env)
        except ToolsRegistryError as exc:
            results.append(
                ArtifactVerifyResult(
                    id=pin.id,
                    kind=pin.kind,
                    path=pin.path,
                    status="unreadable",
                    expected_sha256=pin.sha256,
                    detail=sanitize_text(exc.detail, max_len=120),
                    required=pin.required,
                )
            )
            continue

        try:
            actual = sha256_regular_file(target, label=f"artifact {pin.id}")
        except FileNotFoundError:
            results.append(
                ArtifactVerifyResult(
                    id=pin.id,
                    kind=pin.kind,
                    path=str(target),
                    status="missing",
                    expected_sha256=pin.sha256,
                    detail="file not found",
                    required=pin.required,
                )
            )
            continue
        except (ToolsRegistryError, OSError) as exc:
            detail = exc.detail if isinstance(exc, ToolsRegistryError) else str(exc)
            results.append(
                ArtifactVerifyResult(
                    id=pin.id,
                    kind=pin.kind,
                    path=str(target),
                    status="unreadable",
                    expected_sha256=pin.sha256,
                    detail=sanitize_text(detail, max_len=120),
                    required=pin.required,
                )
            )
            continue

        if hmac.compare_digest(actual, pin.sha256):
            results.append(
                ArtifactVerifyResult(
                    id=pin.id,
                    kind=pin.kind,
                    path=str(target),
                    status="ok",
                    expected_sha256=pin.sha256,
                    actual_sha256=actual,
                    required=pin.required,
                )
            )
        else:
            results.append(
                ArtifactVerifyResult(
                    id=pin.id,
                    kind=pin.kind,
                    path=str(target),
                    status="drift",
                    expected_sha256=pin.sha256,
                    actual_sha256=actual,
                    detail="SHA-256 digest mismatch (unapproved drift)",
                    required=pin.required,
                )
            )

    for name in sorted(manifest.tools):
        spec = manifest.tools[name]
        if spec.binary_sha256 is None:
            continue
        resolved = finder(spec.binary, env)
        if resolved is None:
            results.append(
                ArtifactVerifyResult(
                    id=f"binary:{name}",
                    kind="binary",
                    path=spec.binary,
                    status="missing",
                    expected_sha256=spec.binary_sha256,
                    detail="binary not found on trusted PATH",
                    required=spec.required,
                )
            )
            continue
        try:
            actual = sha256_regular_file(Path(resolved), label=f"binary {name}")
        except (ToolsRegistryError, OSError) as exc:
            detail = exc.detail if isinstance(exc, ToolsRegistryError) else str(exc)
            results.append(
                ArtifactVerifyResult(
                    id=f"binary:{name}",
                    kind="binary",
                    path=resolved,
                    status="unreadable",
                    expected_sha256=spec.binary_sha256,
                    detail=sanitize_text(detail, max_len=120),
                    required=spec.required,
                )
            )
            continue
        if hmac.compare_digest(actual, spec.binary_sha256):
            results.append(
                ArtifactVerifyResult(
                    id=f"binary:{name}",
                    kind="binary",
                    path=resolved,
                    status="ok",
                    expected_sha256=spec.binary_sha256,
                    actual_sha256=actual,
                    required=spec.required,
                )
            )
        else:
            results.append(
                ArtifactVerifyResult(
                    id=f"binary:{name}",
                    kind="binary",
                    path=resolved,
                    status="drift",
                    expected_sha256=spec.binary_sha256,
                    actual_sha256=actual,
                    detail="binary SHA-256 digest mismatch (unapproved drift)",
                    required=spec.required,
                )
            )

    failed = any(
        r.status in ("drift", "unreadable") or (r.status == "missing" and r.required)
        for r in results
    )
    return results, FAILED_CLOSED if failed else OK
