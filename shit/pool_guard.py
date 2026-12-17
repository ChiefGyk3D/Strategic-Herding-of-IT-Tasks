"""Pure-Python pool-balance gate for PreToolUse hooks and launchers (issue #351).

A "pool" is any quota pool an organization meters separately (a vendor account, a plan tier, a seat
group). The gate reads a read-only usage snapshot, finds the pool a tool call would spend from, and
denies the call when that pool is meaningfully hotter than the coolest eligible worker pool, so work is
spread before one pool runs dry.

Nothing here starts a process or opens a network connection (tests/test_hostile.py H-29d and H-29f).
Every pool name, vendor, model, command and hint comes from configuration; nothing is built in.

Failure semantics:

* Corrupt, unsafe, or unreadable configuration always fails closed (a deny, exit 2).
* A missing, stale, future-skewed, or malformed usage reading is never turned into 0 percent. It is
  "unknown". Unknown follows `fail_closed_on_missing`: false allows with a visible notice, true denies.
* Security-class work is unconditionally immune from balance blocks.

Reasons are fixed or sanitized single-line strings and never contain raw prompt text, commands, paths,
or exception messages.
"""

from __future__ import annotations

import json
import math
import re
import time
import tomllib
import unicodedata
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from . import config, dispatch_check

ALLOW_EXIT = 0
DENY_EXIT = 2

MODES = ("block", "warn", "off")
ROLES = ("lead", "worker", "security")
MAX_CONFIG_BYTES = 65536
MAX_SNAPSHOT_BYTES = 1048576
MAX_EVENT_BYTES = 1048576
MAX_POOLS = 32
MAX_SNAPSHOT_POOLS = 256
MAX_JSON_DEPTH = 32
MAX_REASON_CHARS = 400
FUTURE_SKEW_SECONDS = 300.0
SCHEMA_VERSION = 1

DEFAULT_SECURITY_FLAGS = (
    "--class security",
    "--class=security",
    "--class security-review",
)
AGENT_TOOLS = frozenset({"Agent", "Task", "invoke_subagent"})
SHELL_TOOLS = frozenset({"Bash", "run_command"})
_TOOL_NAME_KEYS = ("tool_name", "toolName", "tool")
_TOOL_INPUT_KEYS = ("tool_input", "toolInput", "input", "arguments", "args")
_COMMAND_KEYS = ("command", "CommandLine", "commandLine", "cmd")
_SUBAGENT_KEYS = ("subagent_type", "subagentType", "agent", "agent_type")
_MODEL_KEYS = ("model", "Model")
# Structured task-class fields. Free-form prompt and description text is never read for security flags.
_TASK_CLASS_KEYS = ("task_class", "taskClass", "class")

_POOL_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_CLASS_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_POLICY_KEYS = frozenset(
    {
        "mode",
        "spread_pct",
        "short_window_hot_pct",
        "short_window_cool_pct",
        "weekly_high_pct",
        "lockdown_pct",
        "stale_seconds",
        "fail_closed_on_missing",
        "snapshot_path",
        "highwater_path",
        "highwater_jitter_seconds",
        "pools",
        "default_pool",
        "exempt_subagents",
        "security_exempt_flags",
    }
)
_POOL_KEYS = frozenset(
    {"role", "priority", "command_hint", "match_models", "match_commands"}
)
_BAD_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_PUNCT = ";&|()<>"
_WEEKLY_LABELS = frozenset({"wk", "weekly", "week", "7d"})
_SHORT_LABELS = frozenset({"5h", "short", "session", "hourly"})


class PolicyError(Exception):
    """The policy file is corrupt or unsafe; carries a fixed, sanitized reason."""

    def __init__(self, reason: str, *, missing: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.missing = missing


class SnapshotError(Exception):
    """The usage snapshot is unreadable or unsafe; carries a fixed, sanitized reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class EventError(Exception):
    """The hook event is malformed; carries a fixed, sanitized reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Pool:
    """One configured quota pool."""

    name: str
    role: str
    priority: int
    command_hint: str
    match_models: tuple[str, ...]
    match_commands: tuple[str, ...]


@dataclass(frozen=True)
class Policy:
    """Validated pool-balance policy."""

    mode: str
    spread_pct: float
    short_window_hot_pct: float
    short_window_cool_pct: float
    weekly_high_pct: float
    lockdown_pct: float
    stale_seconds: float
    fail_closed_on_missing: bool
    snapshot_path: str | None
    pools: tuple[Pool, ...]
    default_pool: str | None
    exempt_subagents: tuple[str, ...]
    security_exempt_flags: tuple[str, ...]
    highwater_path: str | None = None
    highwater_jitter_seconds: float = 60.0


@dataclass(frozen=True)
class Reading:
    """One pool's usage as read from a snapshot; None means not reported or not trustworthy."""

    weekly: float | None
    short: float | None
    as_of: float | None
    weekly_resets_at: float | None = None
    short_resets_at: float | None = None


@dataclass(frozen=True)
class Usage:
    """A parsed snapshot: readings by pool name, or a fixed reason it could not be used."""

    readings: dict
    problem: str = ""


@dataclass(frozen=True)
class Result:
    """Verdict. kind is allow (silent), notice (allowed, visible), warn (allowed, visible), or deny."""

    allowed: bool
    kind: str
    reason: str = ""
    target: str = ""
    suggestion: str = ""


def sanitize(message: object, fallback: str = "pool guard failed closed") -> str:
    """Return a single-line, control-character-free, bounded string."""
    if type(message) is not str:
        return fallback
    chars = []
    for ch in message:
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
        elif unicodedata.category(ch) not in _BAD_TEXT_CATEGORIES:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    return cleaned[:MAX_REASON_CHARS] if cleaned else fallback


# ---------------------------------------------------------------- strict JSON / TOML helpers


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _reject_constant(name):
    raise ValueError(name)


def _check_structure(value) -> None:
    """Iteratively bound nesting depth and require UTF-8-encodable text and finite floats."""
    stack = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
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


def parse_json(raw: bytes):
    text = raw.decode("utf-8")
    parsed = json.loads(
        text, parse_constant=_reject_constant, object_pairs_hook=_unique_object
    )
    _check_structure(parsed)
    return parsed


# ---------------------------------------------------------------- policy validation


def _number(value, label, low, high, *, open_low=False):
    if type(value) not in (int, float) or (
        type(value) is float and not math.isfinite(value)
    ):
        raise PolicyError(f"pool_guard: {label} must be a finite number")
    if (value <= low if open_low else value < low) or value > high:
        raise PolicyError(f"pool_guard: {label} is out of range")
    return float(value)


def _line(value, label, maximum):
    if type(value) is not str or not value or value != value.strip():
        raise PolicyError(f"pool_guard: {label} must be non-empty text without padding")
    if len(value) > maximum:
        raise PolicyError(f"pool_guard: {label} is too long")
    if any(unicodedata.category(ch) in _BAD_TEXT_CATEGORIES for ch in value):
        raise PolicyError(f"pool_guard: {label} contains forbidden characters")
    return value


def _string_list(value, label, max_items, max_chars):
    if type(value) is not list or len(value) > max_items:
        raise PolicyError(f"pool_guard: {label} must be a short list of text")
    items = [_line(item, label, max_chars) for item in value]
    if len({item.casefold() for item in items}) != len(items):
        raise PolicyError(f"pool_guard: {label} has a duplicate entry")
    return tuple(items)


def _pattern_list(value, label, max_items, max_chars):
    items = _string_list(value, label, max_items, max_chars)
    for item in items:
        if "*" in item[:-1]:
            raise PolicyError(f"pool_guard: {label} allows * only at the end")
    return items


def _validate_pool(name, raw) -> Pool:
    if type(name) is not str or not _POOL_NAME.fullmatch(name):
        raise PolicyError("pool_guard: pool names must be lowercase slugs")
    if type(raw) is not dict:
        raise PolicyError("pool_guard: each pool must be a table")
    if set(raw) - _POOL_KEYS:
        raise PolicyError("pool_guard: unknown pool key")
    role = raw.get("role", "worker")
    if type(role) is not str or role not in ROLES:
        raise PolicyError("pool_guard: role must be lead, worker or security")
    priority = raw.get("priority", 0)
    if type(priority) is not int or not 0 <= priority <= 1000:
        raise PolicyError("pool_guard: priority must be an integer from 0 to 1000")
    hint = raw.get("command_hint", "")
    if hint != "":
        hint = _line(hint, "command_hint", 200)
    return Pool(
        name=name,
        role=role,
        priority=priority,
        command_hint=hint,
        match_models=_pattern_list(
            raw.get("match_models", []), "match_models", 16, 100
        ),
        match_commands=_pattern_list(
            raw.get("match_commands", []), "match_commands", 16, 200
        ),
    )


def default_policy() -> Policy:
    """The default policy: block mode, thresholds from the issue, and no pools until configured."""
    return validate_policy({})


def _patterns_overlap(first: str, second: str, *, multi_word: bool) -> bool:
    """True when two case-folded patterns can match the same model or command."""
    if first == second:
        return True
    if not multi_word:
        a, b = first, second
    else:
        wa, wb = first.split(), second.split()
        if len(wa) != len(wb) or wa[:-1] != wb[:-1]:
            return False
        a, b = wa[-1], wb[-1]
    if a == b:
        return True
    if a.endswith("*") and b.endswith("*"):
        pa, pb = a[:-1], b[:-1]
        return pa.startswith(pb) or pb.startswith(pa)
    if a.endswith("*"):
        return b.startswith(a[:-1])
    if b.endswith("*"):
        return a.startswith(b[:-1])
    return False


def validate_policy(raw: object) -> Policy:
    """Validate a `[pool_guard]` mapping with strict key and type checks. Raises PolicyError."""
    if type(raw) is not dict:
        raise PolicyError("pool_guard: must be a table")
    if set(raw) - _POLICY_KEYS:
        raise PolicyError("pool_guard: unknown key")
    mode = raw.get("mode", "block")
    if type(mode) is not str or mode not in MODES:
        raise PolicyError("pool_guard: mode must be block, warn or off")
    spread = _number(
        raw.get("spread_pct", 8.0), "spread_pct", 0.0, 100.0, open_low=True
    )
    hot = _number(
        raw.get("short_window_hot_pct", 80.0), "short_window_hot_pct", 0.0, 100.0
    )
    cool = _number(
        raw.get("short_window_cool_pct", 50.0), "short_window_cool_pct", 0.0, 100.0
    )
    high = _number(raw.get("weekly_high_pct", 70.0), "weekly_high_pct", 0.0, 100.0)
    lockdown = _number(
        raw.get("lockdown_pct", 95.0), "lockdown_pct", 0.0, 100.0, open_low=True
    )
    stale = _number(
        raw.get("stale_seconds", 1800),
        "stale_seconds",
        0.0,
        10_000_000.0,
        open_low=True,
    )
    if cool >= hot:
        raise PolicyError("pool_guard: short_window_cool_pct must be below hot")
    if high >= lockdown:
        raise PolicyError("pool_guard: weekly_high_pct must be below lockdown_pct")
    closed = raw.get("fail_closed_on_missing", False)
    if type(closed) is not bool:
        raise PolicyError("pool_guard: fail_closed_on_missing must be true or false")
    snapshot_path = raw.get("snapshot_path")
    if snapshot_path is not None:
        snapshot_path = _line(snapshot_path, "snapshot_path", 4096)
        if "\x00" in snapshot_path:
            raise PolicyError("pool_guard: snapshot_path is invalid")

    highwater_path = raw.get("highwater_path")
    if highwater_path is not None:
        highwater_path = _line(highwater_path, "highwater_path", 4096)
    jitter = _number(
        raw.get("highwater_jitter_seconds", 60.0),
        "highwater_jitter_seconds",
        0.0,
        3600.0,
    )
    raw_pools = raw.get("pools", {})
    if type(raw_pools) is not dict or len(raw_pools) > MAX_POOLS:
        raise PolicyError("pool_guard: pools must be a table of at most 32 pools")
    pools = tuple(_validate_pool(name, spec) for name, spec in raw_pools.items())
    for label, entries, multi_word in (
        ("match_models", (p.match_models for p in pools), False),
        ("match_commands", (p.match_commands for p in pools), True),
    ):
        seen: list[str] = []
        for group in entries:
            for entry in group:
                key = entry.casefold()
                if any(
                    _patterns_overlap(key, prev, multi_word=multi_word) for prev in seen
                ):
                    raise PolicyError(
                        f"pool_guard: {label} entries must be unique and non-overlapping"
                    )
                seen.append(key)
    default_pool = raw.get("default_pool")
    if default_pool is not None and (
        type(default_pool) is not str or default_pool not in raw_pools
    ):
        raise PolicyError("pool_guard: default_pool must name a configured pool")
    exempt = _string_list(raw.get("exempt_subagents", []), "exempt_subagents", 32, 100)
    flags = _string_list(
        raw.get("security_exempt_flags", list(DEFAULT_SECURITY_FLAGS)),
        "security_exempt_flags",
        16,
        100,
    )
    return Policy(
        mode=mode,
        spread_pct=spread,
        short_window_hot_pct=hot,
        short_window_cool_pct=cool,
        weekly_high_pct=high,
        lockdown_pct=lockdown,
        stale_seconds=stale,
        fail_closed_on_missing=closed,
        snapshot_path=snapshot_path,
        pools=pools,
        default_pool=default_pool,
        exempt_subagents=exempt,
        security_exempt_flags=flags,
        highwater_path=highwater_path,
        highwater_jitter_seconds=jitter,
    )


def policy_to_dict(policy: Policy) -> dict:
    """Plain-dict form of a validated policy (for config.parse and status output)."""
    out = {
        "mode": policy.mode,
        "spread_pct": policy.spread_pct,
        "short_window_hot_pct": policy.short_window_hot_pct,
        "short_window_cool_pct": policy.short_window_cool_pct,
        "weekly_high_pct": policy.weekly_high_pct,
        "lockdown_pct": policy.lockdown_pct,
        "stale_seconds": policy.stale_seconds,
        "fail_closed_on_missing": policy.fail_closed_on_missing,
        "highwater_jitter_seconds": policy.highwater_jitter_seconds,
        "pools": {
            p.name: {
                "role": p.role,
                "priority": p.priority,
                "command_hint": p.command_hint,
                "match_models": list(p.match_models),
                "match_commands": list(p.match_commands),
            }
            for p in policy.pools
        },
        "exempt_subagents": list(policy.exempt_subagents),
        "security_exempt_flags": list(policy.security_exempt_flags),
    }
    if policy.snapshot_path is not None:
        out["snapshot_path"] = policy.snapshot_path
    if policy.highwater_path is not None:
        out["highwater_path"] = policy.highwater_path
    if policy.default_pool is not None:
        out["default_pool"] = policy.default_pool
    return out


def _decode_text(raw: bytes, label: str, error):
    if b"\x00" in raw:
        raise error(f"{label} contains forbidden characters")
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        raise error(f"{label} is not valid UTF-8") from None


def parse_policy_bytes(raw: bytes, fmt: str, *, standalone: bool = True) -> Policy:
    """Parse bounded TOML or JSON bytes and validate the `pool_guard` table inside.

    A standalone file may hold only `schema_version` and `pool_guard` and is limited to
    `MAX_CONFIG_BYTES`. A project `.shit/config.toml` (`standalone=False`) keeps its other tables,
    which `shit.config` validates, and shares that file's `config.MAX_BYTES` limit.
    """
    if len(raw) > (MAX_CONFIG_BYTES if standalone else config.MAX_BYTES):
        raise PolicyError("pool_guard: config file exceeds size limit")
    text = _decode_text(raw, "config", PolicyError)
    try:
        if fmt == "toml":
            parsed = tomllib.loads(text)
            _check_structure(parsed)
        elif fmt == "json":
            parsed = parse_json(raw)
        else:
            raise PolicyError("pool_guard: config must be a .toml or .json file")
    except (tomllib.TOMLDecodeError, ValueError, UnicodeError, RecursionError):
        raise PolicyError(f"pool_guard: config is not valid {fmt.upper()}") from None
    if type(parsed) is not dict:
        raise PolicyError("pool_guard: config must be a table")
    if standalone and set(parsed) - {"schema_version", "pool_guard"}:
        raise PolicyError("pool_guard: config has an unknown top-level key")
    if "schema_version" in parsed and (
        type(parsed["schema_version"]) is not int
        or parsed["schema_version"] != SCHEMA_VERSION
    ):
        raise PolicyError("pool_guard: schema_version must be 1")
    if "pool_guard" not in parsed:
        raise PolicyError("pool_guard: config has no pool_guard table")
    return validate_policy(parsed["pool_guard"])


def load_policy_file(path: str, *, cwd: str | None = None, standalone: bool = True):
    """Read a `.toml` or `.json` policy through the confined bounded reader and validate it."""
    if type(path) is not str:
        raise PolicyError("pool_guard: config path is invalid")
    if path.endswith(".toml"):
        fmt = "toml"
    elif path.endswith(".json"):
        fmt = "json"
    else:
        raise PolicyError("pool_guard: config must be a .toml or .json file")
    limit = MAX_CONFIG_BYTES if standalone else config.MAX_BYTES
    try:
        raw = dispatch_check.read_regular_bounded(path, limit, label="config", cwd=cwd)
    except dispatch_check.FileCheckError as exc:
        raise PolicyError(
            sanitize(f"pool_guard: {exc.reason}"), missing=exc.missing
        ) from None
    return parse_policy_bytes(raw, fmt, standalone=standalone)


# ---------------------------------------------------------------- snapshot loading


def _percent(value):
    """A used-percent value in [0, 100], or None. Never fabricates a number."""
    if type(value) not in (int, float) or not math.isfinite(value):
        return None
    return float(value) if 0 <= value <= 100 else None


def _stamp(value):
    """Epoch seconds from a number or a timezone-aware ISO 8601 string, else None."""
    if type(value) in (int, float):
        try:
            return float(value) if math.isfinite(value) and value > 0 else None
        except OverflowError:
            return None
    if type(value) is str and value:
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.timestamp() if parsed.tzinfo is not None else None
        except (ValueError, OverflowError, OSError):
            return None
    return None


def _generic_pools(table, top_as_of) -> dict:
    readings = {}
    for name, entry in table.items():
        if type(name) is not str or type(entry) is not dict:
            continue
        stamp = _stamp(entry.get("as_of")) if "as_of" in entry else top_as_of
        readings[name] = Reading(
            _percent(entry.get("weekly_used_pct")),
            _percent(entry.get("short_used_pct")),
            stamp,
            _stamp(entry.get("weekly_resets_at")),
            _stamp(entry.get("short_resets_at")),
        )
    return readings


def _is_not_stale(value: object) -> bool:
    """True when a FAFO stale field explicitly marks fresh (`False` or integer `0`)."""
    return value is False or (type(value) is int and value == 0)


def _window_entry(windows, labels):
    """The single matching window dict for `labels`, else None (zero or many)."""
    found = [
        w
        for w in windows
        if type(w) is dict
        and type(w.get("label")) is str
        and w["label"].lower() in labels
    ]
    return found[0] if len(found) == 1 else None


def _reset_at(item, anchor, absolute, relative):
    """Resolve a reset against the captured snapshot, never against the reader's clock."""
    if absolute in item:
        return _stamp(item[absolute])
    seconds = item.get(relative)
    if anchor is None or type(seconds) not in (int, float) or seconds < 0:
        return None
    try:
        return _stamp(anchor + seconds)
    except OverflowError:
        return None


def _window_reading(windows, labels, anchor):
    """Return percent and reset time from the same fresh, unambiguous window."""
    item = _window_entry(windows, labels)
    if item is None or ("stale" in item and not _is_not_stale(item.get("stale"))):
        return None, None
    percent = _percent(item.get("used_percent", item.get("used_pct")))
    absolute = "resets_at" if "resets_at" in item else "reset_time"
    captured = _stamp(item.get("as_of", item.get("captured_at")))
    return percent, _reset_at(item, captured or anchor, absolute, "resets_in_s")


def _fafo_stamp(entry: dict, taken, windows=None):
    """Anchor timestamp for a FAFO pool entry: entry `as_of`, `taken - age_s`, or per-window `captured_at`."""
    if "as_of" in entry:
        return _stamp(entry.get("as_of"))
    age = entry.get("age_s")
    if (
        taken is not None
        and type(age) in (int, float)
        and math.isfinite(age)
        and age >= 0
    ):
        return taken - float(age)
    if type(windows) is list:
        stamps = []
        for item in windows:
            if type(item) is not dict:
                continue
            raw_ts = item.get("captured_at", item.get("as_of"))
            ts = _stamp(raw_ts)
            if ts is not None:
                stamps.append(ts)
        if stamps:
            return min(stamps)
    return None


def _fafo_pools(table, taken) -> dict:
    """FAFO `quota` readings. Accepts both `windows`-list entries and flat Codex rows (`5h`/`wk`).

    `age_s` is anchored to the snapshot's own `taken` time, never to now. Without a valid `as_of`,
    per-window `captured_at`, or `taken - age_s`, the reading is undated and therefore unknown.
    """
    readings = {}
    for name, entry in table.items():
        if name == "recommendation" or type(name) is not str or type(entry) is not dict:
            continue
        if "stale" in entry and not _is_not_stale(entry.get("stale")):
            readings[name] = Reading(None, None, None)
            continue
        windows = entry.get("windows")
        if type(windows) is list:
            if "stale" not in entry and all(
                type(w) is not dict or "captured_at" not in w for w in windows
            ):
                readings[name] = Reading(None, None, None)
                continue
            stamp = _fafo_stamp(entry, taken, windows)
            anchor = stamp if stamp is not None else taken
            weekly, weekly_reset = _window_reading(windows, _WEEKLY_LABELS, anchor)
            short, short_reset = _window_reading(windows, _SHORT_LABELS, anchor)
            readings[name] = Reading(weekly, short, stamp, weekly_reset, short_reset)
            continue
        if "windows" in entry:
            readings[name] = Reading(None, None, None)
            continue
        weekly = None
        for key in ("wk", "weekly", "weekly_used_pct"):
            if key in entry:
                weekly = _percent(entry.get(key))
                break
        short = None
        for key in ("5h", "five_hour", "short_used_pct"):
            if key in entry:
                short = _percent(entry.get(key))
                break
        if weekly is None and short is None:
            readings[name] = Reading(None, None, None)
            continue
        stamp = _fafo_stamp(entry, taken)
        anchor = stamp if stamp is not None else taken
        readings[name] = Reading(
            weekly,
            short,
            stamp,
            _reset_at(entry, anchor, "weekly_resets_at", "wk_resets_in_s"),
            _reset_at(entry, anchor, "short_resets_at", "5h_resets_in_s"),
        )
    return readings


def parse_snapshot(raw: bytes, now: float) -> dict:
    """Parse snapshot bytes in the generic `pools` schema or the FAFO `quota` schema.

    Raises SnapshotError for corrupt documents (bad JSON, duplicate keys, NaN, neither or both
    schemas). A single malformed pool entry yields unknown readings for that pool only.
    """
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise SnapshotError("snapshot file exceeds size limit")
    try:
        doc = parse_json(raw)
    except (ValueError, UnicodeError, RecursionError):
        raise SnapshotError("snapshot is not valid JSON") from None
    if type(doc) is not dict:
        raise SnapshotError("snapshot must be a JSON object")
    has_pools, has_quota = "pools" in doc, "quota" in doc
    if has_pools == has_quota:
        raise SnapshotError("snapshot must have exactly one of pools or quota")
    table = doc["pools"] if has_pools else doc["quota"]
    if type(table) is not dict or len(table) > MAX_SNAPSHOT_POOLS:
        raise SnapshotError("snapshot pool table is invalid")
    if has_pools:
        top = _stamp(doc.get("as_of")) if "as_of" in doc else None
        return _generic_pools(table, top)
    return _fafo_pools(table, _stamp(doc.get("taken")))


def apply_highwater(
    usage: Usage,
    policy: Policy,
    *,
    cwd: str | None,
    now: float,
    highwater_path: str | None = None,
    persist: bool = True,
) -> Usage:
    """Clamp fresh configured pools independently, preserving missing values and timestamps."""
    selected = policy.highwater_path if highwater_path is None else highwater_path
    if not selected or not usage.readings:
        return usage

    from .highwater import clamp

    path = Path(cwd or ".") / selected
    readings = usage.readings.copy()
    for pool in policy.pools:
        reading = _usable(readings.get(pool.name), policy, now)
        if reading is None:
            continue
        updates = {}
        for window, percent, reset in (
            ("weekly", reading.weekly, reading.weekly_resets_at),
            ("short", reading.short, reading.short_resets_at),
        ):
            if percent is not None:
                updates[window] = clamp(
                    path,
                    pool.name,
                    window,
                    percent,
                    reset,
                    now,
                    jitter_seconds=policy.highwater_jitter_seconds,
                    persist=persist,
                )
        readings[pool.name] = replace(reading, **updates)
    return replace(usage, readings=readings)


def load_usage(
    path: str | None,
    *,
    cwd: str | None,
    now: float,
    policy: Policy | None = None,
    highwater_path: str | None = None,
    persist: bool = True,
) -> Usage:
    """Read a snapshot file. Any problem becomes `Usage({}, reason)`; it never raises."""
    if not path:
        return Usage({}, "no snapshot is configured")
    try:
        raw = dispatch_check.read_regular_bounded(
            path, MAX_SNAPSHOT_BYTES, label="snapshot", cwd=cwd
        )
        usage = Usage(parse_snapshot(raw, now))
        if policy is None:
            return usage
        return apply_highwater(
            usage,
            policy,
            cwd=cwd,
            now=now,
            highwater_path=highwater_path,
            persist=persist,
        )
    except dispatch_check.FileCheckError as exc:
        return Usage({}, sanitize(exc.reason))
    except SnapshotError as exc:
        return Usage({}, sanitize(exc.reason))
    except Exception:  # noqa: BLE001 - an unreadable snapshot is unknown usage, never a crash
        return Usage({}, "snapshot could not be read")


# ---------------------------------------------------------------- event handling


def _first(mapping: dict, keys):
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _optional_text(mapping: dict, keys, label):
    value = _first(mapping, keys)
    if value is None:
        return None
    if type(value) is not str:
        raise EventError(f"event {label} is not text")
    return value


def _fold(text: str) -> str:
    return text.strip().casefold()


_Tok = tuple[str, bool, bool]
_SUBST_DEPTH = 16


def _skip_backtick(text: str, i: int) -> int:
    """Index of the backtick that closes a span whose body starts at `i`, else -1."""
    size = len(text)
    while i < size:
        if text[i] == "\\":
            i += 2
        elif text[i] == "`":
            return i
        else:
            i += 1
    return -1


def _skip_paren(text: str, i: int, depth: int = 0) -> int:
    """Index of the `)` that closes a `$(` whose body starts at `i`, else -1.

    Quote-aware: single quotes, double quotes, backslashes, backtick spans, bare subshell
    parentheses and nested `$(` are tracked, so a `)` inside quotes never closes the span early and
    the span never bleeds into the text after its real end. Unbalanced or too deeply nested input
    returns -1 (the caller fails closed).
    """
    if depth > _SUBST_DEPTH:
        return -1
    size, single, double, parens = len(text), False, False, 0
    while i < size:
        ch = text[i]
        if single:
            single = ch != "'"
        elif ch == "\\":
            i += 1
        elif ch == "'" and not double:
            single = True
        elif ch == '"':
            double = not double
        elif ch == "`":
            end = _skip_backtick(text, i + 1)
            if end < 0:
                return -1
            i = end
        elif ch == "$" and text[i + 1 : i + 2] == "(":
            end = _skip_paren(text, i + 2, depth + 1)
            if end < 0:
                return -1
            i = end
        elif not double and ch == "(":
            parens += 1
        elif not double and ch == ")":
            if parens == 0:
                return i
            parens -= 1
        i += 1
    return -1


def _lex(text: str) -> list[_Tok]:
    """Shell-like tokens as (text, quoted, dynamic) triples.

    Quotes and backslashes are honored. Operators (`;&|()<>`) are separate tokens, and an unquoted
    newline or carriage return is a command separator just like `;`. An unquoted `#` at the start of
    a word begins a comment that runs to the end of the line. A backslash-newline is a line
    continuation. `quoted` is true when any part of the token was quoted or escaped, so a flag value
    inside quotes is never mistaken for a real flag. `dynamic` is true when an unescaped `$` or
    backtick outside single quotes is part of the token, so its final text is decided by the shell
    and cannot be verified here. A whole `$(...)` or backtick span stays inside its token and is
    never split into operators. An unterminated quote simply ends the last token; the gate only
    matches known words, so a malformed command can at worst fail to match.
    """
    out: list[_Tok] = []
    cur: list[str] = []
    state = [False, False, False]  # started, quoted, dynamic
    quote = ""
    i = 0
    size = len(text)

    def flush() -> None:
        if state[0] or cur:
            out.append(("".join(cur), state[1], state[2]))
        cur.clear()
        state[0] = state[1] = state[2] = False

    def operator(ch: str) -> None:
        flush()
        if (
            out
            and not out[-1][1]
            and out[-1][0]
            and all(c in _PUNCT for c in out[-1][0])
        ):
            out[-1] = (out[-1][0] + ch, False, False)
        else:
            out.append((ch, False, False))

    def expansion(at: int) -> int:
        """Take the `$` or backtick at `at` into the token; return the last index consumed."""
        ch = text[at]
        end = -2
        if ch == "`":
            end = _skip_backtick(text, at + 1)
        elif text[at + 1 : at + 2] == "(":
            end = _skip_paren(text, at + 2)
        state[0] = state[2] = True
        if end == -2:
            cur.append(ch)
            return at
        stop = size - 1 if end < 0 else end
        cur.append(text[at : stop + 1])
        return stop

    while i < size:
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            elif quote == '"' and ch in "$`":
                i = expansion(i)
            elif ch == "\\" and quote == '"' and i + 1 < size:
                i += 1
                cur.append(text[i])
            else:
                cur.append(ch)
        elif ch in ("'", '"'):
            quote = ch
            state[0] = state[1] = True
        elif ch == "\\" and i + 1 < size:
            nxt = text[i + 1]
            if nxt == "\n":
                i += 1
            elif text[i + 1 : i + 3] == "\r\n":
                i += 2
            else:
                i += 1
                cur.append(nxt)
                state[0] = state[1] = True
        elif ch in "$`":
            i = expansion(i)
        elif ch == "#" and not state[0] and not cur:
            while i < size and text[i] not in "\r\n":
                i += 1
            continue
        elif ch in "\r\n":
            flush()
            if ch == "\r" and i + 1 < size and text[i + 1] == "\n":
                i += 1
            if not out or out[-1] != (";", False, False):
                out.append((";", False, False))
        elif ch.isspace():
            flush()
        elif ch in _PUNCT:
            operator(ch)
        else:
            cur.append(ch)
            state[0] = True
        i += 1
    flush()
    return out


def _tokens(text: str) -> list[str]:
    """The token strings of `_lex`."""
    return [tok[0] for tok in _lex(text)]


def _segments_ops(tokens: list[_Tok]) -> list[tuple[str, list[_Tok], str]]:
    """Split lexed tokens into (previous operator, segment, next operator) at unquoted operators.

    The operators are the unquoted punctuation tokens just before and after each non-empty command
    segment ("" at either end of the text), so a caller can see a pipe into a command or a
    redirection from a file or here-string out of it.
    """
    pieces: list[tuple[str, list[_Tok]]] = [("", [])]
    for token in tokens:
        tok, quoted = token[0], token[1]
        if not quoted and tok and all(ch in _PUNCT for ch in tok):
            pieces.append((tok, []))
        else:
            pieces[-1][1].append(token)
    out = []
    for idx, (prev_op, seg) in enumerate(pieces):
        if seg:
            next_op = pieces[idx + 1][0] if idx + 1 < len(pieces) else ""
            out.append((prev_op, seg, next_op))
    return out


def _segments(tokens: list[_Tok]) -> list[list[_Tok]]:
    """Split lexed tokens into command segments at unquoted operator tokens."""
    return [seg for _prev, seg, _next in _segments_ops(tokens)]


def _flag_head_matches(head: str, key: str) -> bool:
    """True when `head` is `key` or a long-option prefix abbreviation of `key` (`--cla` for `--class`)."""
    if head == key:
        return True
    return (
        key.startswith("--")
        and len(head) >= 3
        and head.startswith("--")
        and key.startswith(head)
    )


def _args_have_flag(args: list[_Tok], flags) -> bool:
    """True when one invocation's own argument tokens carry a configured security flag exactly once.

    Only unquoted argument tokens grant the exemption, while every token before an unquoted `--`
    (quoted or unquoted, including long-option prefix abbreviations) is counted toward the "once"
    rule. Any dynamic expansion (`$`, backtick) or brace/glob metacharacter before `--` could add
    a second flag, so it withholds the exemption.
    """
    toks: list[str | None] = []
    all_toks: list[str] = []
    for tok, quoted, dynamic in args:
        if not quoted and tok == "--":
            break  # end of options: everything after is positional, never a flag
        if dynamic or any(ch in tok for ch in "{}*?["):
            return False
        folded = tok.casefold()
        all_toks.append(folded)
        toks.append(None if quoted else folded)
    for flag in flags:
        want = [word.casefold() for word in flag.split()]
        if not want:
            continue
        key = want[0].split("=", 1)[0]
        uses = sum(1 for t in all_toks if _flag_head_matches(t.split("=", 1)[0], key))
        if uses != 1:
            continue
        for i in range(len(toks) - len(want) + 1):
            if toks[i : i + len(want)] == want:
                return True
    return False


def _class_is_security(policy: Policy, task_class: object) -> bool:
    """True when a structured task class names security work: a security pool or a configured class flag."""
    if type(task_class) is not str or not _CLASS_NAME.fullmatch(task_class):
        return False
    want = task_class.casefold()
    if any(p.role == "security" and p.name == want for p in policy.pools):
        return True
    for flag in policy.security_exempt_flags:
        words = [w.casefold() for w in flag.split()]
        if len(words) == 2 and words[0] == "--class" and words[1] == want:
            return True
        if len(words) == 1 and words[0].startswith("--class=") and words[0][8:] == want:
            return True
    return False


def _model_matches(model: str, pattern: str) -> bool:
    m, p = _fold(model), _fold(pattern)
    return m.startswith(p[:-1]) if p.endswith("*") else m == p


def _command_end(segment: list[str], pattern: str):
    """Index just past the words of `pattern` in `segment` (after env assignments), else None."""
    want = pattern.split()
    skip = 0
    while (
        skip < len(segment)
        and "=" in segment[skip]
        and not segment[skip].startswith(("=", "-"))
    ):
        skip += 1
    toks = segment[skip:]
    if not want or len(toks) < len(want):
        return None
    star = want[-1].endswith("*")
    for i, expected in enumerate(want):
        actual = toks[i]
        if i == 0 and "/" not in expected:
            actual = actual.rsplit("/", 1)[-1]
        last = i == len(want) - 1
        if last and star:
            if not actual.casefold().startswith(expected[:-1].casefold()):
                return None
        elif actual.casefold() != expected.casefold():
            return None
    return skip + len(want)


_WRAPPER_MAX = 16
# name -> (short options taking a value, long options taking a value)
_WRAPPERS = {
    "env": (frozenset("uCS"), frozenset({"unset", "chdir", "split-string"})),
    "nice": (frozenset("n"), frozenset({"adjustment"})),
    "timeout": (frozenset("ks"), frozenset({"kill-after", "signal"})),
    "sudo": (
        frozenset("ugChprt"),
        frozenset({"user", "group", "chdir", "host", "prompt", "role", "type"}),
    ),
    "nohup": (frozenset(), frozenset()),
    "command": (frozenset(), frozenset()),
    "builtin": (frozenset(), frozenset()),
    "setsid": (frozenset(), frozenset()),
    "exec": (frozenset("a"), frozenset()),
    "time": (frozenset("fo"), frozenset({"format", "output"})),
    "ionice": (frozenset("cn"), frozenset({"class", "classdata"})),
    "stdbuf": (frozenset("ioe"), frozenset({"input", "output", "error"})),
}


_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")


def _is_assignment(tok: str) -> bool:
    """A real `NAME=value` word. A `$a=b` word is a command name the shell builds, never an assignment."""
    return _ASSIGNMENT.match(tok) is not None


def _env_split_payload(words: list[_Tok], j: int) -> tuple[str, int]:
    """(payload, tokens used) when `words[j]` is an `env` split-string option, else ("", 0).

    Covers `-S str`, `-Sstr`, a short cluster ending in `S` (such as `-iSstr`), `--split-string str`
    and `--split-string=str`.
    """
    tok = words[j][0]
    if tok.startswith("--"):
        if tok == "--split-string":
            return (words[j + 1][0], 2) if j + 1 < len(words) else ("", 0)
        if tok.startswith("--split-string="):
            return tok[len("--split-string=") :], 1
        return "", 0
    for k in range(1, len(tok)):
        if tok[k] in "uC":
            return "", 0  # the rest of this cluster is that option's value
        if tok[k] == "S":
            rest = tok[k + 1 :]
            if rest:
                return rest, 1
            return (words[j + 1][0], 2) if j + 1 < len(words) else ("", 0)
    return "", 0


def _unwrap(seg: list[_Tok]) -> list[_Tok]:
    """The segment with leading command wrappers and env assignments removed.

    Handles `env` (with -u/-C/-S and VAR=val), `nice`, `timeout`, `sudo`, `nohup`, `command`,
    `builtin`, `setsid`, `exec`, `time`, `ionice` and `stdbuf`, so `env hot-cli` is still `hot-cli`. A wrapper that is
    not recognized ends the scan. `env -S` text (any spelling) is lexed and unwrapped in place.
    """
    words = list(seg)
    i = 0
    for _ in range(_WRAPPER_MAX):
        while i < len(words) and _is_assignment(words[i][0]):
            i += 1
        if i >= len(words):
            break
        name = words[i][0].rsplit("/", 1)[-1].casefold()
        spec = _WRAPPERS.get(name)
        if spec is None:
            break
        shorts, longs = spec
        j = i + 1
        stop = False
        while j < len(words):
            tok = words[j][0]
            if tok == "--" and not words[j][1]:
                j += 1
                break
            if name == "env" and _is_assignment(tok):
                j += 1
                continue
            if not tok.startswith("-") or tok == "-":
                break
            if name == "command" and tok[1:2] in ("v", "V"):
                stop = True  # `command -v x` only looks a name up
                break
            if name == "env":
                payload, used = _env_split_payload(words, j)
                if used:
                    words[j : j + used] = _lex(payload)
                    continue
            take = False
            if tok.startswith("--"):
                key = tok[2:].split("=", 1)
                take = key[0] in longs and len(key) == 1
            elif len(tok) == 2 and tok[1] in shorts:
                take = True
            if take and j + 1 < len(words):
                j += 2
            else:
                j += 1
        if stop:
            break
        if name == "timeout" and j < len(words):
            j += 1  # the duration
        i = j
    return words[i:]


def _extract_substitutions(text: str) -> list[str] | None:
    """Bodies of the top-level `$(...)`, backtick and `<(...)` / `>(...)` substitutions.

    Process substitutions count only outside quotes, where bash expands them. Quote-aware and balanced (see `_skip_paren`): a `)` inside quotes does not close a span, and a
    span ends at its own closing parenthesis, so text after it is never read as part of the body.
    There is no cap on how many substitutions come one after another. Returns None when a span is
    unclosed or nested too deeply; the caller fails closed.
    """
    bodies: list[str] = []
    i, size, single, double = 0, len(text), False, False
    while i < size:
        ch = text[i]
        if single:
            single = ch != "'"
        elif ch == "\\":
            i += 1
        elif ch == "'" and not double:
            single = True
        elif ch == '"':
            double = not double
        elif ch == "`":
            end = _skip_backtick(text, i + 1)
            if end < 0:
                return None
            bodies.append(text[i + 1 : end])
            i = end
        elif (ch == "$" or (not double and ch in "<>")) and text[i + 1 : i + 2] == "(":
            end = _skip_paren(text, i + 2)
            if end < 0:
                return None
            bodies.append(text[i + 2 : end])
            i = end
        i += 1
    return bodies


_SUBST_STRIP = str.maketrans("", "", "\"'\\\r\n")
_SUBST_SPLIT = re.compile(r"[\s;&|()<>`$={},:]+")


def _names_pool_command(cfg: Policy, text: str) -> bool:
    """True when any configured `match_commands` name appears as a word or basename token in `text`."""
    folded = text.translate(_SUBST_STRIP).casefold()
    tokens = [t for t in _SUBST_SPLIT.split(folded) if t]
    names = set(tokens) | {t.rsplit("/", 1)[-1] for t in tokens}
    for pool in cfg.pools:
        for pattern in pool.match_commands:
            words = pattern.split()
            if not words:
                continue
            first = words[0].casefold()
            if first.endswith("*"):
                if any(n.startswith(first[:-1]) for n in names):
                    return True
            elif first in names:
                return True
    return False


_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})


def _segment_target(cfg: Policy, seg: list[_Tok]):
    """(pool, index just past the matched command words) for the pool a segment maps to, else (None, 0)."""
    words = [token[0] for token in seg]
    for pool in cfg.pools:
        for pattern in pool.match_commands:
            found = _command_end(words, pattern)
            if found is not None:
                return pool, found
    return None, 0


def _shell_script(args: list[_Tok]) -> _Tok | None:
    """The `-c` script token of a shell's arguments (`-c`, or a short cluster such as `-lc`), else None."""
    j = 0
    while j < len(args):
        tok = args[j][0]
        if tok == "--" or tok in ("-", "+") or not tok.startswith(("-", "+")):
            return None
        if tok.startswith("--"):
            j += 2 if tok in ("--rcfile", "--init-file") else 1
            continue
        cluster = tok[1:]
        if tok[0] == "-" and "c" in cluster:
            return args[j + 1] if j + 1 < len(args) else None
        j += 2 if ("o" in cluster or "O" in cluster) else 1
    return None


def _shell_reads_stdin(args: list[_Tok]) -> bool:
    """True when a shell without `-c` takes its commands from standard input.

    That is `-s` (alone or in a short cluster) before the first operand, or no script operand at all.
    A `-c` option means the script is its own argument, so that is not stdin.
    """
    j = 0
    while j < len(args):
        tok = args[j][0]
        if tok in ("--", "-"):
            return j + 1 >= len(args)
        if not tok.startswith(("-", "+")):
            return False
        if tok.startswith("--"):
            j += 2 if tok in ("--rcfile", "--init-file") else 1
            continue
        cluster = tok[1:]
        if tok[0] == "-" and "c" in cluster:
            return False
        if tok[0] == "-" and "s" in cluster:
            return True
        j += 2 if ("o" in cluster or "O" in cluster) else 1
    return True


def _inspect_segment(
    seg: list[_Tok], prev_op: str = "", next_op: str = ""
) -> tuple[bool, str | None]:
    """(unverifiable, payload) for one unwrapped, non-empty command segment.

    `unverifiable` is true when the command name is built by the shell (an unescaped `$` or backtick
    outside single quotes), when `eval` or a shell `-c` is given such text, when a shell reads its
    commands from a pipe, a `<` redirection, `-s` or no script at all, or when `source` / `.` is given
    a built or process-substituted operand. `prev_op` and `next_op` are the operators around the
    segment. `payload` is the static command text that `eval` or a shell `-c` will run, which the
    caller inspects in turn.
    """
    word, _quoted, dynamic = seg[0]
    if dynamic or (word != "[" and any(ch in word for ch in "*?[{}")):
        return True, None
    base = word.rsplit("/", 1)[-1].casefold()
    if base == "eval":
        args = seg[1:]
        if any(arg[2] for arg in args):
            return True, None
        return False, " ".join(arg[0] for arg in args)
    if base in _SHELLS:
        script = _shell_script(seg[1:])
        if script is None:
            before_sep = []
            for arg in seg[1:]:
                if not arg[1] and arg[0] == "--":
                    break
                before_sep.append(arg)
            if (
                prev_op in ("|", "|&")
                or next_op.startswith("<")
                or any(arg[2] for arg in before_sep)
                or _shell_reads_stdin(seg[1:])
            ):
                return True, None
            return False, None
        if script[2]:
            return True, None
        return False, script[0]
    if base in ("source", ".") and (
        next_op.startswith("<(") or (len(seg) > 1 and seg[1][2])
    ):
        return True, None
    return False, None


def _body_unsafe(cfg: Policy, text: str, depth: int) -> bool:
    """True when command text run inside a substitution can reach a managed pool command.

    Any pool command in there is refused (even with a security flag), as is a command name the shell
    builds and an `eval` or shell `-c` whose text cannot be verified.
    """
    if depth > _SUBST_DEPTH or _substitutions_unsafe(cfg, text, depth):
        return True
    for prev_op, raw, next_op in _segments_ops(_lex(text)):
        seg = _unwrap(raw)
        if not seg:
            continue
        if _segment_target(cfg, seg)[0] is not None:
            return True
        unverifiable, payload = _inspect_segment(seg, prev_op, next_op)
        if unverifiable or (
            payload is not None and _body_unsafe(cfg, payload, depth + 1)
        ):
            return True
    return False


def _substitutions_unsafe(cfg: Policy, text: str, depth: int = 0) -> bool:
    """True when a substitution in `text` can reach a managed pool command, or cannot be parsed."""
    if depth > _SUBST_DEPTH:
        return True
    bodies = _extract_substitutions(text)
    if bodies is None:
        return True
    return any(
        _names_pool_command(cfg, body) or _body_unsafe(cfg, body, depth + 1)
        for body in bodies
    )


def _refuse(cfg: Policy, reason: str) -> Result:
    """A deny, or a visible warning in warn mode."""
    if cfg.mode == "warn":
        return Result(True, "warn", reason)
    return Result(False, "deny", reason)


_SUBST_REASON = (
    "pool_guard: command substitution invoking a managed pool command is not allowed"
)
_DYNAMIC_REASON = "pool_guard: a dynamically built command name, eval, or shell reading commands from input cannot be checked against pool policy"
_DEPTH_REASON = "pool_guard: command nesting is too deep to check"


def _pool_by_name(policy: Policy, name: str):
    for pool in policy.pools:
        if pool.name == name:
            return pool
    return None


def _default_target(policy: Policy):
    if policy.default_pool is not None:
        return _pool_by_name(policy, policy.default_pool)
    leads = [p for p in policy.pools if p.role == "lead"]
    return leads[0] if len(leads) == 1 else None


def _event_parts(event: object):
    """(tool, tool_input dict or {}) from a PreToolUse payload; EventError when malformed."""
    if type(event) is not dict:
        raise EventError("event is not an object")
    tool = _first(event, _TOOL_NAME_KEYS)
    if type(tool) is not str or not tool:
        raise EventError("event has no tool name")
    tool_input = _first(event, _TOOL_INPUT_KEYS)
    if tool in AGENT_TOOLS or tool in SHELL_TOOLS:
        if type(tool_input) is not dict:
            raise EventError("event tool input is not an object")
        return tool, tool_input
    return tool, {}


def _usable(reading, policy: Policy, now: float):
    """The reading if it is present, dated, not stale and not future-skewed; else None."""
    if reading is None or reading.as_of is None:
        return None
    age = now - reading.as_of
    if age < -FUTURE_SKEW_SECONDS or age > policy.stale_seconds:
        return None
    return reading


def _fmt(value: float) -> str:
    return f"{value:.1f}"


def _hint(pool: Pool) -> str:
    return pool.command_hint or f"pool {pool.name}"


def _missing(policy: Policy, target: Pool, why: str) -> Result:
    text = sanitize(f"pool balance unknown for {target.name}: {why}")
    if policy.fail_closed_on_missing and policy.mode == "block":
        return Result(False, "deny", text, target.name)
    return Result(True, "notice", text, target.name)


def _violation(policy: Policy, target: Pool, text: str, other: Pool) -> Result:
    reason = sanitize(f"pool balance: {text}; route to: {_hint(other)}")
    if policy.mode == "warn":
        return Result(True, "warn", reason, target.name, other.name)
    return Result(False, "deny", reason, target.name, other.name)


def _lockdown(policy: Policy, target: Pool, text: str, other) -> Result:
    """Deny (or warn) because the target itself is at lockdown, with a route only if one exists."""
    if other is not None:
        return _violation(policy, target, text, other)
    reason = sanitize(f"pool balance: {text}; no other worker pool can take the work")
    if policy.mode == "warn":
        return Result(True, "warn", reason, target.name)
    return Result(False, "deny", reason, target.name)


def _balance(policy: Policy, target: Pool, usage: Usage, now: float, exempt: bool):
    """Compare `target` with the eligible worker pools; return a Result."""
    own = _usable(usage.readings.get(target.name), policy, now)
    t_week = None if own is None else own.weekly
    t_short = None if own is None else own.short
    locked_week = t_week is not None and t_week >= policy.lockdown_pct
    locked_short = t_short is not None and t_short >= policy.lockdown_pct
    if exempt and not locked_week and not locked_short:
        return Result(True, "allow", "", target.name)
    if t_week is None and not locked_short:
        why = usage.problem or "no fresh weekly reading for this pool"
        return _missing(policy, target, why)

    eligible = []
    alternatives_unknown = False
    for pool in policy.pools:
        if pool.role != "worker" or pool.name == target.name:
            continue
        reading = _usable(usage.readings.get(pool.name), policy, now)
        if reading is None or reading.weekly is None:
            alternatives_unknown = True
            continue
        if reading.weekly < policy.lockdown_pct and (
            reading.short is None or reading.short < policy.lockdown_pct
        ):
            eligible.append((pool, reading))
    eligible.sort(key=lambda pr: (pr[1].weekly, pr[0].priority, pr[0].name))

    name = target.name
    # The target itself at lockdown is always refused, even when every other pool is locked too.
    if locked_week or locked_short:
        used, window = (t_week, "weekly") if locked_week else (t_short, "short window")
        cool = eligible[0] if eligible else None
        tail = (
            f" and {cool[0].name} is at {_fmt(cool[1].weekly)}%"
            if cool is not None
            else ""
        )
        return _lockdown(
            policy,
            target,
            f"{name} {window} {_fmt(used)}% is at or above lockdown "
            f"{_fmt(policy.lockdown_pct)}%{tail}",
            None if cool is None else cool[0],
        )

    if not eligible:
        if alternatives_unknown:
            return _missing(
                policy,
                target,
                usage.problem or "no comparable pool has a fresh reading",
            )
        return Result(True, "allow", "", target.name)

    cool, cool_reading = eligible[0]
    gap = t_week - cool_reading.weekly
    if gap >= policy.spread_pct:
        return _violation(
            policy,
            target,
            f"{name} weekly {_fmt(t_week)}% is {_fmt(gap)} points above coolest eligible "
            f"worker {cool.name} at {_fmt(cool_reading.weekly)}% "
            f"(spread limit {_fmt(policy.spread_pct)})",
            cool,
        )
    if t_week >= policy.weekly_high_pct:
        below = [(p, r) for p, r in eligible if r.weekly < policy.weekly_high_pct]
        if below:
            pool, reading = below[0]
            return _violation(
                policy,
                target,
                f"{name} weekly {_fmt(t_week)}% is at or above high "
                f"{_fmt(policy.weekly_high_pct)}% while worker {pool.name} is at "
                f"{_fmt(reading.weekly)}% (spread limit {_fmt(policy.spread_pct)})",
                pool,
            )
    if t_short is not None and t_short >= policy.short_window_hot_pct:
        cooler = [
            (p, r)
            for p, r in eligible
            if r.short is not None and r.short < policy.short_window_cool_pct
        ]
        cooler.sort(
            key=lambda pr: (pr[1].short, pr[1].weekly, pr[0].priority, pr[0].name)
        )
        if cooler:
            pool, reading = cooler[0]
            return _violation(
                policy,
                target,
                f"{name} short window {_fmt(t_short)}% is at or above "
                f"{_fmt(policy.short_window_hot_pct)}% while worker {pool.name} short window "
                f"is {_fmt(reading.short)}% (below {_fmt(policy.short_window_cool_pct)}%; "
                f"spread limit {_fmt(policy.spread_pct)})",
                pool,
            )
    if alternatives_unknown and policy.fail_closed_on_missing:
        reason = "pool_guard: missing or stale telemetry for configured worker pool"
        if policy.mode == "block":
            return Result(False, "deny", reason, name)
        return Result(True, "notice", reason, name)
    return Result(True, "allow", "", name)


def check_pool(
    policy: Policy,
    target: Pool,
    usage: Usage,
    *,
    now: float,
    exempt: bool = False,
    security: bool = False,
) -> Result:
    """Balance verdict for a call that would spend from `target`."""
    if policy.mode == "off" or security or target.role == "security":
        return Result(True, "allow", "", target.name)
    return _balance(policy, target, usage, now, exempt)


def evaluate_pool_event(
    event: object, cfg: Policy, usage: Usage, now: float | None = None
) -> Result:
    """Evaluate one PreToolUse event. Never raises: any error is a deny.

    Handles `Agent` / `Task` / `invoke_subagent` and `Bash` / `run_command` payloads. Any other tool
    is allowed immediately and silently.
    """
    try:
        if now is None:
            now = time.time()
        if cfg.mode == "off":
            return Result(True, "allow")
        tool, tool_input = _event_parts(event)
        if tool in AGENT_TOOLS:
            return _evaluate_agent(cfg, usage, now, tool_input)
        if tool in SHELL_TOOLS:
            return _evaluate_shell(cfg, usage, now, tool_input)
        return Result(True, "allow")
    except EventError as exc:
        return Result(False, "deny", sanitize(f"pool guard: {exc.reason}"))
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected failure
        return Result(
            False,
            "deny",
            sanitize(f"pool guard failed closed ({type(exc).__name__})"),
        )


def _evaluate_agent(cfg: Policy, usage: Usage, now: float, tool_input: dict) -> Result:
    subagent = _optional_text(tool_input, _SUBAGENT_KEYS, "subagent type")
    model = _optional_text(tool_input, _MODEL_KEYS, "model")
    # Only a dedicated structured field can mark security work. Free-form prompt, description and
    # subagent text is never scanned for flags: anyone can type a flag into a prompt.
    task_class = _optional_text(tool_input, _TASK_CLASS_KEYS, "task class")
    security = task_class is not None and _class_is_security(cfg, task_class)
    target = None
    if model is not None and model.strip():
        for pool in cfg.pools:
            if any(_model_matches(model, entry) for entry in pool.match_models):
                target = pool
                break
    if target is None:
        target = _default_target(cfg)
    if target is None:
        return Result(
            True, "notice", "pool guard: no configured pool matches this subagent"
        )
    exempt = subagent is not None and any(
        _fold(subagent) == _fold(entry) for entry in cfg.exempt_subagents
    )
    return check_pool(cfg, target, usage, now=now, exempt=exempt, security=security)


def _evaluate_shell(cfg: Policy, usage: Usage, now: float, tool_input: dict) -> Result:
    command = _optional_text(tool_input, _COMMAND_KEYS, "command")
    if command is None:
        raise EventError("event has no command")
    return _check_text(cfg, usage, now, command) or Result(True, "allow")


def _check_text(cfg: Policy, usage: Usage, now: float, text: str, depth: int = 0):
    """Worst verdict across the pool-mapped segments of one command text, or None if none map.

    A substitution that can reach a managed pool command is refused outright (remove-surface), as is
    a command name or `eval` text the shell builds. Static `eval` and shell `-c` text is checked as
    a command of its own. Every command segment that maps to a pool is checked on its own; any denial
    wins. The security flag is read only from that same segment's own argument tokens.
    """
    if depth > _SUBST_DEPTH:
        return _refuse(cfg, _DEPTH_REASON)
    if _substitutions_unsafe(cfg, text):
        return _refuse(cfg, _SUBST_REASON)
    shown = None
    for prev_op, raw_seg, next_op in _segments_ops(_lex(text)):
        seg = _unwrap(raw_seg)
        if not seg:
            continue
        unverifiable, payload = _inspect_segment(seg, prev_op, next_op)
        if unverifiable:
            res = _refuse(cfg, _DYNAMIC_REASON)
        elif payload is not None:
            res = _check_text(cfg, usage, now, payload, depth + 1)
        else:
            target, end = _segment_target(cfg, seg)
            if target is None:
                continue
            security = _args_have_flag(seg[end:], cfg.security_exempt_flags)
            res = check_pool(cfg, target, usage, now=now, security=security)
        if res is None:
            continue
        if not res.allowed:
            return res
        if shown is None or (shown.kind == "allow" and res.kind != "allow"):
            shown = res
    return shown


def evaluate_target(
    cfg: Policy,
    usage: Usage,
    pool_name: str,
    task_class: str | None = None,
    *,
    now: float,
) -> Result:
    """Direct check for a launcher: may the named pool receive new work now?"""
    try:
        if type(pool_name) is not str:
            return Result(False, "deny", "pool guard: pool name is invalid")
        target = _pool_by_name(cfg, pool_name)
        if target is None:
            return Result(False, "deny", "pool guard: unknown pool")
        if cfg.mode == "off":
            return Result(True, "allow", "", target.name)
        security = False
        if task_class is not None:
            if type(task_class) is not str or not _CLASS_NAME.fullmatch(task_class):
                return Result(False, "deny", "pool guard: task class is invalid")
            security = _class_is_security(cfg, task_class)
        return check_pool(cfg, target, usage, now=now, security=security)
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected failure
        return Result(
            False,
            "deny",
            sanitize(f"pool guard failed closed ({type(exc).__name__})"),
        )


def describe(policy: Policy, usage: Usage, now: float) -> list[dict]:
    """Per-pool status rows for `--status`: only trusted readings, `None` otherwise."""
    rows = []
    for pool in policy.pools:
        raw = usage.readings.get(pool.name)
        reading = _usable(raw, policy, now)
        if reading is not None:
            state = "ok"
        elif raw is None:
            state = "missing"
        elif raw.as_of is None:
            state = "undated"
        elif now - raw.as_of > policy.stale_seconds:
            state = "stale"
        else:
            state = "future"
        rows.append(
            {
                "pool": pool.name,
                "role": pool.role,
                "priority": pool.priority,
                "weekly_used_pct": None if reading is None else reading.weekly,
                "short_used_pct": None if reading is None else reading.short,
                "state": state,
            }
        )
    return rows
