# SPDX-License-Identifier: Apache-2.0
"""Configurable approval broker protocol, canonical JSON, framing, and policy (SHIT #294, #334, #432).

This module performs no network or socket I/O and launches no subprocesses (H-29d / H-29f).
The Unix-domain socket transport (`AF_UNIX`, `SO_PEERCRED`) lives outside the `shit/` package
in `scripts/approval_broker_run.py`, which calls `send_request_on_socket` here over a
structural socket protocol.

Zero hardcoded personal hosts, accounts, vendors, or private paths. Teams configure socket
paths, peer user/UID expectations, gated routes/models/actions, and approval floor policy.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import stat
import struct
import time
import tomllib
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .trust import unsafe_write

DEFAULT_SOCKET = "/run/shit-approval-broker.sock"
DEFAULT_PEER_USER = "shit-approval-broker"
DEFAULT_TIMEOUT_SECONDS = 5.0
MIN_TIMEOUT_SECONDS = 0.2
MAX_TIMEOUT_SECONDS = 15.0
MAX_REPLY_BYTES = 4096
DEFAULT_TTL_SECONDS = 300
DEFAULT_OUTPUT_MAX_TOKENS = 4096
MAX_FRAME_BYTES = 262_144
READ_DEADLINE_SECONDS = 5.0
READ_CHUNK_BYTES = 8192

SCHEMA_VERSION = 1
MAX_REQUEST_BYTES = 256 * 1024
MAX_TEXT_BYTES = 64 * 1024
MAX_POLICY_BYTES = 64 * 1024
MAX_DEPTH = 16
MAX_INTEGER = 2**53
MAX_MODEL_CHARS = 128
MAX_ROUTE_CHARS = 64
MAX_MESSAGES = 64
MAX_TOOLS = 16
MAX_DESCRIPTION_BYTES = 4096
MAX_TOOL_NAME_CHARS = 64
MAX_TOOL_DEPTH = 8
MAX_TOOL_KEYS = 256
MAX_TEMPERATURE_MILLI = 2000
MAX_TOP_P_MILLI = 1000
MAX_OUTPUT_TOKENS = 200_000
MAX_CLIENT_CHARS = 64
MAX_ISSUE_CHARS = 200
MAX_TASK_CHARS = 128
MAX_EXPIRY_SECONDS = 900
MAX_POLICY_LIST = 128

PARTIAL_GATE_NOTICE = (
    "PARTIAL GATE: approval broker mediates only configured brokered routes and actions; "
    "out-of-band host sessions remain out of scope."
)

FLOOR_ORDER = {"none": 0, "key": 1, "broker": 2}
VALID_FLOORS = frozenset(FLOOR_ORDER)
VALID_STATUSES = frozenset({"approved", "refused", "error"})

DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)

REQUEST_KEYS = frozenset(
    (
        "version",
        "model",
        "route",
        "system",
        "messages",
        "tools",
        "attachments",
        "sampling",
        "output_max_tokens",
        "caller",
        "created",
        "expires",
    )
)

_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9._-]*", re.ASCII)
_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_TIMESTAMP_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII
)
_REPLY_CODE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
_POLICY_KEYS = frozenset(
    {
        "schema_version",
        "method_floor",
        "socket_path",
        "expected_uid",
        "expected_peer_uid",
        "expected_peer_user",
        "timeout_seconds",
        "ttl_seconds",
        "gated_routes",
        "gated_models",
        "gated_actions",
    }
)
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class Refusal(ValueError):
    """Fixed-code refusal without echoing untrusted client content."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class FrameError(ValueError):
    """Fixed-code framing refusal."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class BrokerDecision:
    """Fixed-code decision from the approval broker; never holds prompt text or secrets."""

    approved: bool
    status: str
    code: str
    diagnostic: str = ""


@dataclass(frozen=True)
class BrokerPolicy:
    """Validated enterprise-configurable approval broker policy."""

    method_floor: str = "broker"
    socket_path: str = DEFAULT_SOCKET
    expected_uid: int | None = 0
    expected_peer_uid: int | None = None
    expected_peer_user: str | None = DEFAULT_PEER_USER
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    ttl_seconds: int = DEFAULT_TTL_SECONDS
    gated_routes: frozenset[str] = frozenset()
    gated_models: frozenset[str] = frozenset()
    gated_actions: frozenset[str] = frozenset()

    def requires_broker(
        self,
        *,
        route: str = "",
        model: str = "",
        action: str = "",
    ) -> bool:
        """True when policy requires broker approval for this route, model, or action."""
        if self.method_floor == "none":
            return False
        if route and route.strip().lower() in self.gated_routes:
            return True
        if model and model.strip().lower() in self.gated_models:
            return True
        return bool(action and action.strip().lower() in self.gated_actions)


class StreamSocket(Protocol):
    """Minimal stream interface so protocol code in `shit/` never imports `socket`."""

    def settimeout(self, value: float | None) -> None: ...
    def send(self, data: memoryview) -> int: ...
    def recv(self, size: int) -> bytes: ...


def _integer(value: str) -> int:
    if value == "-0":
        raise Refusal("number")
    number = int(value)
    if not -MAX_INTEGER <= number <= MAX_INTEGER:
        raise Refusal("number")
    return number


def _bad_number(_value: str) -> Any:
    raise Refusal("number")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise Refusal("duplicate")
        result[key] = value
    return result


def _check_text(value: str) -> None:
    try:
        encoded = value.encode("utf-8")
    except UnicodeError:
        raise Refusal("unicode") from None
    if len(encoded) > MAX_TEXT_BYTES or unicodedata.normalize("NFC", value) != value:
        raise Refusal("unicode")
    for char in value:
        n = ord(char)
        cat = unicodedata.category(char)
        if (
            any(start <= n <= end for start, end in DEFAULT_IGNORABLE_RANGES)
            or cat in {"Cf", "Zl", "Zp", "Cs", "Co", "Cn"}
            or (cat == "Zs" and char != " ")
            or (cat == "Cc" and char not in "\n\t")
            or 0xFDD0 <= n <= 0xFDEF
            or n & 0xFFFF in (0xFFFE, 0xFFFF)
        ):
            raise Refusal("unicode")


def _validate_tree(value: Any, depth: int = 0) -> None:
    if isinstance(value, (dict, list)):
        depth += 1
        if depth > MAX_DEPTH:
            raise Refusal("depth")
        if isinstance(value, dict):
            for key, item in value.items():
                _check_text(key)
                _validate_tree(item, depth)
        else:
            for item in value:
                _validate_tree(item, depth)
    elif isinstance(value, str):
        _check_text(value)


def encode_canonical(value: Any) -> str:
    """Serialize to RFC 8785 JCS integer profile (UTF-16BE key sort, no whitespace)."""
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                encode_canonical(k) + ":" + encode_canonical(value[k])
                for k in sorted(value, key=lambda s: s.encode("utf-16be"))
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(encode_canonical(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _parse_canonical_value(data: bytes) -> Any:
    if not isinstance(data, bytes):
        raise Refusal("bad_json")
    if len(data) > MAX_REQUEST_BYTES:
        raise Refusal("too_large")
    try:
        text = data.decode("utf-8", "strict")
        value = json.loads(
            text,
            object_pairs_hook=_unique_pairs,
            parse_int=_integer,
            parse_float=_bad_number,
            parse_constant=_bad_number,
        )
        _validate_tree(value)
        if encode_canonical(value).encode("utf-8") != data:
            raise Refusal("noncanonical")
        return value
    except Refusal:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise Refusal("bad_json") from None


def _object(value: Any, keys: set[str] | frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise Refusal("schema")
    return value


def _string(
    value: Any,
    maximum: int,
    pattern: re.Pattern[str] | None = None,
    *,
    byte_limit: bool = False,
) -> None:
    if (
        not isinstance(value, str)
        or (len(value.encode("utf-8")) if byte_limit else len(value)) > maximum
    ):
        raise Refusal("schema")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise Refusal("schema")


def _int_range(value: Any, minimum: int, maximum: int) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Refusal("schema")


def _tool_scalar(value: Any) -> int:
    if value is not None and type(value) not in (str, int, bool):
        raise Refusal("schema")
    return 0


def _tool_schema(value: Any, depth: int = 1) -> int:
    if depth > MAX_TOOL_DEPTH:
        raise Refusal("schema")
    count = 0
    if isinstance(value, dict):
        count = len(value)
        for key, item in value.items():
            if not isinstance(key, str):
                raise Refusal("schema")
            count += (
                _tool_schema(item, depth + 1)
                if isinstance(item, (dict, list))
                else _tool_scalar(item)
            )
    elif isinstance(value, list):
        for item in value:
            count += (
                _tool_schema(item, depth + 1)
                if isinstance(item, (dict, list))
                else _tool_scalar(item)
            )
    if count > MAX_TOOL_KEYS:
        raise Refusal("schema")
    return count


def validate_schema(value: Any) -> None:
    """Validate version 1 broker request schema; raise Refusal('schema') on any violation."""
    request = _object(value, REQUEST_KEYS)
    _int_range(request["version"], SCHEMA_VERSION, SCHEMA_VERSION)
    _string(request["model"], MAX_MODEL_CHARS, _SLUG_RE)
    _string(request["route"], MAX_ROUTE_CHARS, _SLUG_RE)
    _string(request["system"], MAX_TEXT_BYTES, byte_limit=True)
    messages = request["messages"]
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise Refusal("schema")
    for item in messages:
        message = _object(item, {"content", "role"})
        _string(message["content"], MAX_TEXT_BYTES, byte_limit=True)
        if message["role"] not in ("user", "assistant") or not isinstance(
            message["role"], str
        ):
            raise Refusal("schema")
    tools = request["tools"]
    if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
        raise Refusal("schema")
    names: set[str] = set()
    for item in tools:
        tool = _object(item, {"description", "name", "schema"})
        _string(tool["description"], MAX_DESCRIPTION_BYTES, byte_limit=True)
        _string(tool["name"], MAX_TOOL_NAME_CHARS, _TOOL_NAME_RE)
        if tool["name"].casefold() in names or not isinstance(tool["schema"], dict):
            raise Refusal("schema")
        names.add(tool["name"].casefold())
        _tool_schema(tool["schema"])
    if not isinstance(request["attachments"], list) or request["attachments"]:
        raise Refusal("schema")
    sampling = _object(request["sampling"], {"temperature_milli", "top_p_milli"})
    _int_range(sampling["temperature_milli"], 0, MAX_TEMPERATURE_MILLI)
    _int_range(sampling["top_p_milli"], 0, MAX_TOP_P_MILLI)
    _int_range(request["output_max_tokens"], 1, MAX_OUTPUT_TOKENS)
    caller = _object(request["caller"], {"client", "issue", "task"})
    _string(caller["client"], MAX_CLIENT_CHARS, _SLUG_RE)
    _string(caller["issue"], MAX_ISSUE_CHARS)
    _string(caller["task"], MAX_TASK_CHARS)
    times: list[dt.datetime] = []
    for key in ("created", "expires"):
        timestamp = request[key]
        if not isinstance(timestamp, str) or _TIMESTAMP_RE.fullmatch(timestamp) is None:
            raise Refusal("schema")
        try:
            times.append(
                dt.datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=dt.UTC
                )
            )
        except ValueError:
            raise Refusal("schema") from None
    seconds = (times[1] - times[0]).total_seconds()
    if not 0 < seconds <= MAX_EXPIRY_SECONDS:
        raise Refusal("schema")


def parse_request(data: bytes) -> dict[str, Any]:
    """Parse canonical bytes and enforce the full v1 broker request contract."""
    value = _parse_canonical_value(data)
    validate_schema(value)
    return value


def _display_value(value: Any) -> str:
    if isinstance(value, str):
        parts: list[str] = []
        for char in value:
            if char in ("\\", '"'):
                parts.append("\\" + char)
            elif char == "\n":
                parts.append(r"\n")
            elif not 0x20 <= ord(char) <= 0x7E:
                parts.append(f"\\u{{{ord(char):04X}}}")
            else:
                parts.append(char)
        return '"' + "".join(parts) + '"'
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                _display_value(k) + ":" + _display_value(value[k])
                for k in sorted(value, key=lambda k: k.encode("utf-16be"))
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(_display_value(item) for item in value) + "]"
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def display_lines(request: dict[str, Any]) -> list[str]:
    """Render each top-level field as an unambiguous printable ASCII line."""
    return [
        _display_value(key) + ":" + _display_value(request[key])
        for key in sorted(request, key=lambda k: k.encode("utf-16be"))
    ]


def _utc_stamp(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_request(
    *,
    model: str,
    route: str,
    prompt: str,
    client: str,
    issue: str = "",
    task: str = "dispatch-approval",
    system: str = "",
    output_max_tokens: int = DEFAULT_OUTPUT_MAX_TOKENS,
    temperature_milli: int = 0,
    top_p_milli: int = 1000,
    now: dt.datetime | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> bytes:
    """Build, canonicalize (RFC 8785 JCS), and self-validate one v1 BrokerRequest."""
    created_dt = (
        (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).replace(microsecond=0)
    )
    if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= MAX_EXPIRY_SECONDS:
        raise Refusal("schema")
    expires_dt = created_dt + dt.timedelta(seconds=ttl_seconds)
    payload: dict[str, Any] = {
        "attachments": [],
        "caller": {
            "client": client,
            "issue": issue,
            "task": task,
        },
        "created": _utc_stamp(created_dt),
        "expires": _utc_stamp(expires_dt),
        "messages": [{"content": prompt, "role": "user"}],
        "model": model,
        "output_max_tokens": output_max_tokens,
        "route": route,
        "sampling": {
            "temperature_milli": temperature_milli,
            "top_p_milli": top_p_milli,
        },
        "system": system,
        "tools": [],
        "version": SCHEMA_VERSION,
    }
    encoded = encode_canonical(payload).encode("utf-8")
    parse_request(encoded)
    return encoded


def frame_request(body: bytes) -> bytes:
    """Validate and prepend the 4-byte big-endian length prefix for a canonical request."""
    parse_request(body)
    if len(body) > MAX_FRAME_BYTES:
        raise FrameError("too_large")
    return struct.pack(">I", len(body)) + body


def read_frame(
    read: Callable[[int], bytes],
    *,
    clock: Callable[[], float] = time.monotonic,
    deadline_seconds: float = READ_DEADLINE_SECONDS,
) -> bytes:
    """Read one bounded length-prefixed frame within a single wall-clock deadline."""
    deadline = clock() + deadline_seconds

    def exact(size: int) -> bytes:
        parts: list[bytes] = []
        remaining = size
        while remaining:
            if clock() >= deadline:
                raise FrameError("bad_frame")
            part = read(min(remaining, READ_CHUNK_BYTES))
            if (
                clock() >= deadline
                or not isinstance(part, bytes)
                or not part
                or len(part) > remaining
            ):
                raise FrameError("bad_frame")
            parts.append(part)
            remaining -= len(part)
        return b"".join(parts)

    length = struct.unpack(">I", exact(4))[0]
    if length > MAX_FRAME_BYTES:
        raise FrameError("too_large")
    if not length:
        raise FrameError("bad_frame")
    return exact(length)


def parse_reply(raw: bytes) -> BrokerDecision:
    """Parse one bounded single-line JSON reply into a fixed-code BrokerDecision."""
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_REPLY_BYTES:
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-framing")
    if not raw.endswith(b"\n"):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-framing")
    line = raw[:-1]
    if b"\n" in line or b"\r" in line:
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-multiline")
    try:
        parsed = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_bad_number,
            parse_float=_bad_number,
        )
    except (ValueError, UnicodeError, RecursionError):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-json")
    if not isinstance(parsed, dict) or set(parsed.keys()) != {"status", "code"}:
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-shape")
    status = parsed.get("status")
    code = parsed.get("code")
    if (
        not isinstance(status, str)
        or status not in VALID_STATUSES
        or not isinstance(code, str)
        or _REPLY_CODE_RE.fullmatch(code) is None
    ):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-values")
    approved = status == "approved" and code == "ok"
    return BrokerDecision(
        approved, status, code, "" if approved else f"broker-{status}"
    )


def send_request_on_socket(
    sock: StreamSocket,
    body: bytes,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> BrokerDecision:
    """Send one canonical request frame and read one bounded reply line within a single deadline."""
    try:
        frame = frame_request(body)
    except Refusal as exc:
        return BrokerDecision(False, "refused", exc.code, "request-invalid")
    except FrameError as exc:
        return BrokerDecision(False, "refused", exc.code, "request-invalid")
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
        or timeout > MAX_TIMEOUT_SECONDS
    ):
        timeout = DEFAULT_TIMEOUT_SECONDS
    end = clock() + float(timeout)
    view = memoryview(frame)
    try:
        while view:
            left = end - clock()
            if left <= 0:
                return BrokerDecision(False, "unavailable", "timeout", "send-timeout")
            sock.settimeout(left)
            sent = sock.send(view)
            if sent <= 0:
                return BrokerDecision(
                    False, "unavailable", "unavailable", "socket-closed"
                )
            view = view[sent:]

        chunks: list[bytes] = []
        total = 0
        while True:
            left = end - clock()
            if left <= 0:
                return BrokerDecision(False, "unavailable", "timeout", "recv-timeout")
            sock.settimeout(left)
            chunk = sock.recv(min(4096, (MAX_REPLY_BYTES + 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_REPLY_BYTES:
                return BrokerDecision(
                    False, "unavailable", "bad-reply", "reply-oversize"
                )
            if b"\n" in chunk:
                break
    except TimeoutError:
        return BrokerDecision(False, "unavailable", "timeout", "socket-timeout")
    except OSError:
        return BrokerDecision(False, "unavailable", "unavailable", "socket-error")
    return parse_reply(b"".join(chunks))


def _unsafe_policy_directory(info, allow_user_owned):
    return unsafe_write(info) if allow_user_owned else bool(info.st_mode & 0o022)


def verify_socket_path(socket_path: str | Path, *, expected_uid: int | None = 0) -> str:
    """Verify socket path confinement, all ancestor directories via lstat, and S_ISSOCK."""
    raw = os.fspath(socket_path)
    if not isinstance(raw, str) or not raw or "\x00" in raw or not raw.startswith("/"):
        raise ValueError("socket-invalid")
    path = Path(raw)
    if any(part == ".." for part in path.parts):
        raise ValueError("socket-invalid")
    for ancestor in path.parents:
        try:
            anc_info = os.lstat(ancestor)
        except FileNotFoundError as exc:
            raise FileNotFoundError("socket-missing") from exc
        except OSError as exc:
            raise PermissionError("socket-untrusted") from exc
        if not stat.S_ISDIR(anc_info.st_mode):
            raise PermissionError("socket-untrusted")
        if expected_uid == 0:
            if anc_info.st_uid != 0 or (anc_info.st_mode & 0o022):
                raise PermissionError("socket-untrusted")
        elif expected_uid is not None:
            sticky = anc_info.st_uid == 0 and bool(anc_info.st_mode & stat.S_ISVTX)
            if anc_info.st_uid not in (0, expected_uid):
                raise PermissionError("socket-untrusted")
            if unsafe_write(anc_info) and not sticky:
                raise PermissionError("socket-untrusted")
        else:
            sticky = anc_info.st_uid == 0 and bool(anc_info.st_mode & stat.S_ISVTX)
            if (anc_info.st_mode & 0o022) and not sticky:
                raise PermissionError("socket-untrusted")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise PermissionError("socket-untrusted") from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise PermissionError("socket-untrusted")
    if info.st_mode & stat.S_IWOTH:
        raise PermissionError("socket-untrusted")
    if expected_uid is not None and info.st_uid != expected_uid:
        raise PermissionError("socket-untrusted")
    return raw


def socket_available(
    socket_path: str | Path = DEFAULT_SOCKET, *, expected_uid: int | None = 0
) -> bool:
    """True when the socket path exists and passes ownership and permission checks."""
    try:
        verify_socket_path(socket_path, expected_uid=expected_uid)
    except (OSError, ValueError):
        return False
    return True


def validate_floor_transition(current_floor: str, requested_floor: str) -> None:
    """Prevent downgrading a stronger approval floor (e.g. broker -> key or none)."""
    if current_floor not in VALID_FLOORS or requested_floor not in VALID_FLOORS:
        raise Refusal("policy")
    if FLOOR_ORDER[requested_floor] < FLOOR_ORDER[current_floor]:
        raise Refusal("floor-downgrade")


def _slug_set(value: Any) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > MAX_POLICY_LIST:
        raise Refusal("policy")
    out: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > MAX_MODEL_CHARS:
            raise Refusal("policy")
        norm = item.strip().lower()
        if _SLUG_RE.fullmatch(norm) is None:
            raise Refusal("policy")
        out.add(norm)
    return frozenset(out)


def parse_policy_bytes(
    raw: bytes, fmt: str = "toml", *, min_floor: str | None = None
) -> BrokerPolicy:
    """Parse and strictly validate a TOML or JSON approval broker policy."""
    if not isinstance(raw, bytes) or len(raw) > MAX_POLICY_BYTES:
        raise Refusal("policy")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise Refusal("policy") from None
    if fmt == "toml":
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError):
            raise Refusal("policy") from None
    elif fmt == "json":
        try:
            data = json.loads(
                text,
                object_pairs_hook=_unique_pairs,
                parse_constant=_bad_number,
            )
        except (ValueError, RecursionError):
            raise Refusal("policy") from None
    else:
        raise Refusal("policy")
    if not isinstance(data, dict) or set(data) - _POLICY_KEYS:
        raise Refusal("policy")
    version = data.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        raise Refusal("policy")
    floor = data.get("method_floor", "broker")
    if not isinstance(floor, str) or floor not in VALID_FLOORS:
        raise Refusal("policy")
    if min_floor is not None:
        validate_floor_transition(min_floor, floor)
    sock = data.get("socket_path", DEFAULT_SOCKET)
    if (
        not isinstance(sock, str)
        or not sock.startswith("/")
        or "\x00" in sock
        or ".." in Path(sock).parts
    ):
        raise Refusal("policy")
    expected_uid = data.get("expected_uid", 0)
    if expected_uid is not None and (type(expected_uid) is not int or expected_uid < 0):
        raise Refusal("policy")
    expected_peer_uid = data.get("expected_peer_uid")
    if expected_peer_uid is not None and (
        type(expected_peer_uid) is not int or expected_peer_uid < 0
    ):
        raise Refusal("policy")
    expected_peer_user = data.get("expected_peer_user", DEFAULT_PEER_USER)
    if expected_peer_user is not None and (
        not isinstance(expected_peer_user, str)
        or not expected_peer_user.strip()
        or len(expected_peer_user) > 64
        or _SLUG_RE.fullmatch(expected_peer_user.strip().lower()) is None
    ):
        raise Refusal("policy")
    timeout = data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if (
        type(timeout) not in (int, float)
        or not math.isfinite(float(timeout))
        or not MIN_TIMEOUT_SECONDS <= float(timeout) <= MAX_TIMEOUT_SECONDS
    ):
        raise Refusal("policy")
    ttl = data.get("ttl_seconds", DEFAULT_TTL_SECONDS)
    if type(ttl) is not int or not 1 <= ttl <= MAX_EXPIRY_SECONDS:
        raise Refusal("policy")
    return BrokerPolicy(
        method_floor=floor,
        socket_path=sock,
        expected_uid=expected_uid,
        expected_peer_uid=expected_peer_uid,
        expected_peer_user=expected_peer_user,
        timeout_seconds=float(timeout),
        ttl_seconds=ttl,
        gated_routes=_slug_set(data.get("gated_routes", [])),
        gated_models=_slug_set(data.get("gated_models", [])),
        gated_actions=_slug_set(data.get("gated_actions", [])),
    )


def load_policy(
    path: str | Path,
    *,
    allow_user_owned: bool = False,
    min_floor: str | None = None,
) -> BrokerPolicy:
    """Open a broker policy file safely via O_NOFOLLOW walk and parse it fail-closed."""
    raw_path = os.fspath(path)
    if (
        not isinstance(raw_path, str)
        or not raw_path.startswith("/")
        or "\x00" in raw_path
    ):
        raise Refusal("policy")
    p = Path(raw_path)
    if ".." in p.parts:
        raise Refusal("policy")
    if p.name.endswith(".toml"):
        fmt = "toml"
    elif p.name.endswith(".json"):
        fmt = "json"
    else:
        raise Refusal("policy")
    uid = os.geteuid() if allow_user_owned else 0
    parts = [part for part in p.parts if part not in ("", "/")]
    if not parts:
        raise Refusal("policy")
    try:
        dfd = os.open("/", _DIR_OPEN_FLAGS)
        try:
            for part in parts[:-1]:
                dinfo = os.fstat(dfd)
                sticky = (
                    allow_user_owned
                    and dinfo.st_uid == 0
                    and bool(dinfo.st_mode & stat.S_ISVTX)
                )
                if dinfo.st_uid not in (0, uid) or (
                    _unsafe_policy_directory(dinfo, allow_user_owned) and not sticky
                ):
                    raise Refusal("policy")
                nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dfd)
                os.close(dfd)
                dfd = nxt
            dinfo = os.fstat(dfd)
            if dinfo.st_uid not in (0, uid) or _unsafe_policy_directory(
                dinfo, allow_user_owned
            ):
                raise Refusal("policy")
            fd = os.open(parts[-1], _FILE_OPEN_FLAGS, dir_fd=dfd)
        finally:
            os.close(dfd)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != uid
                or info.st_mode & 0o022
                or (allow_user_owned and stat.S_IMODE(info.st_mode) != 0o600)
            ):
                raise Refusal("policy")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_POLICY_BYTES + 1)
        finally:
            os.close(fd)
    except Refusal:
        raise
    except OSError:
        raise Refusal("policy") from None
    return parse_policy_bytes(raw, fmt, min_floor=min_floor)


def sanitize_client_name(client: str) -> str:
    """Normalize a hook client label into a valid v1 broker client slug."""
    cleaned = re.sub(r"[^a-z0-9._-]", "-", client.strip().lower()).lstrip("._-")
    return (cleaned or "shit-hook")[:MAX_CLIENT_CHARS]


def evaluate_broker_gate(
    policy: BrokerPolicy,
    *,
    route: str,
    model: str,
    prompt: str,
    client: str,
    action: str = "",
    issue: str = "",
    task: str = "dispatch-approval",
    system: str = "",
    require_always: bool = False,
    transport_fn: Callable[[bytes, BrokerPolicy], BrokerDecision],
    now: dt.datetime | None = None,
) -> BrokerDecision:
    """Evaluate policy and invoke `transport_fn` when gated. Always fails closed on errors."""
    if not isinstance(policy, BrokerPolicy):
        return BrokerDecision(False, "unavailable", "policy-invalid", "policy-invalid")
    gated = require_always or policy.requires_broker(
        route=route, model=model, action=action
    )
    if not gated:
        return BrokerDecision(True, "approved", "not-gated", "")
    if policy.method_floor != "broker" and not require_always:
        return BrokerDecision(False, "refused", "floor-not-broker", "floor-not-broker")
    try:
        body = build_request(
            model=model,
            route=route,
            prompt=prompt,
            client=sanitize_client_name(client),
            issue=issue,
            task=task,
            system=system,
            now=now,
            ttl_seconds=policy.ttl_seconds,
        )
    except Refusal as exc:
        return BrokerDecision(False, "refused", exc.code, "request-invalid")
    except Exception:  # noqa: BLE001
        return BrokerDecision(False, "unavailable", "request-error", "request-error")
    try:
        decision = transport_fn(body, policy)
    except Exception:  # noqa: BLE001
        return BrokerDecision(
            False, "unavailable", "transport-error", "transport-error"
        )
    if not isinstance(decision, BrokerDecision):
        return BrokerDecision(False, "unavailable", "bad-reply", "bad-decision-type")
    if decision.approved and (decision.status != "approved" or decision.code != "ok"):
        return BrokerDecision(
            False, "unavailable", "bad-reply", "inconsistent-decision"
        )
    return decision


def env_broker_overrides(env: Mapping[str, str]) -> dict[str, Any]:
    """Read optional SHIT_APPROVAL_BROKER_* settings from environment without raising."""
    out: dict[str, Any] = {}
    sock = env.get("SHIT_APPROVAL_BROKER_SOCKET", "").strip()
    if sock:
        out["socket_path"] = sock
    peer_user = env.get("SHIT_APPROVAL_BROKER_PEER_USER", "").strip()
    if peer_user:
        out["expected_peer_user"] = peer_user
    return out


__all__ = [
    "DEFAULT_OUTPUT_MAX_TOKENS",
    "DEFAULT_PEER_USER",
    "DEFAULT_SOCKET",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_TTL_SECONDS",
    "FLOOR_ORDER",
    "MAX_EXPIRY_SECONDS",
    "MAX_FRAME_BYTES",
    "MAX_POLICY_BYTES",
    "MAX_REPLY_BYTES",
    "MAX_REQUEST_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "PARTIAL_GATE_NOTICE",
    "READ_DEADLINE_SECONDS",
    "SCHEMA_VERSION",
    "VALID_FLOORS",
    "VALID_STATUSES",
    "BrokerDecision",
    "BrokerPolicy",
    "FrameError",
    "Refusal",
    "StreamSocket",
    "build_request",
    "display_lines",
    "encode_canonical",
    "env_broker_overrides",
    "evaluate_broker_gate",
    "frame_request",
    "load_policy",
    "parse_policy_bytes",
    "parse_reply",
    "parse_request",
    "read_frame",
    "sanitize_client_name",
    "send_request_on_socket",
    "socket_available",
    "validate_floor_transition",
    "validate_schema",
    "verify_socket_path",
]
