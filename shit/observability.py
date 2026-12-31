# SPDX-License-Identifier: Apache-2.0
"""Local-first observability: safe JSONL ledger ingestion, hierarchical trace trees, windowed hooks summaries,
deterministic anomaly detection, friction-to-rule attribution, and uniform `--json` formatting (issue #439).

Tier-0 baseline runs 100% offline with zero GPU or network assumptions. All grouping, counting, threshold
evaluation, and tree stitching are performed strictly in code.
"""

from __future__ import annotations

import datetime as dt
import errno
import json
import math
import os
import re
import stat
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .errors import CONFINEMENT, INPUT_LIMIT, REJECTED, USAGE, ShitError
from .trust import unsafe_write

SCHEMA_VERSION = 1

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_ROWS_PER_LEDGER = 50_000
MAX_CONTEXTROT_FILES = 500
MAX_CONTEXTROT_SCAN_ENTRIES = 2000
MAX_CONTEXTROT_BYTES = 4096
MAX_WINDOW_DAYS = 3660
MAX_TRACE_LIMIT = 5000
DEFAULT_TRACE_LIMIT = 200
MAX_TRACE_DEPTH = 64

AVAILABILITY_STATES = (
    "disabled",
    "unconfigured",
    "ready",
    "busy",
    "unavailable",
    "unknown",
)
AvailabilityState = Literal[
    "disabled", "unconfigured", "ready", "busy", "unavailable", "unknown"
]

ON_UNAVAILABLE_POLICIES = ("degrade_to_deterministic", "fail")
OnUnavailablePolicy = Literal["degrade_to_deterministic", "fail"]

DEFAULT_LEDGER_PATHS: Mapping[str, str] = {
    "hooks": "hooks/log.jsonl",
    "worker-runs": "worker-runs.jsonl",
    "codex-runs": "codex-runs.jsonl",
    "agy-runs": "agy-runs.jsonl",
    "claude-runs": "claude-runs.jsonl",
    "outcomes": "outcomes.jsonl",
    "egress": "egress-audit.jsonl",
    "contextrot": "hooks/contextrot",
}

_DURATION_RE = re.compile(r"^([1-9][0-9]{0,4})([mhdw])$")
_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_CARD_URL_RE = re.compile(
    r"^https://[^/\s]+/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)/(?:issues|pull)/([0-9]{1,9})$"
)
_ISSUE_REF_RE = re.compile(
    r"^([A-Za-z0-9-]+/[A-Za-z0-9._-]+#[0-9]{1,9}|[A-Z][A-Z0-9]{1,15}-[0-9]{1,9})$"
)
_SHORT_ISSUE_RE = re.compile(r"^#([0-9]{1,9})$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,127}$")
_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[^\[\]]?"
)

_UNIT_SECONDS: Mapping[str, int] = {"m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}

_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH


class ObservabilityError(ShitError):
    """Invalid input, untrusted ledger storage, or exceeded resource bound."""

    def __init__(self, message: str, code: int = USAGE) -> None:
        super().__init__(code, message)


class UnsafeLedgerError(ObservabilityError):
    """A ledger path or ancestor is a symlink, special file, or untrusted by ownership or permissions."""

    def __init__(self, message: str) -> None:
        super().__init__(message, CONFINEMENT)


class OversizedLedgerError(ObservabilityError):
    """A ledger file exceeds the configured byte cap."""

    def __init__(self, message: str) -> None:
        super().__init__(message, INPUT_LIMIT)


@dataclass(frozen=True)
class LedgerReadResult:
    source: str
    status: Literal["ok", "missing"]
    rows: tuple[dict[str, Any], ...] = ()
    malformed_lines: int = 0
    truncated: bool = False


@dataclass(frozen=True)
class LedgerBundle:
    state_dir: Path
    hooks: LedgerReadResult
    worker_runs: LedgerReadResult
    codex_runs: LedgerReadResult
    agy_runs: LedgerReadResult
    claude_runs: LedgerReadResult
    outcomes: LedgerReadResult
    egress: LedgerReadResult
    contextrot: LedgerReadResult

    def all_ledgers(self) -> tuple[LedgerReadResult, ...]:
        return (
            self.hooks,
            self.worker_runs,
            self.codex_runs,
            self.agy_runs,
            self.claude_runs,
            self.outcomes,
            self.egress,
            self.contextrot,
        )

    def worker_ledgers(self) -> tuple[tuple[LedgerReadResult, str], ...]:
        return (
            (self.worker_runs, "worker"),
            (self.codex_runs, "codex"),
            (self.agy_runs, "antigravity"),
            (self.claude_runs, "claude"),
        )

    def summary_by_source(self) -> dict[str, dict[str, Any]]:
        return {
            res.source: {
                "status": res.status,
                "rows": len(res.rows),
                "malformed_lines": res.malformed_lines,
                "truncated": res.truncated,
            }
            for res in self.all_ledgers()
        }


# -- Safe string and strict JSON helpers ---------------------------------------------------------


def clean_str(value: Any, max_len: int = 256) -> str:
    """Return a single-line safe string stripped of ANSI escapes, controls, surrogates, and bidi overrides."""
    if not isinstance(value, str):
        return ""
    text = _ANSI_RE.sub("", value)
    text = _SURROGATE_RE.sub("", text)
    text = _CTRL_RE.sub(" ", text).strip()
    if len(text) > max_len:
        return text[:max_len]
    return text


def clean_line(value: Any, max_len: int = 512) -> str:
    """Sanitize a text cell for terminal output, neutralizing controls, bidi, and `::` commands."""
    text = clean_str(str(value), max_len=max_len)
    return text.replace("::", ": :")


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds limit")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON brackets")


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = val
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _reject_surrogates(obj: Any) -> None:
    """Iteratively reject lone surrogate code points in any parsed JSON key or string value."""
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _SURROGATE_RE.search(current):
                raise ValueError("JSON contains lone surrogate code point")
        elif isinstance(current, dict):
            for key, val in current.items():
                if isinstance(key, str) and _SURROGATE_RE.search(key):
                    raise ValueError("JSON contains lone surrogate code point")
                stack.append(val)
        elif isinstance(current, list):
            stack.extend(current)


def parse_bounded_json(
    raw: bytes | str,
    max_bytes: int,
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Strictly parse bounded UTF-8 JSON: size cap, depth cap, no duplicate keys, no surrogates, no NaN/Inf."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("JSON input exceeds byte limit")
        text = raw.decode("utf-8")
    elif isinstance(raw, str):
        if len(raw.encode("utf-8", "surrogatepass")) > max_bytes:
            raise ValueError("JSON input exceeds byte limit")
        text = raw
    else:
        raise TypeError("JSON input must be bytes or str")
    if _SURROGATE_RE.search(text):
        raise ValueError("JSON contains lone surrogate code point")
    _check_json_depth(text, max_depth=max_depth)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_nonfinite,
        )
    except RecursionError:
        raise ValueError("JSON nesting depth exceeds limit") from None
    _reject_surrogates(parsed)
    return parsed


class JsonItemLimitError(ValueError):
    """A JSON array or JSONL stream holds more records than the caller allows."""


_JSON_WS = " \t\n\r"


def parse_bounded_json_array(
    raw: bytes | str,
    max_bytes: int,
    *,
    max_items: int,
    max_depth: int = MAX_JSON_DEPTH,
) -> list[Any]:
    """Strictly parse a top-level JSON array, rejecting it as soon as it exceeds `max_items` elements.

    Applies the same size, depth, duplicate-key, surrogate and non-finite checks as
    `parse_bounded_json`, but decodes element by element so an oversized array is refused
    before the whole thing is materialized. Raises `JsonItemLimitError` (a `ValueError`) when
    the element cap is exceeded.
    """
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("JSON input exceeds byte limit")
        text = raw.decode("utf-8")
    elif isinstance(raw, str):
        if len(raw.encode("utf-8", "surrogatepass")) > max_bytes:
            raise ValueError("JSON input exceeds byte limit")
        text = raw
    else:
        raise TypeError("JSON input must be bytes or str")
    if _SURROGATE_RE.search(text):
        raise ValueError("JSON contains lone surrogate code point")
    _check_json_depth(text, max_depth=max_depth)
    decoder = json.JSONDecoder(
        object_pairs_hook=_unique_object_pairs, parse_constant=_reject_nonfinite
    )
    size = len(text)
    pos = 0
    while pos < size and text[pos] in _JSON_WS:
        pos += 1
    if pos >= size or text[pos] != "[":
        raise ValueError("JSON input must be a top-level array")
    pos += 1
    items: list[Any] = []
    try:
        while True:
            while pos < size and text[pos] in _JSON_WS:
                pos += 1
            if pos >= size:
                raise ValueError("unterminated JSON array")
            if text[pos] == "]" and not items:
                pos += 1
                break
            if len(items) >= max_items:
                raise JsonItemLimitError(f"JSON array exceeds item limit ({max_items})")
            item, pos = decoder.raw_decode(text, pos)
            items.append(item)
            while pos < size and text[pos] in _JSON_WS:
                pos += 1
            if pos >= size:
                raise ValueError("unterminated JSON array")
            if text[pos] == ",":
                pos += 1
                continue
            if text[pos] == "]":
                pos += 1
                break
            raise ValueError("malformed JSON array")
    except RecursionError:
        raise ValueError("JSON nesting depth exceeds limit") from None
    while pos < size and text[pos] in _JSON_WS:
        pos += 1
    if pos != size:
        raise ValueError("unexpected data after JSON array")
    _reject_surrogates(items)
    return items


# -- Uniform --json contract ---------------------------------------------------------------------


def format_json_payload(
    command: str,
    data: Mapping[str, Any],
    *,
    now: dt.datetime | None = None,
    ok: bool = True,
) -> str:
    """Serialize a uniform `--json` envelope as one ASCII line with `::` escaped as `:\\u003a`."""
    stamp = (
        (now or dt.datetime.now(dt.UTC))
        .astimezone(dt.UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    envelope: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "command": command,
        "generated_at": stamp,
        "ok": bool(ok),
    }
    for key, val in data.items():
        if key not in envelope:
            envelope[key] = val
    rendered = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return rendered.replace("::", r":\u003a")


# -- Safe local ledger reads (O_NOFOLLOW + O_NONBLOCK + fstat) -----------------------------------


def check_ancestor_dir(dir_fd: int) -> None:
    """Verify an open directory descriptor is owned by user/root and safe from other writers."""
    info = os.fstat(dir_fd)
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeLedgerError("ledger ancestor is not a directory")
    uid = os.geteuid()
    if info.st_uid not in (0, uid):
        raise UnsafeLedgerError(
            "ledger ancestor directory is not owned by this user or root"
        )
    sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
    if unsafe_write(info) and not sticky_root:
        raise UnsafeLedgerError(
            "ledger ancestor directory is writable by group or others"
        )


def _open_dir_chain(target_dir: Path, *, allow_missing: bool) -> int | None:
    """Walk every directory component of `target_dir` with O_NOFOLLOW; return an open fd or None."""
    if not target_dir.is_absolute() or ".." in target_dir.parts:
        raise UnsafeLedgerError("ledger path must be absolute without parent traversal")
    parts = target_dir.parts
    if not parts:
        raise UnsafeLedgerError("empty ledger path")
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        check_ancestor_dir(dir_fd)
        for part in parts[1:]:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                if allow_missing:
                    return None
                raise ObservabilityError(
                    "ledger directory not found", code=REJECTED
                ) from None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafeLedgerError(
                        "ledger directory path contains a symlink or non-directory"
                    ) from None
                raise UnsafeLedgerError("cannot open ledger directory safely") from None
            os.close(dir_fd)
            dir_fd = nxt
            check_ancestor_dir(dir_fd)
        result = dir_fd
        dir_fd = None
        return result
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def open_safe_regular(
    file_path: Path,
    *,
    max_bytes: int,
    allow_missing: bool = False,
) -> bytes | None:
    """Read a regular, single-link, owner-only, non-symlink file via O_NOFOLLOW traversal."""
    if not file_path.is_absolute() or ".." in file_path.parts or not file_path.name:
        raise UnsafeLedgerError("file path must be absolute without parent traversal")
    if max_bytes <= 0:
        raise ObservabilityError("byte cap must be positive")
    parent_fd = _open_dir_chain(file_path.parent, allow_missing=allow_missing)
    if parent_fd is None:
        return None
    file_fd: int | None = None
    try:
        try:
            file_fd = os.open(file_path.name, _FILE_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            if allow_missing:
                return None
            raise ObservabilityError("file not found", code=9) from None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENXIO):
                raise UnsafeLedgerError(
                    "refusing symlink or non-regular file"
                ) from None
            raise UnsafeLedgerError("cannot open file safely") from None
    finally:
        os.close(parent_fd)

    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeLedgerError(
                "refusing non-regular file (FIFO, device, socket, or directory)"
            )
        if info.st_nlink != 1:
            raise UnsafeLedgerError("refusing hard-linked file")
        if info.st_uid != os.geteuid():
            raise UnsafeLedgerError("refusing file not owned by this user")
        if info.st_mode & _GROUP_OR_OTHER_WRITE:
            raise UnsafeLedgerError("refusing group- or world-writable file")
        if info.st_size > max_bytes:
            raise OversizedLedgerError(f"file exceeds size cap ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(65_536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise OversizedLedgerError(f"file exceeds size cap ({max_bytes} bytes)")
        return b"".join(chunks)
    except OSError:
        raise UnsafeLedgerError("failed while reading file safely") from None
    finally:
        os.close(file_fd)


def safe_read_jsonl(
    file_path: Path,
    source: str,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_rows: int = MAX_ROWS_PER_LEDGER,
) -> LedgerReadResult:
    """Safely read a local JSONL ledger, failing closed on symlinks, FIFOs, untrusted modes, or oversize files."""
    raw = open_safe_regular(file_path, max_bytes=max_file_bytes, allow_missing=True)
    if raw is None:
        return LedgerReadResult(source=source, status="missing")
    rows: list[dict[str, Any]] = []
    malformed = 0
    truncated = False
    for line_no, raw_line in enumerate(raw.splitlines(), 1):
        if not raw_line.strip():
            continue
        if len(raw_line) > max_line_bytes:
            malformed += 1
            continue
        try:
            parsed = parse_bounded_json(raw_line, max_line_bytes)
        except (ValueError, UnicodeError):
            malformed += 1
            continue
        if not isinstance(parsed, dict):
            malformed += 1
            continue
        if len(rows) >= max_rows:
            truncated = True
            break
        entry = dict(parsed)
        entry["_line_no"] = line_no
        rows.append(entry)
    return LedgerReadResult(
        source=source,
        status="ok",
        rows=tuple(rows),
        malformed_lines=malformed,
        truncated=truncated,
    )


def safe_read_contextrot(
    directory: Path,
    *,
    max_files: int = MAX_CONTEXTROT_FILES,
    max_scan_entries: int = MAX_CONTEXTROT_SCAN_ENTRIES,
) -> LedgerReadResult:
    """Safely read bounded contextrot JSON session files under `directory` using streaming `os.scandir`."""
    dfd = _open_dir_chain(directory, allow_missing=True)
    if dfd is None:
        return LedgerReadResult(source="contextrot", status="missing")
    rows: list[dict[str, Any]] = []
    malformed = 0
    truncated = False
    try:
        names: list[str] = []
        scanned = 0
        with os.scandir(dfd) as entries:
            for entry in entries:
                scanned += 1
                if scanned > max_scan_entries:
                    truncated = True
                    break
                name = entry.name
                if not name.endswith(".json") or "/" in name or name in (".", ".."):
                    continue
                if len(names) >= max_files:
                    truncated = True
                    break
                names.append(name)
        names.sort()
        for name in names:
            try:
                fd = os.open(name, _FILE_FLAGS, dir_fd=dfd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENXIO):
                    raise UnsafeLedgerError(
                        "refusing symlink or non-regular file in contextrot"
                    ) from None
                raise UnsafeLedgerError(
                    "cannot open contextrot state file safely"
                ) from None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise UnsafeLedgerError(
                        "refusing non-regular or hard-linked file in contextrot"
                    )
                if info.st_uid != os.geteuid() or info.st_mode & _GROUP_OR_OTHER_WRITE:
                    raise UnsafeLedgerError("refusing untrusted contextrot state file")
                if info.st_size > MAX_CONTEXTROT_BYTES:
                    raise OversizedLedgerError("contextrot state file exceeds size cap")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, min(4096, MAX_CONTEXTROT_BYTES + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > MAX_CONTEXTROT_BYTES:
                        raise OversizedLedgerError(
                            "contextrot state file exceeds size cap"
                        )
                raw = b"".join(chunks)
            finally:
                os.close(fd)
            try:
                parsed = parse_bounded_json(raw, MAX_CONTEXTROT_BYTES)
            except (ValueError, UnicodeError):
                malformed += 1
                continue
            if not isinstance(parsed, dict):
                malformed += 1
                continue
            rows.append(parsed)
    finally:
        os.close(dfd)
    return LedgerReadResult(
        source="contextrot",
        status="ok",
        rows=tuple(rows),
        malformed_lines=malformed,
        truncated=truncated,
    )


def default_state_dir(env: Mapping[str, str]) -> Path:
    """Resolve `$SHIT_STATE_DIR`, `$XDG_STATE_HOME/shit`, or `$HOME/.local/state/shit`."""
    explicit = env.get("SHIT_STATE_DIR", "").strip()
    if explicit:
        candidate = Path(explicit)
        if not candidate.is_absolute() or ".." in candidate.parts:
            raise UnsafeLedgerError(
                "SHIT_STATE_DIR must be an absolute path without parent traversal"
            )
        return candidate
    xdg = env.get("XDG_STATE_HOME", "").strip()
    if xdg:
        candidate = Path(xdg)
        if not candidate.is_absolute() or ".." in candidate.parts:
            raise UnsafeLedgerError(
                "XDG_STATE_HOME must be an absolute path without parent traversal"
            )
        return candidate / "shit"
    home = env.get("HOME", "").strip()
    if not home:
        raise ObservabilityError("HOME is not set; pass --state-dir")
    home_path = Path(home)
    if not home_path.is_absolute() or ".." in home_path.parts:
        raise UnsafeLedgerError(
            "HOME must be an absolute path without parent traversal"
        )
    return home_path / ".local" / "state" / "shit"


def resolve_state_dir(env: Mapping[str, str], explicit: str = "") -> Path:
    if explicit:
        raw = Path(explicit)
        if ".." in raw.parts:
            raise UnsafeLedgerError("--state-dir must not contain parent traversal")
        return raw if raw.is_absolute() else Path(os.path.abspath(raw))
    return default_state_dir(env)


def _ledger_rel(state_dir: Path, rel: str) -> Path:
    if not rel or os.path.isabs(rel) or ".." in Path(rel).parts:
        raise UnsafeLedgerError(
            "configured ledger path must stay relative to state_dir"
        )
    return state_dir / rel


def load_ledgers(
    state_dir: Path,
    *,
    ledger_paths: Mapping[str, str] | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_rows: int = MAX_ROWS_PER_LEDGER,
) -> LedgerBundle:
    """Read all local JSONL ledgers under `state_dir` fail-closed."""
    paths = dict(DEFAULT_LEDGER_PATHS)
    if ledger_paths is not None:
        for key, value in ledger_paths.items():
            if key in paths and isinstance(value, str):
                paths[key] = value
    return LedgerBundle(
        state_dir=state_dir,
        hooks=safe_read_jsonl(
            _ledger_rel(state_dir, paths["hooks"]),
            "hooks",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        worker_runs=safe_read_jsonl(
            _ledger_rel(state_dir, paths["worker-runs"]),
            "worker-runs",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        codex_runs=safe_read_jsonl(
            _ledger_rel(state_dir, paths["codex-runs"]),
            "codex-runs",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        agy_runs=safe_read_jsonl(
            _ledger_rel(state_dir, paths["agy-runs"]),
            "agy-runs",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        claude_runs=safe_read_jsonl(
            _ledger_rel(state_dir, paths["claude-runs"]),
            "claude-runs",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        outcomes=safe_read_jsonl(
            _ledger_rel(state_dir, paths["outcomes"]),
            "outcomes",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        egress=safe_read_jsonl(
            _ledger_rel(state_dir, paths["egress"]),
            "egress",
            max_file_bytes=max_file_bytes,
            max_rows=max_rows,
        ),
        contextrot=safe_read_contextrot(_ledger_rel(state_dir, paths["contextrot"])),
    )


# -- Time window & issue normalization -----------------------------------------------------------


def parse_since(raw: str, now: dt.datetime) -> dt.datetime:
    """Parse a relative duration (`30m`, `24h`, `7d`, `2w`) or ISO-8601 date/datetime into UTC."""
    if _CTRL_RE.search(raw):
        raise ObservabilityError(
            "--since must not contain control or line-break characters"
        )
    text = raw.strip()
    if not text or len(text) > 64:
        raise ObservabilityError(
            "--since must be a duration like 24h, 7d, 2w or an ISO-8601 date/timestamp"
        )
    now_utc = now.astimezone(dt.UTC)
    match = _DURATION_RE.fullmatch(text)
    if match:
        amount = int(match.group(1))
        unit = match.group(2)
        seconds = amount * _UNIT_SECONDS[unit]
        if seconds > MAX_WINDOW_DAYS * 86400:
            raise ObservabilityError(
                f"--since window exceeds maximum of {MAX_WINDOW_DAYS} days"
            )
        return now_utc - dt.timedelta(seconds=seconds)
    if _DATE_RE.fullmatch(text):
        try:
            day = dt.date.fromisoformat(text)
        except ValueError:
            raise ObservabilityError("--since is not a valid calendar date") from None
        return dt.datetime(day.year, day.month, day.day, tzinfo=dt.UTC)
    iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = dt.datetime.fromisoformat(iso_text)
    except ValueError:
        raise ObservabilityError(
            "--since must be a duration like 24h, 7d, 2w or an ISO-8601 date/timestamp"
        ) from None
    parsed = (
        parsed.replace(tzinfo=dt.UTC)
        if parsed.tzinfo is None
        else parsed.astimezone(dt.UTC)
    )
    if parsed > now_utc + dt.timedelta(days=1):
        raise ObservabilityError("--since cannot be in the future")
    return parsed


def parse_timestamp(value: Any) -> dt.datetime | None:
    """Parse ISO-8601 date/datetime strings or finite Unix epoch numbers into UTC."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if not 0 <= value <= 253402300799:
            return None
        return dt.datetime.fromtimestamp(float(value), tz=dt.UTC)
    if isinstance(value, float):
        if not math.isfinite(value) or not 0.0 <= value <= 253402300799.0:
            return None
        return dt.datetime.fromtimestamp(value, tz=dt.UTC)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 64:
        return None
    if _DATE_RE.fullmatch(text):
        try:
            day = dt.date.fromisoformat(text)
            return dt.datetime(day.year, day.month, day.day, tzinfo=dt.UTC)
        except ValueError:
            return None
    iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = dt.datetime.fromisoformat(iso_text)
    except ValueError:
        return None
    return (
        parsed.replace(tzinfo=dt.UTC)
        if parsed.tzinfo is None
        else parsed.astimezone(dt.UTC)
    )


def format_ts(stamp: dt.datetime | None) -> str:
    return (
        stamp.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        if stamp is not None
        else ""
    )


def normalize_issue(value: Any) -> str:
    """Normalize `owner/name#N`, HTTPS issue/PR URL, or tracker key `KEY-N`."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text:
        return ""
    url_match = _CARD_URL_RE.fullmatch(text)
    if url_match:
        return f"{url_match.group(1)}#{url_match.group(2)}"
    if _ISSUE_REF_RE.fullmatch(text):
        return text
    return ""


def issue_matches(candidate: str, filter_value: str) -> bool:
    if not filter_value:
        return True
    if not candidate:
        return False
    norm_filter = normalize_issue(filter_value) or filter_value.strip()
    if candidate == norm_filter:
        return True
    short = _SHORT_ISSUE_RE.fullmatch(norm_filter)
    if short:
        return candidate.endswith(f"#{short.group(1)}")
    return False


def safe_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if not -(10**9) <= value <= 10**12:
        return None
    return value


def safe_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if not 0 <= value <= 10**12:
            return None
        return round(float(value), 3)
    if isinstance(value, float):
        if not math.isfinite(value) or not 0.0 <= value <= 1e12:
            return None
        return round(value, 3)
    return None


def safe_rules(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    out: list[str] = []
    for item in value[:64]:
        if isinstance(item, str) and _SAFE_TOKEN_RE.fullmatch(item):
            out.append(item)
    return tuple(out)


# -- Hierarchical trace tree (`shit trace`) ------------------------------------------------------


@dataclass
class TraceNode:
    node_id: str
    kind: str
    source: str
    label: str
    ts: str = ""
    ts_end: str = ""
    session_id: str = ""
    run_id: str = ""
    parent_run_id: str = ""
    issue: str = ""
    client: str = ""
    model: str = ""
    role: str = ""
    status: str = ""
    decision: str = ""
    rules: tuple[str, ...] = ()
    diagnostic: str = ""
    exit_code: int | None = None
    seconds: float | None = None
    tokens: int | None = None
    attempt: int | None = None
    retries: int = 0
    children: list[TraceNode] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Iterative serialization so arbitrarily deep acyclic trees never hit RecursionError."""
        out_map: dict[int, dict[str, Any]] = {}
        stack: list[tuple[TraceNode, bool]] = [(self, False)]
        while stack:
            current, expanded = stack.pop()
            if not expanded:
                stack.append((current, True))
                for child in reversed(current.children):
                    stack.append((child, False))
            else:
                out_map[id(current)] = {
                    "node_id": current.node_id,
                    "kind": current.kind,
                    "source": current.source,
                    "label": current.label,
                    "ts": current.ts,
                    "ts_end": current.ts_end,
                    "session_id": current.session_id,
                    "run_id": current.run_id,
                    "parent_run_id": current.parent_run_id,
                    "issue": current.issue,
                    "client": current.client,
                    "model": current.model,
                    "role": current.role,
                    "status": current.status,
                    "decision": current.decision,
                    "rules": list(current.rules),
                    "diagnostic": current.diagnostic,
                    "exit_code": current.exit_code,
                    "seconds": current.seconds,
                    "tokens": current.tokens,
                    "attempt": current.attempt,
                    "retries": current.retries,
                    "children": [out_map[id(child)] for child in current.children],
                }
        return out_map[id(self)]


def _coalesce_worker_runs(bundle: LedgerBundle) -> list[TraceNode]:
    """Merge `started` and `finished` rows sharing `(source, run_id)` into one deterministic run node."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for ledger, default_client in bundle.worker_ledgers():
        for row in ledger.rows:
            run_id = clean_str(row.get("run") or row.get("run_id"), 64)
            if not run_id:
                run_id = f"{ledger.source}:{row.get('_line_no', 0)}"
            key = (ledger.source, run_id)
            if key not in merged:
                merged[key] = {
                    "source": ledger.source,
                    "run_id": run_id,
                    "parent_run_id": "",
                    "session_id": "",
                    "issue": "",
                    "client": default_client,
                    "model": "",
                    "role": "",
                    "class": "",
                    "status": "",
                    "ts_start": None,
                    "ts_end": None,
                    "exit_code": None,
                    "seconds": None,
                    "tokens": None,
                    "attempt": None,
                }
                order.append(key)
            rec = merged[key]
            ts = parse_timestamp(row.get("ts"))
            status = clean_str(row.get("status"), 32)
            if status == "started":
                if ts is not None and (rec["ts_start"] is None or ts < rec["ts_start"]):
                    rec["ts_start"] = ts
                if not rec["status"]:
                    rec["status"] = "started"
            else:
                is_newest_completion = rec["ts_end"] is None or (
                    ts is not None and ts >= rec["ts_end"]
                )
                if ts is not None:
                    rec["ts_end"] = (
                        ts if rec["ts_end"] is None else max(rec["ts_end"], ts)
                    )
                    if rec["ts_start"] is None or ts < rec["ts_start"]:
                        rec["ts_start"] = ts
                if status and is_newest_completion:
                    rec["status"] = status
                if is_newest_completion:
                    exit_val = safe_int(row.get("exit"))
                    if exit_val is not None:
                        rec["exit_code"] = exit_val
                    sec_val = safe_float(row.get("seconds"))
                    if sec_val is not None:
                        rec["seconds"] = sec_val
                    tok_val = safe_int(row.get("tokens"))
                    if tok_val is not None:
                        rec["tokens"] = tok_val
            for field_name in (
                "parent_run_id",
                "session_id",
                "client",
                "model",
                "role",
                "class",
            ):
                val = clean_str(row.get(field_name), 128)
                if val:
                    rec[field_name] = val
            issue = normalize_issue(row.get("issue")) or normalize_issue(
                row.get("task_id")
            )
            if issue:
                rec["issue"] = issue
            if status == "started":
                exit_val = safe_int(row.get("exit"))
                if exit_val is not None and rec["exit_code"] is None:
                    rec["exit_code"] = exit_val
                sec_val = safe_float(row.get("seconds"))
                if sec_val is not None and rec["seconds"] is None:
                    rec["seconds"] = sec_val
                tok_val = safe_int(row.get("tokens"))
                if tok_val is not None and rec["tokens"] is None:
                    rec["tokens"] = tok_val
            att_val = safe_int(row.get("attempt"))
            if att_val is not None and att_val > 0:
                rec["attempt"] = max(rec["attempt"] or 0, att_val)

    nodes: list[TraceNode] = []
    for key in order:
        rec = merged[key]
        stamp = rec["ts_start"] or rec["ts_end"]
        seconds = rec["seconds"]
        if (
            seconds is None
            and rec["ts_start"] is not None
            and rec["ts_end"] is not None
        ):
            delta = (rec["ts_end"] - rec["ts_start"]).total_seconds()
            if delta >= 0:
                seconds = round(delta, 3)
        attempt = rec["attempt"]
        retries = max(0, attempt - 1) if attempt is not None else 0
        who = rec["client"] or rec["source"]
        what = rec["role"] or rec["class"] or "run"
        model_tag = f"/{rec['model']}" if rec["model"] else ""
        nodes.append(
            TraceNode(
                node_id=f"{rec['source']}:{rec['run_id']}",
                kind="run",
                source=rec["source"],
                label=f"{who} {what}{model_tag} ({rec['run_id']})",
                ts=format_ts(stamp),
                ts_end=format_ts(rec["ts_end"]),
                session_id=rec["session_id"],
                run_id=rec["run_id"],
                parent_run_id=rec["parent_run_id"],
                issue=rec["issue"],
                client=rec["client"],
                model=rec["model"],
                role=rec["role"] or rec["class"],
                status=rec["status"] or "unknown",
                exit_code=rec["exit_code"],
                seconds=seconds,
                tokens=rec["tokens"],
                attempt=attempt,
                retries=retries,
            )
        )
    return nodes


def _guard_nodes(bundle: LedgerBundle) -> list[TraceNode]:
    nodes: list[TraceNode] = []
    for row in bundle.hooks.rows:
        line_no = row.get("_line_no", 0)
        ts = parse_timestamp(row.get("ts"))
        decision = clean_str(row.get("decision"), 32) or "unknown"
        rules = safe_rules(row.get("rules"))
        client = clean_str(row.get("client"), 64)
        model = clean_str(row.get("model"), 64)
        check_ms = safe_int(row.get("check_ms"))
        seconds = (
            round(check_ms / 1000.0, 3)
            if check_ms is not None and check_ms >= 0
            else None
        )
        rules_text = f" [{','.join(rules)}]" if rules else ""
        nodes.append(
            TraceNode(
                node_id=f"hooks:{line_no}",
                kind="guard",
                source="hooks",
                label=f"guard {decision}{rules_text}",
                ts=format_ts(ts),
                session_id=clean_str(row.get("session_id"), 128),
                run_id=clean_str(row.get("run_id") or row.get("run"), 64),
                parent_run_id=clean_str(row.get("parent_run_id"), 64),
                issue=normalize_issue(row.get("issue"))
                or normalize_issue(row.get("brief")),
                client=client,
                model=model,
                status=clean_str(row.get("health"), 32) or "ok",
                decision=decision,
                rules=rules,
                diagnostic=clean_str(row.get("diagnostic"), 64),
                seconds=seconds,
            )
        )
    return nodes


def _outcome_nodes(bundle: LedgerBundle) -> list[TraceNode]:
    nodes: list[TraceNode] = []
    for row in bundle.outcomes.rows:
        line_no = row.get("_line_no", 0)
        ts = parse_timestamp(row.get("date"))
        agent = clean_str(row.get("agent"), 64) or "worker"
        outcome_val = clean_str(row.get("outcome"), 32) or "accepted"
        attempts = safe_int(row.get("attempts"))
        retries = max(0, attempts - 1) if attempts is not None else 0
        nodes.append(
            TraceNode(
                node_id=f"outcomes:{line_no}",
                kind="outcome",
                source="outcomes",
                label=f"outcome {outcome_val} ({agent})",
                ts=format_ts(ts),
                issue=normalize_issue(row.get("card"))
                or normalize_issue(row.get("issue")),
                client=agent,
                model=clean_str(row.get("model"), 128),
                status=outcome_val,
                tokens=safe_int(row.get("tokens")),
                attempt=attempts,
                retries=retries,
            )
        )
    return nodes


def _egress_nodes(bundle: LedgerBundle) -> list[TraceNode]:
    nodes: list[TraceNode] = []
    for row in bundle.egress.rows:
        line_no = row.get("_line_no", 0)
        ts = parse_timestamp(row.get("ts"))
        event = clean_str(row.get("event"), 64) or "egress"
        actor = clean_str(row.get("actor"), 64)
        raw_detail = row.get("detail")
        detail: Mapping[str, Any] = (
            raw_detail if isinstance(raw_detail, Mapping) else {}
        )
        run_id = clean_str(detail.get("run_id"), 64)
        decision = "deny" if "deny" in event else "allow"
        nodes.append(
            TraceNode(
                node_id=f"egress:{line_no}",
                kind="egress",
                source="egress",
                label=f"egress {event} ({actor or 'broker'})",
                ts=format_ts(ts),
                run_id=run_id,
                parent_run_id=run_id,
                status=event,
                decision=decision,
                diagnostic=clean_str(detail.get("reason"), 64),
            )
        )
    return nodes


def _sort_tree(node: TraceNode) -> None:
    """Iterative sort so arbitrarily deep acyclic trees never hit RecursionError."""
    stack: list[TraceNode] = [node]
    while stack:
        current = stack.pop()
        current.children.sort(key=lambda child: (child.ts or "9999", child.node_id))
        stack.extend(current.children)


def _creates_cycle(
    child_key: int, parent_key: int, parent_of: Mapping[int, int]
) -> bool:
    seen: set[int] = {child_key}
    cursor: int | None = parent_key
    while cursor is not None:
        if cursor in seen:
            return True
        seen.add(cursor)
        cursor = parent_of.get(cursor)
    return False


def _cap_forest_depth(
    roots: list[TraceNode], *, max_depth: int = MAX_TRACE_DEPTH
) -> tuple[list[TraceNode], bool]:
    """Split overly deep subtrees into sibling roots so JSON encode/decode never hits RecursionError.

    Zero nodes are dropped: any child beyond `max_depth` is detached from its parent's `children`
    list (preserving its `parent_run_id` metadata) and promoted to a sibling root that is likewise
    depth-capped.
    """
    capped_roots: list[TraceNode] = list(roots)
    depth_capped = False
    idx = 0
    while idx < len(capped_roots):
        top = capped_roots[idx]
        idx += 1
        stack: list[tuple[TraceNode, int]] = [(top, 0)]
        while stack:
            current, depth = stack.pop()
            if not current.children:
                continue
            if depth >= max_depth:
                depth_capped = True
                capped_roots.extend(current.children)
                current.children = []
            else:
                for child in reversed(current.children):
                    stack.append((child, depth + 1))
    return capped_roots, depth_capped


def _node_latest_ts(node: TraceNode) -> dt.datetime | None:
    """Return the latest valid timestamp on `node` across `ts` and `ts_end`."""
    start_dt = parse_timestamp(node.ts)
    end_dt = parse_timestamp(node.ts_end)
    if start_dt is not None and end_dt is not None:
        return max(start_dt, end_dt)
    return end_dt or start_dt


def build_trace(
    bundle: LedgerBundle,
    *,
    now: dt.datetime,
    since: str = "",
    issue: str = "",
    session: str = "",
    limit: int = DEFAULT_TRACE_LIMIT,
) -> dict[str, Any]:
    """Stitch local JSONL ledgers into a deterministic hierarchical trace tree."""
    if not 1 <= limit <= MAX_TRACE_LIMIT:
        raise ObservabilityError(f"--limit must be between 1 and {MAX_TRACE_LIMIT}")
    since_dt = parse_since(since, now) if since else None
    clean_issue = issue.strip()
    clean_session = session.strip()
    if clean_session and not _SAFE_TOKEN_RE.fullmatch(clean_session):
        raise ObservabilityError("--session contains invalid characters")

    all_nodes: list[TraceNode] = [
        *_coalesce_worker_runs(bundle),
        *_guard_nodes(bundle),
        *_outcome_nodes(bundle),
        *_egress_nodes(bundle),
    ]

    windowed: list[TraceNode] = []
    for node in all_nodes:
        node_dt = _node_latest_ts(node)
        if since_dt is not None and (node_dt is None or node_dt < since_dt):
            continue
        windowed.append(node)

    windowed.sort(key=lambda item: (item.ts or "9999", item.node_id))
    runs_all_by_source: dict[tuple[str, str], TraceNode] = {}
    runs_all_unique: dict[str, TraceNode] = {}
    ambiguous_all_run_ids: set[str] = set()
    for node in windowed:
        if node.kind == "run" and node.run_id:
            src_key = (node.source, node.run_id)
            if src_key not in runs_all_by_source:
                runs_all_by_source[src_key] = node
            if node.run_id in ambiguous_all_run_ids:
                continue
            if node.run_id in runs_all_unique:
                del runs_all_unique[node.run_id]
                ambiguous_all_run_ids.add(node.run_id)
            else:
                runs_all_unique[node.run_id] = node

    anchor_cache: dict[int, tuple[str, str]] = {}

    def _resolve_parent_all(
        source: str, run_id: str, *, prefer_source: bool
    ) -> TraceNode | None:
        if not run_id:
            return None
        if prefer_source:
            same_src = runs_all_by_source.get((source, run_id))
            if same_src is not None:
                return same_src
        if run_id in ambiguous_all_run_ids:
            return None
        return runs_all_unique.get(run_id)

    def _effective_anchor(node: TraceNode) -> tuple[str, str]:
        if id(node) in anchor_cache:
            return anchor_cache[id(node)]
        eff_issue = node.issue
        eff_session = node.session_id
        seen_ids: set[int] = {id(node)}
        if node.kind == "run":
            parent = _resolve_parent_all(
                node.source, node.parent_run_id, prefer_source=True
            )
        else:
            parent = _resolve_parent_all(
                node.source,
                node.run_id or node.parent_run_id,
                prefer_source=False,
            )
        hit_cycle = False
        while parent is not None and (not eff_issue or not eff_session):
            if id(parent) in anchor_cache:
                cached_issue, cached_session = anchor_cache[id(parent)]
                if not eff_issue and cached_issue:
                    eff_issue = cached_issue
                if not eff_session and cached_session:
                    eff_session = cached_session
                break
            if id(parent) in seen_ids:
                hit_cycle = True
                break
            seen_ids.add(id(parent))
            if not eff_issue and parent.issue:
                eff_issue = parent.issue
            if not eff_session and parent.session_id:
                eff_session = parent.session_id
            parent = _resolve_parent_all(
                parent.source, parent.parent_run_id, prefer_source=True
            )
        result = (eff_issue, eff_session)
        if node.kind == "run" and not hit_cycle:
            anchor_cache[id(node)] = result
        return result

    filtered: list[TraceNode] = []
    effective_anchors: dict[int, tuple[str, str]] = {}
    for node in windowed:
        eff_issue, eff_session = _effective_anchor(node)
        if clean_issue and not issue_matches(eff_issue, clean_issue):
            continue
        if clean_session and eff_session != clean_session:
            continue
        effective_anchors[id(node)] = (eff_issue, eff_session)
        filtered.append(node)

    truncated = len(filtered) > limit
    if truncated:
        filtered = filtered[-limit:]

    runs_by_source: dict[tuple[str, str], TraceNode] = {}
    runs_by_id_unique: dict[str, TraceNode] = {}
    ambiguous_filtered_run_ids: set[str] = set()
    for node in filtered:
        if node.kind == "run" and node.run_id:
            src_key = (node.source, node.run_id)
            if src_key not in runs_by_source:
                runs_by_source[src_key] = node
            if node.run_id in ambiguous_filtered_run_ids:
                continue
            if node.run_id in runs_by_id_unique:
                del runs_by_id_unique[node.run_id]
                ambiguous_filtered_run_ids.add(node.run_id)
            else:
                runs_by_id_unique[node.run_id] = node

    def _resolve_parent_filtered(
        source: str, run_id: str, *, prefer_source: bool
    ) -> TraceNode | None:
        if not run_id:
            return None
        if prefer_source:
            same_src = runs_by_source.get((source, run_id))
            if same_src is not None:
                return same_src
        if run_id in ambiguous_filtered_run_ids:
            return None
        return runs_by_id_unique.get(run_id)

    parent_of: dict[int, int] = {}
    unattached: list[TraceNode] = []
    for node in filtered:
        attached = False
        if node.kind == "run" and node.parent_run_id:
            parent = _resolve_parent_filtered(
                node.source, node.parent_run_id, prefer_source=True
            )
            if parent is not None and not _creates_cycle(
                id(node), id(parent), parent_of
            ):
                parent.children.append(node)
                parent_of[id(node)] = id(parent)
                attached = True
        elif node.kind in ("guard", "egress"):
            target_run = node.run_id or node.parent_run_id
            parent = _resolve_parent_filtered(
                node.source, target_run, prefer_source=False
            )
            if parent is not None:
                parent.children.append(node)
                parent_of[id(node)] = id(parent)
                attached = True
        if not attached:
            unattached.append(node)

    unattached, depth_capped = _cap_forest_depth(unattached, max_depth=MAX_TRACE_DEPTH)

    roots: list[TraceNode] = []
    issue_groups: dict[str, list[TraceNode]] = defaultdict(list)
    session_groups: dict[str, list[TraceNode]] = defaultdict(list)
    orphan_nodes: list[TraceNode] = []
    for node in unattached:
        eff_issue, eff_session = effective_anchors.get(
            id(node), (node.issue, node.session_id)
        )
        group_issue = node.issue or eff_issue
        group_session = node.session_id or eff_session
        if group_issue:
            issue_groups[group_issue].append(node)
        elif group_session:
            session_groups[group_session].append(node)
        else:
            orphan_nodes.append(node)

    for issue_key in sorted(issue_groups):
        members = issue_groups[issue_key]
        earliest = min((m.ts for m in members if m.ts), default="")
        group_node = TraceNode(
            node_id=f"issue:{issue_key}",
            kind="issue",
            source="trace",
            label=f"issue {issue_key}",
            ts=earliest,
            issue=issue_key,
            children=members,
        )
        _sort_tree(group_node)
        roots.append(group_node)

    for sess_key in sorted(session_groups):
        members = session_groups[sess_key]
        earliest = min((m.ts for m in members if m.ts), default="")
        group_node = TraceNode(
            node_id=f"session:{sess_key}",
            kind="session",
            source="trace",
            label=f"session {sess_key}",
            ts=earliest,
            session_id=sess_key,
            children=members,
        )
        _sort_tree(group_node)
        roots.append(group_node)

    for node in orphan_nodes:
        _sort_tree(node)
        roots.append(node)

    roots.sort(key=lambda r: (r.ts or "9999", r.node_id))

    rules_counter: Counter[str] = Counter()
    total_seconds = 0.0
    total_tokens = 0
    guard_denies = 0
    guard_warns = 0
    retries = 0
    total_runs = 0
    for node in filtered:
        if node.kind == "run":
            total_runs += 1
        if node.kind == "guard":
            if node.decision == "deny":
                guard_denies += 1
            elif node.decision == "warn":
                guard_warns += 1
        rules_counter.update(node.rules)
        if node.seconds is not None:
            total_seconds += node.seconds
        if node.tokens is not None:
            total_tokens += node.tokens
        retries += node.retries

    return {
        "filters": {
            "since": format_ts(since_dt) if since_dt else "",
            "issue": clean_issue,
            "session": clean_session,
            "limit": limit,
        },
        "summary": {
            "total_events": len(filtered),
            "total_roots": len(roots),
            "total_runs": total_runs,
            "guard_denies": guard_denies,
            "guard_warns": guard_warns,
            "retries": retries,
            "total_seconds": round(total_seconds, 3),
            "total_tokens": total_tokens,
            "rules_flagged": dict(sorted(rules_counter.items())),
            "truncated": truncated,
            "depth_capped": depth_capped,
        },
        "sources": bundle.summary_by_source(),
        "roots": [item.to_dict() for item in roots],
    }


def _render_node_lines(
    node: Mapping[str, Any], prefix: str, is_last: bool, is_root: bool
) -> list[str]:
    """Iterative ASCII tree renderer so arbitrarily deep acyclic trees never hit RecursionError."""
    lines: list[str] = []
    stack: list[tuple[Mapping[str, Any], str, bool, bool]] = [
        (node, prefix, is_last, is_root)
    ]
    while stack:
        current, cur_prefix, cur_last, cur_root = stack.pop()
        connector = "" if cur_root else ("`- " if cur_last else "|- ")
        parts = [clean_line(current["label"])]
        if current.get("ts"):
            parts.append(clean_line(current["ts"]))
        if current.get("status") and current["kind"] == "run":
            parts.append(f"status={clean_line(current['status'])}")
        if current.get("exit_code") is not None:
            parts.append(f"exit={current['exit_code']}")
        if current.get("seconds") is not None:
            parts.append(f"{current['seconds']}s")
        if current.get("tokens") is not None:
            parts.append(f"tokens={current['tokens']}")
        if current.get("retries"):
            parts.append(f"retries={current['retries']}")
        lines.append(f"{cur_prefix}{connector}" + " | ".join(parts))
        children = current.get("children", [])
        child_prefix = "" if cur_root else (cur_prefix + ("   " if cur_last else "|  "))
        for idx in range(len(children) - 1, -1, -1):
            stack.append((children[idx], child_prefix, idx == len(children) - 1, False))
    return lines


def render_trace_text(trace_data: Mapping[str, Any]) -> list[str]:
    summary = trace_data["summary"]
    filters = trace_data["filters"]
    header = (
        f"SHIT trace: {summary['total_events']} events across {summary['total_roots']} roots "
        f"(runs={summary['total_runs']}, denies={summary['guard_denies']}, warns={summary['guard_warns']}, "
        f"retries={summary['retries']}, seconds={summary['total_seconds']}, tokens={summary['total_tokens']})"
    )
    lines = [header]
    active_filters = [
        f"{k}={clean_line(v)}" for k, v in filters.items() if v and k != "limit"
    ]
    if active_filters:
        lines.append("  filters: " + ", ".join(active_filters))
    if summary.get("truncated"):
        lines.append(f"  note: output capped at {filters['limit']} most recent events")
    if summary.get("depth_capped"):
        lines.append(
            f"  note: deep chains split into sibling roots at depth {MAX_TRACE_DEPTH}"
        )
    roots = trace_data["roots"]
    if not roots:
        lines.append("  no matching trace events found")
        return lines
    for top in roots:
        lines.extend(_render_node_lines(top, "", True, True))
    return lines


# -- Windowed hooks status (`shit hooks status`) -------------------------------------------------


def summarize_hooks_window(
    state_dir: Path,
    *,
    now: dt.datetime,
    since: str = "",
    client: str = "auto",
    repo: str = "",
    rule: str = "",
    hooks_relpath: str = "hooks/log.jsonl",
) -> dict[str, Any]:
    """Read and filter local hooks JSONL ledger safely for windowed `shit hooks status`."""
    since_dt = parse_since(since, now) if since else None
    clean_client = client.strip() or "auto"
    clean_repo = repo.strip()
    clean_rule = rule.strip()
    if clean_client != "auto" and not _SAFE_TOKEN_RE.fullmatch(clean_client):
        raise ObservabilityError("--client contains invalid characters")
    if clean_repo and not _SAFE_TOKEN_RE.fullmatch(clean_repo):
        raise ObservabilityError("--repo contains invalid characters")
    if clean_rule and not _SAFE_TOKEN_RE.fullmatch(clean_rule):
        raise ObservabilityError("--rule contains invalid characters")

    result = safe_read_jsonl(_ledger_rel(state_dir, hooks_relpath), "hooks")

    matched: list[dict[str, Any]] = []
    for row in result.rows:
        ts = parse_timestamp(row.get("ts"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        row_rules = safe_rules(row.get("rules"))
        if clean_rule and clean_rule not in row_rules:
            continue
        row_repo = clean_str(row.get("repo"), 128)
        if clean_repo and row_repo != clean_repo:
            continue
        row_client = clean_str(row.get("client"), 64)
        if clean_client != "auto" and row_client != clean_client:
            continue
        matched.append(row)

    decisions: Counter[str] = Counter()
    models: Counter[str] = Counter()
    rules_cnt: Counter[str] = Counter()
    clients_cnt: Counter[str] = Counter()
    repos_cnt: Counter[str] = Counter()
    local_steps = 0
    marked_na = 0
    service_denials = 0
    parse_failures = 0
    oversize_events = 0
    shell_unfinished = 0
    shell_longest: int | None = None
    degraded_rows = 0
    pace_overrides = 0
    pace_route_errors = 0
    timestamps: list[str] = []

    for row in matched:
        decisions[clean_str(row.get("decision"), 32) or "unknown"] += 1
        models[clean_str(row.get("model"), 64) or "none"] += 1
        for rname in safe_rules(row.get("rules")):
            rules_cnt[rname] += 1
        c_val = clean_str(row.get("client"), 64)
        if c_val:
            clients_cnt[c_val] += 1
        r_val = clean_str(row.get("repo"), 128)
        if r_val:
            repos_cnt[r_val] += 1
        if row.get("local_step") is True:
            local_steps += 1
        if row.get("na") is True:
            marked_na += 1
        diag = clean_str(row.get("diagnostic"), 64)
        if diag == "service-deny":
            service_denials += 1
        if diag in ("input", "input-parse", "input-args"):
            parse_failures += 1
        if diag == "input-oversize":
            oversize_events += 1
        if diag == "input-shell":
            shell_unfinished += 1
            ms = safe_int(row.get("check_ms"))
            if ms is not None and (shell_longest is None or ms > shell_longest):
                shell_longest = ms
        if diag == "pace_route_error":
            pace_route_errors += 1
        if row.get("override") is True:
            pace_overrides += 1
        if row.get("health") == "degraded" or row.get("decision") == "error":
            degraded_rows += 1
        ts_str = format_ts(parse_timestamp(row.get("ts")))
        if ts_str:
            timestamps.append(ts_str)

    last_mode = clean_str(matched[-1].get("mode"), 16) if matched else "unknown"
    last_health = clean_str(matched[-1].get("health"), 32) if matched else "unknown"
    if result.malformed_lines > 0 or result.truncated or degraded_rows > 0:
        effective_health = "degraded"
    else:
        effective_health = last_health or "unknown"

    return {
        "mode": last_mode or "unknown",
        "health": effective_health,
        "filters": {
            "since": format_ts(since_dt) if since_dt else "",
            "client": clean_client,
            "repo": clean_repo,
            "rule": clean_rule,
        },
        "total_retained": len(result.rows),
        "matched": len(matched),
        "malformed_lines": result.malformed_lines,
        "truncated": result.truncated,
        "first_ts": min(timestamps) if timestamps else "",
        "last_ts": max(timestamps) if timestamps else "",
        "decisions": dict(decisions.most_common()),
        "models": dict(models.most_common()),
        "rules": dict(sorted(rules_cnt.items())),
        "clients": dict(sorted(clients_cnt.items())),
        "repos": dict(sorted(repos_cnt.items())),
        "local_steps": local_steps,
        "marked_na": marked_na,
        "service_denials": service_denials,
        "parse_failures": parse_failures,
        "oversize_events": oversize_events,
        "shell_unfinished": shell_unfinished,
        "shell_longest_ms": shell_longest,
        "degraded_rows": degraded_rows,
        "pace_overrides": pace_overrides,
        "pace_route_errors": pace_route_errors,
    }


def render_hooks_window_lines(summary: Mapping[str, Any]) -> list[str]:
    filters = summary["filters"]
    active = [
        f"{k}={clean_line(v)}"
        for k, v in filters.items()
        if v and not (k == "client" and v == "auto")
    ]
    scope = ", ".join(active) if active else "all retained history"
    lines = [
        f"Guard status (mode: {clean_line(summary['mode'])})",
        f"  health: {clean_line(summary['health'])}; window: {scope} ({summary['matched']} of {summary['total_retained']} rows)",
    ]
    if summary["malformed_lines"]:
        lines.append(f"  malformed lines skipped: {summary['malformed_lines']}")
    if summary.get("truncated"):
        lines.append("  note: hooks ledger truncated at safety cap")
    if not summary["matched"]:
        lines.append("  no matching dispatches in window")
        return lines
    decisions_str = ", ".join(
        f"{clean_line(k)} {v}" for k, v in summary["decisions"].items()
    )
    span = f"{summary['first_ts'][:10]}..{summary['last_ts'][:10]}"
    lines.append(f"  {summary['matched']} dispatches ({span}): {decisions_str}")
    models_str = ", ".join(f"{clean_line(k)} {v}" for k, v in summary["models"].items())
    lines.append(f"  models: {models_str}")
    if summary["rules"]:
        rules_str = ", ".join(
            f"{clean_line(k)} {v}" for k, v in summary["rules"].items()
        )
        lines.append(f"  rules: {rules_str}")
    if summary["clients"]:
        clients_str = ", ".join(
            f"{clean_line(k)} {v}" for k, v in summary["clients"].items()
        )
        lines.append(f"  clients: {clients_str}")
    if summary["repos"]:
        repos_str = ", ".join(
            f"{clean_line(k)} {v}" for k, v in summary["repos"].items()
        )
        lines.append(f"  repos: {repos_str}")
    return lines


# -- Deterministic anomaly digest & friction-to-rule attribution (`shit digest --anomalies`) -----


@dataclass(frozen=True)
class AnomalyThresholds:
    min_client_events: int = 3
    deny_rate_threshold: float = 0.8
    rule_denies_per_day: int = 3
    max_retries: int = 3
    max_pace_overrides_24h: int = 3
    max_rework_rounds: int = 3
    max_context_compactions: int = 3
    max_context_turns: int = 40
    max_oversize_events: int = 2


FRICTION_ATTRIBUTIONS: Mapping[str, Mapping[str, str]] = {
    "client_lockout": {
        "rule": "guard-client-lockout",
        "doc": "docs/hooks.md",
        "surface": "hooks/status",
        "action": "Inspect `shit hooks status --since 24h` for misconfigured client hooks or rules.",
    },
    "rule_deny_spike": {
        "rule": "guard-rule-deny-spike",
        "doc": "docs/hooks.md",
        "surface": "hooks/status",
        "action": "Inspect recurring rule denials with `shit hooks status --since 24h --rule RULE`.",
    },
    "repeated_loop_retries": {
        "rule": "bounded-retry-loop",
        "doc": "docs/review-gate.md",
        "surface": "runners",
        "action": "Stop repeating failing runs; inspect worker stderr and narrow the failure.",
    },
    "rework_round_spike": {
        "rule": "review-round-cap",
        "doc": "docs/review-gate.md",
        "surface": "outcomes",
        "action": "Run implementer self-check before first review to keep rounds within cap.",
    },
    "context_bloat_spike": {
        "rule": "context-rot-handoff",
        "doc": "docs/context-rot.md",
        "surface": "contextrot",
        "action": "Prepare a structured handoff and start a fresh session before context degrades.",
    },
    "pace_override_spike": {
        "rule": "pace-routing",
        "doc": "docs/pace-guard.md",
        "surface": "guard/pace",
        "action": "Rebalance dispatches across configured pools rather than overriding pace routing.",
    },
    "pace-route": {
        "rule": "pace-routing",
        "doc": "docs/pace-guard.md",
        "surface": "guard/pace",
        "action": "Inspect pace-guard inputs and configured pool thresholds.",
    },
    "degraded_guard_health": {
        "rule": "guard-health",
        "doc": "docs/failclosed.md",
        "surface": "hooks/guard",
        "action": "Inspect degraded hook diagnostics via `shit hooks status` and `shit doctor`.",
    },
    "malformed_ledger_lines": {
        "rule": "ledger-integrity",
        "doc": "docs/observability.md",
        "surface": "observability/ledgers",
        "action": "Inspect corrupted or torn JSONL rows in local state ledgers before trusting counts.",
    },
    "truncated_ledger": {
        "rule": "ledger-completeness",
        "doc": "docs/observability.md",
        "surface": "observability/ledgers",
        "action": "Rotate or narrow oversized local ledgers so anomaly scans cover the full history.",
    },
}


def attribute_friction(code: str) -> dict[str, str]:
    entry = FRICTION_ATTRIBUTIONS.get(code)
    if entry is not None:
        return {"code": code, **entry}
    return {
        "code": code,
        "rule": code,
        "doc": "docs/observability.md",
        "surface": "observability",
        "action": "Inspect recent ledger entries with `shit trace` or `shit query`.",
    }


ProseProvider = Callable[[Mapping[str, Any]], tuple[AvailabilityState, str | None]]

DEFAULT_ANOMALY_THRESHOLDS = AnomalyThresholds()


def detect_anomalies(
    bundle: LedgerBundle,
    *,
    now: dt.datetime,
    since: str = "7d",
    thresholds: AnomalyThresholds = DEFAULT_ANOMALY_THRESHOLDS,
    want_prose: bool = False,
    on_unavailable: OnUnavailablePolicy = "degrade_to_deterministic",
    prose_provider: ProseProvider | None = None,
) -> dict[str, Any]:
    """Deterministic Tier-0 anomaly detection and friction-to-rule attribution computed 100% in code."""
    if on_unavailable not in ON_UNAVAILABLE_POLICIES:
        raise ObservabilityError(
            f"--on-unavailable must be one of {', '.join(ON_UNAVAILABLE_POLICIES)}"
        )
    since_dt = parse_since(since, now)

    hook_rows: list[dict[str, Any]] = []
    for row in bundle.hooks.rows:
        ts = parse_timestamp(row.get("ts"))
        if ts is not None and ts >= since_dt:
            hook_rows.append(row)

    anomalies: list[dict[str, Any]] = []
    flagged_codes: set[str] = set()

    # 1. Client / model lockout (high or 100% deny rate)
    client_totals: Counter[str] = Counter()
    client_denies: Counter[str] = Counter()
    rule_day_denies: Counter[tuple[str, str]] = Counter()
    pace_override_days: Counter[str] = Counter()
    pace_errors = 0
    degraded_count = 0
    oversize_or_shell = 0

    for row in hook_rows:
        ts = parse_timestamp(row.get("ts"))
        day_key = ts.strftime("%Y-%m-%d") if ts else "unknown"
        group = (
            clean_str(row.get("client"), 64)
            or clean_str(row.get("model"), 64)
            or "unknown"
        )
        decision = clean_str(row.get("decision"), 32)
        client_totals[group] += 1
        if decision == "deny":
            client_denies[group] += 1
            for rname in safe_rules(row.get("rules")):
                rule_day_denies[(rname, day_key)] += 1
        if row.get("override") is True:
            pace_override_days[day_key] += 1
        diag = clean_str(row.get("diagnostic"), 64)
        if diag == "pace_route_error":
            pace_errors += 1
        if diag in ("input-oversize", "input-shell"):
            oversize_or_shell += 1
        if row.get("health") == "degraded" or decision == "error":
            degraded_count += 1

    for group, total in sorted(client_totals.items()):
        denies = client_denies[group]
        if total >= thresholds.min_client_events:
            rate = denies / total
            if rate >= thresholds.deny_rate_threshold:
                severity = "high" if rate >= 1.0 else "medium"
                anomalies.append(
                    {
                        "kind": "client_lockout",
                        "severity": severity,
                        "subject": group,
                        "count": denies,
                        "total": total,
                        "rate": round(rate, 3),
                        "detail": f"{group} denied {denies}/{total} dispatches ({round(rate * 100)}%)",
                    }
                )
                flagged_codes.add("client_lockout")

    # 2. Per-rule daily denial spikes
    for (rule_name, day_key), count in sorted(rule_day_denies.items()):
        if count > thresholds.rule_denies_per_day:
            severity = (
                "high" if count >= 2 * thresholds.rule_denies_per_day else "medium"
            )
            anomalies.append(
                {
                    "kind": "rule_deny_spike",
                    "severity": severity,
                    "subject": rule_name,
                    "day": day_key,
                    "count": count,
                    "threshold": thresholds.rule_denies_per_day,
                    "detail": (
                        f"rule {rule_name} had {count} denials on {day_key} "
                        f"(threshold > {thresholds.rule_denies_per_day}/day)"
                    ),
                }
            )
            flagged_codes.add("rule_deny_spike")

    # 3. Repeated loop retries across worker ledgers
    run_nodes = _coalesce_worker_runs(bundle)
    task_failures: Counter[str] = Counter()
    task_max_attempt: dict[str, int] = {}
    worker_runs_in_window = 0
    for node in run_nodes:
        ts = _node_latest_ts(node)
        if ts is None or ts < since_dt:
            continue
        worker_runs_in_window += 1
        key = node.issue or node.run_id
        if node.attempt is not None:
            task_max_attempt[key] = max(task_max_attempt.get(key, 0), node.attempt)
        if node.exit_code is not None and node.exit_code != 0:
            task_failures[key] += 1

    for subj in sorted(set(task_failures) | set(task_max_attempt)):
        fails = task_failures[subj]
        max_att = task_max_attempt.get(subj, 0)
        if fails >= thresholds.max_retries or max_att >= thresholds.max_retries:
            severity = (
                "high"
                if max(fails, max_att) >= thresholds.max_retries + 2
                else "medium"
            )
            anomalies.append(
                {
                    "kind": "repeated_loop_retries",
                    "severity": severity,
                    "subject": subj,
                    "failed_runs": fails,
                    "max_attempt": max_att,
                    "threshold": thresholds.max_retries,
                    "detail": f"{subj} recorded {fails} failed runs and max attempt {max_att}",
                }
            )
            flagged_codes.add("repeated_loop_retries")

    # 4. Pace override / pace route error spikes
    for day_key, count in sorted(pace_override_days.items()):
        if count > thresholds.max_pace_overrides_24h:
            anomalies.append(
                {
                    "kind": "pace_override_spike",
                    "severity": "medium",
                    "subject": day_key,
                    "count": count,
                    "threshold": thresholds.max_pace_overrides_24h,
                    "detail": (
                        f"{count} pace-route overrides on {day_key} (threshold > {thresholds.max_pace_overrides_24h})"
                    ),
                }
            )
            flagged_codes.add("pace_override_spike")
    if pace_errors > 0:
        anomalies.append(
            {
                "kind": "pace_override_spike",
                "severity": "medium",
                "subject": "pace_route_error",
                "count": pace_errors,
                "detail": f"{pace_errors} pace routing check errors in window",
            }
        )
        flagged_codes.add("pace-route")

    # 5. Rework round spikes in outcomes
    outcomes_in_window = 0
    for row in bundle.outcomes.rows:
        ts = parse_timestamp(row.get("date"))
        if ts is None or ts < since_dt:
            continue
        outcomes_in_window += 1
        rounds = safe_int(row.get("review_rounds")) or 0
        rework = safe_int(row.get("rework_rounds")) or 0
        peak = max(rounds, rework)
        if peak >= thresholds.max_rework_rounds:
            subj = (
                normalize_issue(row.get("card"))
                or clean_str(row.get("agent"), 64)
                or "outcome"
            )
            anomalies.append(
                {
                    "kind": "rework_round_spike",
                    "severity": "medium",
                    "subject": subj,
                    "rounds": peak,
                    "threshold": thresholds.max_rework_rounds,
                    "detail": (
                        f"{subj} reached {peak} review/rework rounds (threshold >= {thresholds.max_rework_rounds})"
                    ),
                }
            )
            flagged_codes.add("rework_round_spike")

    # 6. Context bloat spikes (filtered by since_dt)
    contextrot_in_window = 0
    for row in bundle.contextrot.rows:
        ctx_ts = parse_timestamp(safe_int(row.get("start_ts")))
        if ctx_ts is None or ctx_ts < since_dt:
            continue
        contextrot_in_window += 1
        compactions = safe_int(row.get("compactions")) or 0
        turns = safe_int(row.get("turns")) or 0
        degraded = row.get("degraded") is True
        if (
            compactions >= thresholds.max_context_compactions
            or turns >= thresholds.max_context_turns
            or degraded
        ):
            sess = clean_str(row.get("session_id"), 64) or "session"
            anomalies.append(
                {
                    "kind": "context_bloat_spike",
                    "severity": "medium",
                    "subject": sess,
                    "compactions": compactions,
                    "turns": turns,
                    "degraded": degraded,
                    "detail": f"session {sess} pressure: compactions={compactions}, turns={turns}, degraded={degraded}",
                }
            )
            flagged_codes.add("context_bloat_spike")

    if oversize_or_shell >= thresholds.max_oversize_events:
        anomalies.append(
            {
                "kind": "context_bloat_spike",
                "severity": "medium",
                "subject": "hooks-oversize-shell",
                "count": oversize_or_shell,
                "threshold": thresholds.max_oversize_events,
                "detail": f"{oversize_or_shell} oversized or unfinished-shell guard events in window",
            }
        )
        flagged_codes.add("context_bloat_spike")

    # 7. Degraded guard health, malformed ledger rows, and truncated ledgers
    if degraded_count > 0:
        anomalies.append(
            {
                "kind": "degraded_guard_health",
                "severity": "high",
                "subject": "hooks",
                "count": degraded_count,
                "detail": f"{degraded_count} degraded or error guard rows in window",
            }
        )
        flagged_codes.add("degraded_guard_health")

    for ledger in bundle.all_ledgers():
        if ledger.malformed_lines > 0:
            anomalies.append(
                {
                    "kind": "malformed_ledger_lines",
                    "severity": "high",
                    "subject": ledger.source,
                    "count": ledger.malformed_lines,
                    "detail": f"{ledger.source} had {ledger.malformed_lines} malformed or oversized lines skipped",
                }
            )
            flagged_codes.add("malformed_ledger_lines")
        if ledger.truncated:
            anomalies.append(
                {
                    "kind": "truncated_ledger",
                    "severity": "high",
                    "subject": ledger.source,
                    "rows": len(ledger.rows),
                    "detail": f"{ledger.source} was truncated at safety cap; trailing events were not scanned",
                }
            )
            flagged_codes.add("truncated_ledger")

    sev_rank = {"high": 0, "medium": 1, "low": 2}
    anomalies.sort(
        key=lambda item: (
            sev_rank.get(str(item["severity"]), 9),
            str(item["kind"]),
            str(item["subject"]),
        )
    )
    attributions = [attribute_friction(code) for code in sorted(flagged_codes)]

    counts = {
        "hooks_rows": len(hook_rows),
        "worker_runs": worker_runs_in_window,
        "outcomes_rows": outcomes_in_window,
        "contextrot_sessions": contextrot_in_window,
        "anomaly_count": len(anomalies),
        "high_count": sum(1 for a in anomalies if a["severity"] == "high"),
        "medium_count": sum(1 for a in anomalies if a["severity"] == "medium"),
    }

    # Explicit 6-state capability model for optional local-only prose (never routes private logs to cloud).
    prose_state: AvailabilityState = "disabled"
    prose_text: str | None = None
    if want_prose:
        if prose_provider is None:
            prose_state = "unconfigured"
        else:
            state, text = prose_provider({"counts": counts, "anomalies": anomalies})
            prose_state = state if state in AVAILABILITY_STATES else "unknown"
            prose_text = (
                clean_str(text, 2000)
                if prose_state == "ready" and isinstance(text, str)
                else None
            )
        if prose_state != "ready" and on_unavailable == "fail":
            raise ObservabilityError(
                f"local prose summary unavailable (state={prose_state}); no private logs were sent to cloud",
                code=11,
            )

    return {
        "window": {"since": format_ts(since_dt), "spec": since},
        "prose_state": prose_state,
        "on_unavailable": on_unavailable,
        "prose": prose_text,
        "counts": counts,
        "anomalies": anomalies,
        "attributions": attributions,
        "sources": bundle.summary_by_source(),
    }


def render_anomalies_text(report: Mapping[str, Any]) -> list[str]:
    counts = report["counts"]
    window = report["window"]
    lines = [
        (
            f"SHIT anomaly digest (since {clean_line(window['since'])}): {counts['anomaly_count']} anomalies "
            f"(high={counts['high_count']}, medium={counts['medium_count']})"
        ),
        (
            f"  scanned: hooks={counts['hooks_rows']}, worker_runs={counts['worker_runs']}, "
            f"outcomes={counts['outcomes_rows']}, contextrot={counts['contextrot_sessions']}"
        ),
        f"  prose: state={clean_line(report['prose_state'])} (policy={clean_line(report['on_unavailable'])})",
    ]
    anomalies = report["anomalies"]
    if not anomalies:
        lines.append("  no anomalies detected")
    else:
        lines.append("  alerts:")
        for item in anomalies:
            lines.append(
                f"    [{clean_line(str(item['severity']).upper())}] "
                f"{clean_line(item['kind'])}: {clean_line(item['detail'])}"
            )
    attributions = report["attributions"]
    if attributions:
        lines.append("  rule attribution:")
        for attr in attributions:
            lines.append(
                f"    - {clean_line(attr['code'])} -> {clean_line(attr['rule'])} "
                f"({clean_line(attr['doc'])}): {clean_line(attr['action'])}"
            )
    if report.get("prose"):
        lines.append("  local prose summary: " + clean_line(report["prose"], 2000))
    return lines
