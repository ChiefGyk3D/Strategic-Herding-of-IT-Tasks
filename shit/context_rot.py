"""Advisory Stop hook. Only the operator selects the state directory.

Each policy lists signals with matching weights and positive thresholds (by
name or in list order). Each contribution saturates at its threshold. Missing
evidence makes that policy unknown, including for purposes of rearming it.
A Stop can supply context_tokens, usage, context_window, turns, compactions
and elapsed_minutes directly. Otherwise scan the bounded JSONL tail for
human turns, explicit compaction markers and the latest assistant usage.
"""

import fcntl
import hashlib
import io
import json
import math
import os
import re
import selectors
import stat
import sys
import time
from contextlib import contextmanager, suppress
from datetime import datetime
from pathlib import Path

from . import config, project
from ._text import open_regular
from .highwater import _publish, _unique
from .text_guard import is_human_turn_start
from .trust import unsafe_write

_STDIN_TIMEOUT = 0.5
_STDIN_LIMIT = 1024 * 1024
_LINE_LIMIT = 256 * 1024
_CHUNK_SIZE = 64 * 1024
_MAX_STATE_FILES = 64
_STATE_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_POLICIES = ("split", "compact")
_TRANSCRIPT_COUNTS = ("turns", "compactions")
_SCHEMA_KEYS = {
    "type_path",
    "human_types",
    "content_path",
    "assistant_types",
    "usage_path",
    "context_tokens_path",
    "usage_fields",
    "compaction_types",
    "compaction_subtype_path",
    "compaction_subtypes",
    "timestamp_path",
}
_DEFAULT_USAGE_FIELDS = (
    "input_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
)
_LIMITS = {
    "consecutive_hits": (2, 1, 100),
    "cooldown_seconds": (900, 0, 604800),
    "max_scan_bytes": (1048576, 1, 8388608),
    "scan_timeout_ms": (100, 1, 1000),
}
_THRESHOLDS = {
    "turns": 120,
    "compactions": 2,
    "elapsed_minutes": 240,
    "context_tokens": 120000,
    "context_percent": 80,
    "transcript_bytes": 1048576,
}
_LEVELS = {"warn_score": 0.6, "suggest_score": 0.8, "reset_score": 0.4}
_DEFAULT_SIGNALS = {"split": ["turns"], "compact": ["context_tokens"]}
_MESSAGES = {
    "WARN_SPLIT": "Session pressure is rising. Prepare a handoff.",
    "WARN_COMPACT": "Context pressure is rising. Consider checkpointing with shit mem.",
    "SPLIT": "Checkpoint with shit mem, write templates/handoff.md and start a fresh session.",
    "COMPACT": "Checkpoint with shit mem and consider compacting the context.",
}


def _number(value):
    return type(value) in (int, float) and 0 <= value <= sys.maxsize


def _policy(raw, name):
    if not isinstance(raw, dict) or raw.keys() - _LEVELS.keys() - {
        "signals",
        "weights",
        "thresholds",
    }:
        raise ValueError
    signals = raw.get("signals", _DEFAULT_SIGNALS[name])
    if (
        not isinstance(signals, list)
        or not signals
        or any(not isinstance(s, str) or s not in _THRESHOLDS for s in signals)
        or len(set(signals)) != len(signals)
    ):
        raise ValueError
    result = {**_LEVELS, **raw, "signals": list(signals)}
    if not all(_number(result[k]) for k in _LEVELS) or not (
        result["reset_score"] < result["warn_score"] <= result["suggest_score"] <= 1
    ):
        raise ValueError
    for key in ("weights", "thresholds"):
        values = raw.get(key)
        if key not in raw:
            values = {
                s: 1 / len(signals) if key == "weights" else _THRESHOLDS[s]
                for s in signals
            }
        if isinstance(values, list) and len(values) == len(signals):
            values = dict(zip(signals, values, strict=True))
        if (
            not isinstance(values, dict)
            or values.keys() != set(signals)
            or any(not _number(v) or v <= 0 for v in values.values())
        ):
            raise ValueError
        result[key] = dict(values)
    if not math.isclose(math.fsum(result["weights"].values()), 1, rel_tol=1e-12):
        raise ValueError
    return result


def _validate_path(value, *, allow_empty=False):
    if type(value) is not str:
        raise ValueError
    if not value:
        if allow_empty:
            return ""
        raise ValueError
    if len(value) > 128:
        raise ValueError
    parts = value.split(".")
    if not 1 <= len(parts) <= 8 or any(
        not _PATH_SEGMENT_RE.fullmatch(part) for part in parts
    ):
        raise ValueError
    return value


def _validate_labels(value, *, max_items=16, allow_empty=False):
    if not isinstance(value, list) or len(value) > max_items:
        raise ValueError
    if not value and not allow_empty:
        raise ValueError
    for item in value:
        if (
            type(item) is not str
            or not 1 <= len(item) <= 64
            or item != item.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in item)
        ):
            raise ValueError
    if len(set(value)) != len(value):
        raise ValueError
    return list(value)


def _validate_usage_fields(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ValueError
    for item in value:
        if type(item) is not str or not _PATH_SEGMENT_RE.fullmatch(item):
            raise ValueError
    if len(set(value)) != len(value):
        raise ValueError
    return list(value)


def _schema(raw):
    if not isinstance(raw, dict) or raw.keys() - _SCHEMA_KEYS:
        raise ValueError
    type_path = _validate_path(raw.get("type_path", "type"))
    human_types = _validate_labels(raw.get("human_types", ["user"]))
    default_human = type_path == "type" and human_types == ["user"]
    if "content_path" in raw:
        content_path = _validate_path(raw["content_path"], allow_empty=True)
    else:
        content_path = "message.content" if default_human else ""
    assistant_types = _validate_labels(raw.get("assistant_types", ["assistant"]))
    usage_path = _validate_path(
        raw.get("usage_path", "message.usage"), allow_empty=True
    )
    context_tokens_path = _validate_path(
        raw.get("context_tokens_path", "context_tokens"), allow_empty=True
    )
    usage_fields = _validate_usage_fields(
        raw.get("usage_fields", list(_DEFAULT_USAGE_FIELDS))
    )
    compaction_types = _validate_labels(raw.get("compaction_types", ["system"]))
    if "compaction_subtype_path" in raw:
        compaction_subtype_path = _validate_path(
            raw["compaction_subtype_path"], allow_empty=True
        )
    elif "compaction_subtypes" in raw or compaction_types == ["system"]:
        compaction_subtype_path = "subtype"
    else:
        compaction_subtype_path = ""
    if compaction_subtype_path:
        compaction_subtypes = _validate_labels(
            raw.get("compaction_subtypes", ["compact_boundary"])
        )
    else:
        compaction_subtypes = _validate_labels(
            raw.get("compaction_subtypes", []), allow_empty=True
        )
        if compaction_subtypes:
            raise ValueError
    timestamp_path = _validate_path(
        raw.get("timestamp_path", "timestamp"), allow_empty=True
    )
    return {
        "type_path": type_path,
        "human_types": human_types,
        "content_path": content_path,
        "assistant_types": assistant_types,
        "usage_path": usage_path,
        "context_tokens_path": context_tokens_path,
        "usage_fields": usage_fields,
        "compaction_types": compaction_types,
        "compaction_subtype_path": compaction_subtype_path,
        "compaction_subtypes": compaction_subtypes,
        "timestamp_path": timestamp_path,
    }


_DEFAULT_SCHEMA = _schema({})


def validate_config(raw):
    """Validate the context_rot table and return fresh, normalized settings."""
    cfg = {"enabled": False, "warn_first": True}
    if not isinstance(raw, dict) or raw.keys() - cfg.keys() - _LIMITS.keys() - set(
        _POLICIES
    ) - {"schema"}:
        raise ValueError
    for key, default in cfg.items():
        cfg[key] = raw.get(key, default)
        if type(cfg[key]) is not bool:
            raise ValueError
    for key, (default, low, high) in _LIMITS.items():
        value = raw.get(key, default)
        if type(value) is not int or not low <= value <= high:
            raise ValueError
        cfg[key] = value
    for name in _POLICIES:
        cfg[name] = _policy(raw.get(name, {}), name)
    cfg["schema"] = _schema(raw.get("schema", {}))
    return cfg


def _get_path(record, path):
    cur = record
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _parse_timestamp(value):
    if type(value) in (int, float):
        if not math.isfinite(value) or not 0 <= value <= 1e15:
            return None
        return float(value / 1000 if value >= 1e11 else value)
    if type(value) is str:
        if not value or len(value) > 64 or value != value.strip():
            return None
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        stamp = parsed.timestamp()
        return stamp if math.isfinite(stamp) and 0 <= stamp <= 1e15 else None
    return None


def _is_human_turn(row, schema):
    if (
        schema["type_path"] == "type"
        and schema["human_types"] == ["user"]
        and schema["content_path"] == "message.content"
    ):
        return is_human_turn_start(row)
    row_type = _get_path(row, schema["type_path"])
    if not isinstance(row_type, str) or row_type not in schema["human_types"]:
        return False
    origin = row.get("origin")
    if isinstance(origin, dict) and origin.get("kind") not in (None, "human"):
        return False
    if not schema["content_path"]:
        return True
    content = _get_path(row, schema["content_path"])
    if isinstance(content, str):
        return True
    if isinstance(content, list):
        return any(
            isinstance(block, dict)
            and block.get("type") in ("text", "image", "input_text")
            for block in content
        )
    return False


def _is_compaction(row, schema, row_type):
    if not isinstance(row_type, str) or row_type not in schema["compaction_types"]:
        return False
    if not schema["compaction_subtype_path"]:
        return True
    subtype = _get_path(row, schema["compaction_subtype_path"])
    return isinstance(subtype, str) and subtype in schema["compaction_subtypes"]


def _extract_tokens(row, schema):
    if schema["context_tokens_path"]:
        explicit = _get_path(row, schema["context_tokens_path"])
        if explicit is not None:
            return explicit if _number(explicit) else None
    default_usage = (
        schema["usage_path"] == "message.usage"
        and schema["context_tokens_path"] == "context_tokens"
    )
    if default_usage:
        message = row.get("message")
        if isinstance(message, dict) and message.get("context_tokens") is not None:
            value = message["context_tokens"]
            return value if _number(value) else None
    if not schema["usage_path"]:
        return None
    usage = _get_path(row, schema["usage_path"])
    if usage is None and default_usage and isinstance(row.get("usage"), dict):
        usage = row["usage"]
    if not isinstance(usage, dict):
        return None
    explicit = usage.get("context_tokens")
    if explicit is not None:
        return explicit if _number(explicit) else None
    fields = schema["usage_fields"]
    parts = [usage.get(fields[0]), *(usage.get(name, 0) for name in fields[1:])]
    return sum(parts) if all(_number(n) for n in parts) else None


def _tokens(record):
    usage = record.get("usage") or {}
    explicit = record.get("context_tokens", usage.get("context_tokens"))
    if explicit is not None:
        return explicit if _number(explicit) else None
    parts = [
        usage.get("input_tokens"),
        usage.get("cache_read_input_tokens", 0),
        usage.get("cache_creation_input_tokens", 0),
    ]
    return sum(parts) if all(_number(n) for n in parts) else None


def _budget(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError


def _reject_constant(value):
    raise ValueError("non-finite JSON constant")


def _parse(data):
    return json.loads(data, object_pairs_hook=_unique, parse_constant=_reject_constant)


def _lines(fd, start, size, deadline):
    """Discard a partial first record and bound each remaining JSON payload."""
    offset = start
    partial = bool(start)
    pending = bytearray()
    while offset < size:
        count = min(_CHUNK_SIZE, size - offset)
        _budget(deadline)
        chunk = os.pread(fd, count, offset)
        _budget(deadline)
        if len(chunk) != count:
            raise ValueError
        offset += count
        if partial:
            _, separator, chunk = chunk.partition(b"\n")
            if not separator:
                continue
            partial = False
        pieces = chunk.split(b"\n")
        for index, piece in enumerate(pieces):
            if len(pending) + len(piece) > _LINE_LIMIT:
                raise ValueError
            pending.extend(piece)
            if index < len(pieces) - 1:
                yield pending
                pending = bytearray()
    if pending:
        yield pending


def _scan(path, limit, deadline, schema=None):
    _budget(deadline)
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError
    active_schema = _DEFAULT_SCHEMA if schema is None else schema
    with os.fdopen(open_regular(path, base=os.sep), "rb") as stream:
        fd = stream.fileno()
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError
        size = info.st_size
        start = max(0, size - limit)
        turns = compactions = 0
        tokens = None
        first_ts = None
        last_ts = None
        found = False
        for line in _lines(fd, start, size, deadline):
            if not line.strip():
                continue
            _budget(deadline)
            row = _parse(line.decode())
            _budget(deadline)
            if not isinstance(row, dict):
                raise TypeError
            found = True
            if row.get("isSidechain") or row.get("isMeta") or row.get("isSynthetic"):
                continue
            if active_schema["timestamp_path"]:
                ts = _parse_timestamp(_get_path(row, active_schema["timestamp_path"]))
                if ts is not None:
                    first_ts = ts if first_ts is None else min(first_ts, ts)
                    last_ts = ts if last_ts is None else max(last_ts, ts)
            row_type = _get_path(row, active_schema["type_path"])
            if _is_human_turn(row, active_schema):
                turns += 1
            elif _is_compaction(row, active_schema, row_type):
                compactions += 1
            elif (
                isinstance(row_type, str)
                and row_type in active_schema["assistant_types"]
            ):
                tokens = _extract_tokens(row, active_schema)
        if not found or os.fstat(fd).st_mtime_ns != info.st_mtime_ns:
            raise ValueError
    _budget(deadline)
    return {
        "turns": turns,
        "compactions": compactions,
        "context_tokens": tokens,
        "transcript_bytes": size,
        "partial": bool(start),
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "revision": (info.st_dev, info.st_ino, size, info.st_mtime_ns),
    }


def read_observations(event, cfg, *, deadline, now=None, started_at=None):
    """Counts from a truncated tail are lower bounds, never evidence of reset."""
    obs = dict.fromkeys(_THRESHOLDS)
    if "transcript_path" in event:
        obs.update(
            _scan(
                event["transcript_path"],
                cfg["max_scan_bytes"],
                deadline,
                cfg.get("schema", _DEFAULT_SCHEMA),
            )
        )
    partial_counts = list(_TRANSCRIPT_COUNTS) if obs.get("partial") else []
    first_ts = obs.get("first_timestamp")
    last_ts = obs.get("last_timestamp")
    session_start = started_at if _number(started_at) else None
    elapsed_partial = False
    if first_ts is not None:
        if not obs.get("partial"):
            if session_start is None or first_ts < session_start:
                session_start = first_ts
        elif session_start is None or first_ts < session_start:
            session_start = first_ts
            elapsed_partial = True
    if session_start is not None:
        if _number(now):
            if now >= session_start:
                obs["elapsed_minutes"] = (now - session_start) / 60
        elif last_ts is not None and last_ts >= session_start:
            obs["elapsed_minutes"] = (last_ts - session_start) / 60
    if elapsed_partial and obs["elapsed_minutes"] is not None:
        partial_counts.append("elapsed_minutes")
    if (
        session_start is not None
        and not elapsed_partial
        and (not _number(now) or session_start <= now)
    ):
        obs["started_at"] = session_start
    else:
        obs["started_at"] = None
    for key in ("elapsed_minutes", *_TRANSCRIPT_COUNTS, "context_percent"):
        if key in event and _number(event[key]):
            obs[key] = event[key]
            if key in partial_counts:
                partial_counts.remove(key)
    if obs.get("partial"):
        obs["partial_counts"] = partial_counts
    if "usage" in event or "context_tokens" in event:
        obs["context_tokens"] = _tokens(event)
    window = event.get("context_window")
    if _number(window) and window and obs["context_tokens"] is not None:
        obs["context_percent"] = 100 * obs["context_tokens"] / window
    return obs


def score(observations, cfg):
    result = {}
    for name in _POLICIES:
        policy = cfg[name]
        terms = []
        for key in policy["signals"]:
            value = observations.get(key)
            if not _number(value):
                result[name] = None
                break
            terms.append(
                policy["weights"][key] * min(1, value / policy["thresholds"][key])
            )
        else:
            total = math.fsum(terms)
            if (
                observations.get("partial")
                and not set(policy["signals"]).isdisjoint(
                    observations.get("partial_counts", _TRANSCRIPT_COUNTS)
                )
                and total < policy["suggest_score"]
            ):
                total = None
            result[name] = total
    return result


def evaluate(scores, state, cfg, *, now):
    """Return (action, new state). Track warning and suggestion streaks separately."""
    updated = dict(state)
    action = None
    for name in _POLICIES:
        policy = cfg[name]
        value = scores.get(name)
        row = dict(state.get(name, {}))
        updated[name] = row
        if value is not None and value <= policy["reset_score"]:
            row["stage"] = 0
        for level in ("warn", "suggest"):
            hit = value is not None and value >= policy[level + "_score"]
            row[level] = (
                min(cfg["consecutive_hits"], row.get(level, 0) + 1) if hit else 0
            )
        if name == "compact" and updated["split"].get("stage", 0):
            continue
        if action or value is None or value < policy["warn_score"]:
            continue
        stage = row.get("stage", 0)
        if stage == 2 or (
            "last" in row and now - row["last"] < cfg["cooldown_seconds"]
        ):
            continue
        if stage == 0 and cfg["warn_first"] and row["warn"] >= cfg["consecutive_hits"]:
            action = "WARN_" + name.upper()
            row["stage"] = 1
        elif row["suggest"] >= cfg["consecutive_hits"]:
            action = name.upper()
            row["stage"] = 2
        if action:
            row["last"] = now
    return action, updated


@contextmanager
def _locked(path):
    path = Path(path)
    if not path.is_absolute() or not path.name or ".." in path.parts:
        raise ValueError
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(os.sep, flags)
    try:
        root_uid = os.fstat(fd).st_uid
        for part in path.parts[1:]:
            parent = os.fstat(fd)
            if parent.st_uid not in (root_uid, os.geteuid()) or (
                unsafe_write(parent) and not parent.st_mode & stat.S_ISVTX
            ):
                raise ValueError
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def _load(directory, name):
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    except FileNotFoundError:
        return {}, None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ValueError
        data = stream.read(4097)
    if len(data) > 4096:
        raise ValueError
    state = _parse(data.decode())
    required = {"split", "compact", "seen"}
    if not required <= state.keys() <= (required | {"started_at"}):
        raise ValueError
    if "started_at" in state and not _number(state["started_at"]):
        raise ValueError
    seen = state["seen"]
    if (
        not isinstance(seen, list)
        or not 0 <= len(seen) <= 32
        or not all(re.fullmatch("[0-9a-f]{64}", item) for item in seen)
    ):
        raise ValueError
    for key in _POLICIES:
        row = state[key]
        if (
            row.keys() - {"warn", "suggest", "stage", "last"}
            or not _number(row.get("last", 0))
            or row.get("stage", 0) not in (0, 1, 2)
            or any(
                type(row.get(k, 0)) is not int or not 0 <= row.get(k, 0) <= 100
                for k in ("warn", "suggest", "stage")
            )
        ):
            raise ValueError
    return state, info


def _digest(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        raise ValueError
    return hashlib.sha256(value.encode()).hexdigest()


def check(event, cfg, *, state_dir, now):
    """Return a content-free result. Only committed state transitions produce advice."""
    return _run(event, cfg, state_dir=state_dir, now=now, health=False)


def _enforce_state_cap(directory, incoming_name):
    """Bound persisted state files in directory by evicting oldest session files first."""
    entries = os.listdir(directory)
    state_files = []
    other_count = 0
    for entry in entries:
        if entry == incoming_name:
            continue
        if _STATE_FILE_RE.fullmatch(entry):
            try:
                info = os.lstat(entry, dir_fd=directory)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid():
                state_files.append((info.st_mtime_ns, entry))
            else:
                other_count += 1
        elif not entry.startswith("."):
            other_count += 1
    if other_count >= _MAX_STATE_FILES:
        raise ValueError
    limit = _MAX_STATE_FILES - 1 - other_count
    if len(state_files) > limit:
        state_files.sort()
        for _mtime, stale in state_files[: len(state_files) - limit]:
            with suppress(FileNotFoundError):
                os.unlink(stale, dir_fd=directory)


def _run(event, cfg, *, state_dir, now, health):
    if not cfg["enabled"]:
        return {"status": "disabled"}
    try:
        if event.get("hook_event_name", "Stop") != "Stop" or event.get(
            "stop_hook_active"
        ):
            return {"status": "ignored"}
        name = _digest(event["session_id"]) + ".json"
        deadline = time.monotonic() + cfg["scan_timeout_ms"] / 1000
        with _locked(state_dir) as directory:
            state, original = _load(directory, name)
            persisted_start = state.get("started_at")
            if (
                not health
                and persisted_start is None
                and _number(now)
                and "transcript_path" not in event
            ):
                persisted_start = now
            obs = read_observations(
                event, cfg, deadline=deadline, now=now, started_at=persisted_start
            )
            if (
                not health
                and persisted_start is None
                and obs.get("first_timestamp") is None
                and obs.get("elapsed_minutes") is None
                and not obs.get("partial")
                and _number(now)
            ):
                obs["started_at"] = now
                obs["elapsed_minutes"] = 0.0
            scores = score(obs, cfg)
            degraded = obs.get("partial") or None in scores.values()
            result = {"status": "degraded" if degraded else "ok", "scores": scores}
            if health:
                return result
            stop = event.get("stop_id", event.get("event_id", event.get("turn_id")))
            seen = state.get("seen", [])
            stamp = _digest(stop) if stop is not None else None
            if stamp is not None and stamp in seen:
                return result if degraded else {"status": "duplicate"}
            action, updated = evaluate(scores, state, cfg, now=now)
            if obs.get("started_at") is not None:
                updated["started_at"] = obs["started_at"]
            elif persisted_start is not None:
                updated["started_at"] = persisted_start
            updated["seen"] = (
                [*seen[-31:], stamp] if stamp is not None else list(seen[-32:])
            )
            if original is None:
                _enforce_state_cap(directory, name)
            _publish(directory, name, updated, original)
            if action:
                result["systemMessage"] = _MESSAGES[action]
            return result
    except Exception:  # noqa: BLE001 - A failed monitor must never block a Stop or disclose input.
        return {"status": "degraded"}


def _settings():
    root, identity = project.discover_root_identity(".")
    proj = project.Project(root, None, project.open_root(root, identity))
    try:
        settings = config.read_in(proj)
        return settings["context_rot"] if settings else validate_config({})
    finally:
        proj.close()


def _state_dir():
    if "SHIT_CONTEXT_ROT_STATE_DIR" in os.environ:
        return os.environ["SHIT_CONTEXT_ROT_STATE_DIR"]
    base = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    return Path(base) / "shit" / "context-rot"


class _InputError(ValueError):
    """The Stop event could not be read within the input limits."""


def _read_event(source):
    deadline = time.monotonic() + _STDIN_TIMEOUT
    try:
        fd = source.fileno()
    except io.UnsupportedOperation:
        if not isinstance(source, (io.StringIO, io.BytesIO)):
            raise
        data = source.read(_STDIN_LIMIT + 1)
        if isinstance(data, str):
            data = data.encode()
        if len(data) > _STDIN_LIMIT:
            raise _InputError
        return data

    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        data = bytearray()
        with selectors.DefaultSelector() as selector:
            # Regular files are always readable and cannot register with epoll.
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                selector.register(fd, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or (
                    selector.get_map() and not selector.select(remaining)
                ):
                    raise _InputError
                try:
                    chunk = os.read(fd, min(_CHUNK_SIZE, _STDIN_LIMIT + 1 - len(data)))
                except BlockingIOError:
                    continue
                if time.monotonic() >= deadline:
                    raise _InputError
                if not chunk:
                    return data
                data.extend(chunk)
                if len(data) > _STDIN_LIMIT:
                    raise _InputError
    finally:
        os.set_blocking(fd, blocking)


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    args = list(sys.argv[1:] if argv is None else argv)
    health = args == ["--health"]
    return_code = 1 if health else 0
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    try:
        if args in (["-h"], ["--help"]):
            print("usage: shit context-rot [--stop | --health] < event.json", file=out)
            return 0
        if args and not health and args != ["--stop"]:
            raise ValueError
        cfg = _settings()
        result = {"status": "disabled"}
        if cfg["enabled"]:
            source = (
                stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin)
            )
            event = _parse(_read_event(source))
            if health:
                result = _run(
                    event, cfg, state_dir=_state_dir(), now=time.time(), health=True
                )
            else:
                result = check(event, cfg, state_dir=_state_dir(), now=time.time())
        if health:
            print(json.dumps(result), file=out)
        elif "systemMessage" in result:
            print(json.dumps({"systemMessage": result["systemMessage"]}), file=out)
        if result["status"] != "degraded":
            return 0
    except _InputError:
        return_code = 1
    except Exception:  # noqa: BLE001, S110 - emit only the fixed diagnostic below
        pass
    with suppress(Exception):
        print("context-rot: degraded check", file=err)
    return return_code
