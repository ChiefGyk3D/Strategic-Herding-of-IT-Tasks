"""Read a configured local weekly usage snapshot or session event directory."""

import errno
import json
import math
import os
import time
from datetime import datetime

from . import _cli, check, config, idle, project
from .errors import PRECONDITION, ContractError, ShitError

MAX_BYTES = 1048576
MAX_ROWS = 10000
MAX_FILES = 100
WEEK = 604800


def _number(value):
    try:
        return float(value) if type(value) in (int, float) and math.isfinite(value) else None
    except OverflowError:
        return None


def _timestamp(value):
    number = _number(value)
    if number is not None:
        return number
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.timestamp() if parsed.tzinfo else None
        except (ValueError, OverflowError, OSError):
            pass
    return None


def _directory(repo_fd, path):
    """Open a confined directory, or return None when the leaf is a file."""
    fd = os.dup(repo_fd)
    try:
        parts = path.split("/")
        for index, part in enumerate(parts):
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as exc:
                if index == len(parts) - 1 and exc.errno == errno.ENOTDIR:
                    return None
                raise
            os.close(fd)
            fd = nxt
        result = fd
        fd = None
        return result
    finally:
        if fd is not None:
            os.close(fd)


def _rows(repo_fd, path):
    """Return bounded rows, rejecting incomplete or ambiguous inputs."""
    if not isinstance(path, str) or any(part in ("", ".", "..") for part in path.split("/")) or "\0" in path:
        raise ValueError("unreadable")
    directory = _directory(repo_fd, path)
    if directory is None:
        paths = [path]
    else:
        os.close(directory)
        paths, pending, entries = [], [path], 0
        while pending:
            root = pending.pop()
            fd = _directory(repo_fd, root)
            if fd is None:
                raise ValueError("unreadable")
            try:
                with os.scandir(fd) as listing:
                    for entry in listing:
                        entries += 1
                        if entries > MAX_ROWS:
                            raise ValueError("too-large")
                        name = root + "/" + entry.name
                        if entry.is_symlink():
                            raise ValueError("unreadable")
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(name)
                        elif entry.name.endswith(".jsonl"):
                            paths.append(name)
                            if len(paths) > MAX_FILES:
                                raise ValueError("too-large")
            finally:
                os.close(fd)
        paths.sort()
    rows, total = [], 0
    for name in paths:
        try:
            data = check._read_at(repo_fd, name, MAX_BYTES - total)
        except ShitError as exc:
            reason = "missing" if exc.code == PRECONDITION else "unreadable"
            raise ValueError(reason) from None
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("too-large")
        try:
            if name.endswith(".jsonl"):
                parts = data.splitlines()
                if len(rows) + len(parts) > MAX_ROWS:
                    raise ValueError("too-large")
                rows.extend(idle._load_json(part) for part in parts if part.strip())
            else:
                doc = idle._load_json(data)
                if not isinstance(doc, dict) or not isinstance(doc.get("windows"), list):
                    raise ValueError("malformed")
                if len(doc["windows"]) > MAX_ROWS:
                    raise ValueError("too-large")
                rows.extend((row, doc.get("captured_at")) for row in doc["windows"])
        except (UnicodeError, RecursionError, TypeError, ValueError, ShitError) as exc:
            if str(exc) == "too-large":
                raise
            raise ValueError("malformed") from None
    return rows


def read(repo_fd, path, max_age_seconds=1800, now=None):
    """Return a decision; no input content or path is included in the result."""
    def unknown(reason):
        return {"mode": "unknown", "reason": reason, "used_percent": None, "elapsed_percent": None, "pace": None}

    if not path:
        return unknown("off")
    try:
        rows = _rows(repo_fd, path)
    except ValueError as exc:
        return unknown(str(exc) if str(exc) in ("missing", "unreadable", "too-large", "malformed") else "malformed")
    except FileNotFoundError:
        return unknown("missing")
    except (OSError, RecursionError):
        return unknown("unreadable")
    except ContractError:
        # The shared strict JSON parser reports malformed input with a contract error.
        return unknown("malformed")
    candidates = []
    for entry in rows:
        if isinstance(entry, tuple):
            row, capture = entry
            if not isinstance(row, dict) or row.get("label") not in ("weekly", "wk"):
                continue
            capture = row.get("captured_at", capture)
        else:
            if not isinstance(entry, dict):
                continue
            payload = entry.get("payload")
            if not isinstance(payload, dict) or payload.get("type") != "token_count":
                continue
            limits = payload.get("rate_limits")
            if not isinstance(limits, dict) or "secondary" not in limits:
                continue
            row, capture = limits["secondary"], entry.get("timestamp")
        if not isinstance(row, dict):
            return unknown("malformed")
        used, reset, captured = _number(row.get("used_percent")), _timestamp(row.get("resets_at")), _timestamp(capture)
        if used is None or reset is None or captured is None or not 0 <= used <= 100:
            return unknown("malformed")
        candidates.append((captured, used, reset))
    if not candidates:
        return unknown("no-weekly-row")
    captured, used, reset = max(candidates)
    now = time.time() if now is None else now
    if captured > now or reset <= now or reset - now > WEEK:
        return unknown("malformed")
    if now - captured > max_age_seconds:
        return unknown("stale")
    elapsed = 100 * (now - (reset - WEEK)) / WEEK
    if elapsed <= 0:
        return unknown("zero-elapsed")
    pace = used / elapsed
    mode = "lockdown" if used >= 100 else "hard" if pace >= 1.3 or used >= 85 else "lean" if pace >= 1 else "shift" if pace >= .9 else "normal"
    if elapsed < 5 and used < 15 and mode in ("lean", "hard"):
        mode = "shift"
    return {"mode": mode, "reason": "ok", "used_percent": used, "elapsed_percent": elapsed, "pace": pace}


def _run(_args):
    root, identity = project.discover_root_identity(".")
    proj = project.Project.open(root, identity)
    try:
        settings = config.read_in(proj) or {"quota": config.DEFAULTS["quota"]}
        cfg = settings["quota"]
        repo_fd = proj.dup_root()
        try:
            return 0, [json.dumps(read(repo_fd, cfg.get("path"), cfg["max_age_seconds"]))]
        finally:
            os.close(repo_fd)
    finally:
        proj.close()


def _parser():
    parser = _cli.SafeParser(prog="shit quota", description="Read the configured weekly quota meter.")
    parser.set_defaults(func=_run)
    return parser


def main(argv=None):
    return _cli.run(_parser, argv)
