"""Per-swarm read-only shared context index builder and verifier (issue #434).

Builds a content-addressed, SHA-256 verified, read-only (`0400` default; `0444` only when
explicitly requested for scoped `public` bundles) context bundle once per swarm so parallel
workers share:
1. Verified repository files and deterministic AST/symbol outlines (Python AST classes/functions/
   methods, Markdown headings, shell functions; pure stdlib).
2. Optional DLP-checked cached forge issue/PR JSON (`issues_json`).
3. Optional scoped read-only memory/context snapshot (`memory_snapshot_json`) strictly enforcing
   `data_class` isolation so entries from stricter classes can never leak into a lower-trust bundle.

Security and confinement guarantees:
- Pure Tier-0 deterministic code (100% offline, Python stdlib only, zero GPU assumption).
- Repo-confined traversal via `shit.dlp_policy.confine_repo_path`: refuses `..`, absolute/home
  paths, backslashes, non-NFKC lookalikes, sensitive directories (`.git`, `.env`, `.ssh`, `.aws`,
  `secrets`, `credentials`, etc.), symlinks (`O_NOFOLLOW`), FIFOs/devices (`O_NONBLOCK` + `fstat`),
  and multi-link hardlinks (`st_nlink != 1`).
- Enforces `data_class` isolation (`public`, `internal`, `private`, `sensitive`; fail-closed
  default `private`) both at build time (via `PathPolicy`, `DlpPolicy`, and per-entry snapshot
  `data_class` checks) and at read/verify time (via `max_data_class` guard).
- Scans every file, relative path, repository basename, cached forge issue entry, and memory
  snapshot entry via `shit.stdout_dlp`: any DLP hit is skipped cleanly and recorded by class only
  (secret-bearing paths/basenames are replaced with hashed labels so raw secrets never enter
  `manifest.json`).
- Blobs (`blobs/<sha256>`) and `manifest.json` (with canonical `manifest_sha256`) are written
  atomically via `os.rename(..., src_dir_fd=..., dst_dir_fd=...)` and locked read-only (`0400` /
  `0444`). Partial builds roll back cleanly on error.
- Verification and reads fail closed on tampering: flipped bytes, SHA-256 mismatches, writable
  permissions, symlinks, hardlinks, missing blobs, unexpected extra files, or cross-class reads.
"""

from __future__ import annotations

import ast
import contextlib
import datetime as dt
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import privacy
from .dlp_policy import (
    CLASS_RANK,
    DATA_CLASSES,
    SENSITIVE_PATH_NAMES,
    DlpPolicy,
    PathPolicy,
    classify_path,
    confine_repo_path,
    open_dir_nofollow,
)
from .errors import CONFINEMENT, FAILED_CLOSED, INPUT_LIMIT, ShitError, rejected
from .stdout_dlp import BUILTIN_ALLOW_TERMS, StreamRedactor, scan_for_secrets

SCHEMA_VERSION = 1
EXIT_OK = 0
EXIT_VERIFY_FAILED = 1
EXIT_ERROR = 2

DEFAULT_MAX_FILES = 250
HARD_MAX_FILES = 2000
DEFAULT_MAX_FILE_BYTES = 256 * 1024
HARD_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024
HARD_MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_ISSUES_JSON_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_JSON_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 16
MAX_SYMBOLS_PER_FILE = 200
MAX_SKIPPED_DLP = HARD_MAX_FILES * 2
MAX_SKIPPED_OTHER = HARD_MAX_FILES * 4
MAX_SNAPSHOT_ENTRIES = 1000
MAX_WALK_DEPTH = 32
MAX_WALK_DIRS = 2000
MAX_WALK_ENTRIES = 10_000

SWARM_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
_MD_HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_SH_FUNC_RE = re.compile(
    r"^[ \t]*(?:function[ \t]+)?([A-Za-z_][A-Za-z0-9_]{0,63})[ \t]*\(\)[ \t]*\{?"
)

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

_INVISIBLE_CATS: frozenset[str] = frozenset({"Cf", "Mn", "Me"})
_SECRET_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)"
)
_KV_VALUE_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_.=~!@#$%^&*-]{12,}")
_SCAN_BATCH_CHARS = 65_536

_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    SENSITIVE_PATH_NAMES
    | {
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "build",
        "dist",
        "wiki-out",
    }
)
_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "v",
        "swarm_id",
        "data_class",
        "world_readable",
        "created_at",
        "repo_name",
        "file_count",
        "total_bytes",
        "files",
        "skipped_dlp",
        "skipped_other",
        "issues_cache",
        "memory_snapshot",
        "manifest_sha256",
    }
)
_FILE_ENTRY_KEYS: frozenset[str] = frozenset(
    {"path", "sha256", "bytes", "lines", "symbols"}
)
_SYMBOL_KEYS: frozenset[str] = frozenset({"kind", "name", "line"})


class ContextIndexError(ShitError):
    """Fail-closed operational error while building or reading a shared context bundle."""

    def __init__(self, message: str, *, code: int = CONFINEMENT) -> None:
        super().__init__(code, message)


class BundleIntegrityError(ContextIndexError):
    """Bundle failed read-only permission, confinement, schema, or SHA-256 verification."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=FAILED_CLOSED)


class BundleIsolationError(BundleIntegrityError):
    """Bundle violates `data_class` isolation boundary for the caller."""


@dataclass(frozen=True)
class BuildReport:
    """Result of building a read-only swarm context bundle."""

    swarm_id: str
    data_class: str
    bundle_dir: str
    file_mode: str
    file_count: int
    total_bytes: int
    skipped_dlp_count: int
    skipped_other_count: int
    issues_count: int
    snapshot_count: int
    manifest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "built",
            "swarm_id": self.swarm_id,
            "data_class": self.data_class,
            "bundle_dir": self.bundle_dir,
            "file_mode": self.file_mode,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "skipped_dlp_count": self.skipped_dlp_count,
            "skipped_other_count": self.skipped_other_count,
            "issues_count": self.issues_count,
            "snapshot_count": self.snapshot_count,
            "manifest_sha256": self.manifest_sha256,
        }

    def lines(self) -> list[str]:
        return [
            (
                f"SHARED-INDEX BUILT [{self.swarm_id}] data_class={self.data_class} "
                f"files={self.file_count} bytes={self.total_bytes} mode={self.file_mode}"
            ),
            f"  manifest_sha256={self.manifest_sha256}",
            (
                f"  skipped_dlp={self.skipped_dlp_count} skipped_other={self.skipped_other_count} "
                f"issues={self.issues_count} snapshot={self.snapshot_count}"
            ),
        ]


@dataclass(frozen=True)
class VerifyReport:
    """Result of verifying a read-only swarm context bundle."""

    verified: bool
    swarm_id: str
    data_class: str
    file_count: int
    total_bytes: int
    issues_count: int
    snapshot_count: int
    manifest_sha256: str
    error: str = ""

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.verified else EXIT_VERIFY_FAILED

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "exit": self.exit_code,
            "swarm_id": self.swarm_id,
            "data_class": self.data_class,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "issues_count": self.issues_count,
            "snapshot_count": self.snapshot_count,
            "manifest_sha256": self.manifest_sha256,
            "error": self.error,
        }

    def lines(self) -> list[str]:
        if self.verified:
            return [
                (
                    f"SHARED-INDEX VERIFIED [{self.swarm_id}] data_class={self.data_class} "
                    f"files={self.file_count} bytes={self.total_bytes}"
                ),
                f"  manifest_sha256={self.manifest_sha256}",
            ]
        return [f"SHARED-INDEX FAILED: {self.error}"]


def _check_json_depth(node: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(node, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("nesting depth exceeded")
        if isinstance(cur, dict):
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for val in cur:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))


def _loads_strict(raw: bytes, max_bytes: int) -> Any:
    if len(raw) > max_bytes:
        raise ValueError("input exceeds byte cap")
    text = raw.decode("utf-8")

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, val in pairs:
            if key in out:
                raise ValueError("duplicate key")
            out[key] = val
        return out

    def _no_nonfinite(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token}")

    parsed = json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_nonfinite)
    _check_json_depth(parsed)
    return parsed


def _canonical_json(obj: Mapping[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _manifest_digest(manifest: Mapping[str, Any]) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _validate_swarm_id(swarm_id: str) -> str:
    if type(swarm_id) is not str or not SWARM_ID_RE.fullmatch(swarm_id):
        raise rejected("shared_index: invalid swarm_id")
    return swarm_id


def _validate_data_class(data_class: str) -> str:
    if type(data_class) is not str or data_class not in DATA_CLASSES:
        raise rejected(
            f"shared_index: data_class must be one of {', '.join(DATA_CLASSES)}"
        )
    return data_class


def _is_sensitive_segment(seg: str) -> bool:
    low = privacy._clean(seg).casefold()
    return (
        low in _SKIP_DIR_NAMES
        or low.startswith((".env.", "credentials.", "secrets."))
        or privacy.name_is_credential(seg)
        or privacy.name_is_credential(low)
    )


def _is_sensitive_path(rel_path: str) -> bool:
    return any(_is_sensitive_segment(seg) for seg in rel_path.split("/"))


def _extract_symbols(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Deterministic stdlib-only symbol extraction (Python AST, Markdown headings, shell functions)."""
    symbols: list[dict[str, Any]] = []
    suffix = Path(rel_path).suffix.lower()
    if suffix == ".py":
        try:
            tree = ast.parse(text, filename=rel_path)
        except SyntaxError:
            return []
        for node in tree.body:
            if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                break
            if isinstance(node, ast.ClassDef):
                symbols.append(
                    {"kind": "class", "name": node.name, "line": int(node.lineno)}
                )
                for child in node.body:
                    if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                        break
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        kind = (
                            "async_method"
                            if isinstance(child, ast.AsyncFunctionDef)
                            else "method"
                        )
                        symbols.append(
                            {
                                "kind": kind,
                                "name": f"{node.name}.{child.name}",
                                "line": int(child.lineno),
                            }
                        )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = (
                    "async_function"
                    if isinstance(node, ast.AsyncFunctionDef)
                    else "function"
                )
                symbols.append(
                    {"kind": kind, "name": node.name, "line": int(node.lineno)}
                )
        return symbols
    if suffix == ".md":
        for idx, line in enumerate(text.splitlines(), 1):
            if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                break
            m = _MD_HEADING_RE.match(line)
            if m:
                symbols.append(
                    {
                        "kind": f"h{len(m.group(1))}",
                        "name": m.group(2)[:120],
                        "line": idx,
                    }
                )
        return symbols
    if suffix == ".sh":
        for idx, line in enumerate(text.splitlines(), 1):
            if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                break
            m = _SH_FUNC_RE.match(line)
            if m:
                symbols.append({"kind": "function", "name": m.group(1), "line": idx})
        return symbols
    return symbols


def _open_trusted_dir(
    directory: Path | str,
    *,
    create: bool,
    mode: int = 0o700,
    private_only: bool = False,
) -> tuple[int, bool]:
    """Walk `directory` with O_NOFOLLOW; leaf must be caller-owned and non-group/other writable."""
    raw_str = os.fspath(directory)
    if (
        type(raw_str) is not str
        or not raw_str
        or "\x00" in raw_str
        or ".." in Path(raw_str).parts
    ):
        raise ContextIndexError("bundle directory must not contain '..' or NUL bytes")
    abs_dir = Path(raw_str).absolute()
    parts = abs_dir.parts
    if not abs_dir.is_absolute() or len(parts) < 2 or ".." in parts:
        raise ContextIndexError(
            "bundle directory must be an absolute path without '..'"
        )
    uid = os.geteuid()
    created_leaf = False
    fd = os.open(parts[0], _DIR_FLAGS)
    try:
        for idx, part in enumerate(parts[1:], start=1):
            is_last = idx == len(parts) - 1
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                dir_mode = mode if is_last else 0o700
                os.mkdir(part, dir_mode, dir_fd=fd)
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
                os.fchmod(nxt, dir_mode)
                if is_last:
                    created_leaf = True
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    with contextlib.suppress(OSError):
                        if stat.S_ISLNK(os.lstat(part, dir_fd=fd).st_mode):
                            raise BundleIntegrityError(
                                "bundle directory path contains a symbolic link"
                            ) from None
                    raise BundleIntegrityError(
                        "bundle directory path contains a symbolic link or non-directory"
                    ) from None
                raise ContextIndexError("cannot open bundle directory") from None
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise BundleIntegrityError("bundle path component is not a directory")
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, uid):
                raise BundleIntegrityError(
                    "bundle directory ancestor is owned by another user"
                )
            if is_last:
                if info.st_uid != uid:
                    raise BundleIntegrityError(
                        "bundle directory must be owned by this user"
                    )
                if info.st_mode & _GROUP_OR_OTHER_WRITE:
                    raise BundleIntegrityError(
                        "bundle directory must not be writable by group or others"
                    )
                if private_only and (stat.S_IMODE(info.st_mode) != 0o700):
                    raise BundleIntegrityError(
                        "private bundle directory must have exact 0700 permissions"
                    )
            elif (info.st_mode & _GROUP_OR_OTHER_WRITE) and not sticky_root:
                raise BundleIntegrityError(
                    "bundle directory ancestor is writable by group or others"
                )
        return fd, created_leaf
    except BaseException:
        os.close(fd)
        raise


def _read_confined_repo_file(
    repo_fd: int, rel_path: str, max_bytes: int
) -> tuple[bytes | None, str]:
    """Open `rel_path` strictly inside pinned `repo_fd` via O_NOFOLLOW dir_fd walk."""
    confined = confine_repo_path(
        rel_path,
        repo_root_fd=repo_fd,
        reject_multi_hardlink=True,
        require_regular_file=True,
    )
    if confined is None:
        return None, "unconfined-or-special"

    segments = confined.split("/")
    dir_fd = repo_fd
    owns_dir_fd = False
    file_fd: int | None = None
    try:
        for seg in segments[:-1]:
            nxt = os.open(seg, _DIR_FLAGS, dir_fd=dir_fd)
            if owns_dir_fd:
                os.close(dir_fd)
            dir_fd = nxt
            owns_dir_fd = True
        file_fd = os.open(segments[-1], _FILE_READ_FLAGS, dir_fd=dir_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            return None, "not-regular-file"
        if before.st_nlink != 1:
            return None, "multi-hardlink"
        if before.st_size > max_bytes:
            return None, "too-large"
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            piece = os.read(file_fd, min(65_536, max_bytes + 1 - total))
            if not piece:
                break
            chunks.append(piece)
            total += len(piece)
        after = os.fstat(file_fd)
        if total > max_bytes:
            return None, "too-large"
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            return None, "changed-during-read"
        return b"".join(chunks), ""
    except OSError:
        return None, "unreadable"
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if owns_dir_fd:
            os.close(dir_fd)


def _walk_repo_files(
    repo_fd: int,
    max_files: int,
    *,
    max_depth: int = MAX_WALK_DEPTH,
    max_dirs: int = MAX_WALK_DIRS,
    max_entries: int = MAX_WALK_ENTRIES,
) -> list[str]:
    """Deterministically collect candidate relative paths under pinned `repo_fd`.

    Uses a bounded iterative DFS stack (at most `max_depth + 1` open file descriptors at
    any time), never follows symlinks, and fails closed if depth, directory count, or
    entry count limits are exceeded.
    """
    collected: list[str] = []
    # Frame: [dir_fd, prefix, depth, owns_fd, names_or_none, next_idx]
    stack: list[list[Any]] = [[repo_fd, "", 0, False, None, 0]]
    dirs_visited = 0
    entries_seen = 0
    try:
        while stack:
            frame = stack[-1]
            cur_fd: int = frame[0]
            prefix: str = frame[1]
            depth: int = frame[2]
            owns_fd: bool = frame[3]
            names: list[str] | None = frame[4]

            if names is None:
                dirs_visited += 1
                if dirs_visited > max_dirs:
                    raise ContextIndexError(
                        "repository walk exceeded maximum directory count",
                        code=INPUT_LIMIT,
                    )
                try:
                    names = sorted(os.listdir(cur_fd))
                except OSError:
                    stack.pop()
                    if owns_fd:
                        os.close(cur_fd)
                    continue
                frame[4] = names

            idx: int = frame[5]
            if len(collected) >= max_files * 4 or idx >= len(names):
                stack.pop()
                if owns_fd:
                    os.close(cur_fd)
                continue

            name = names[idx]
            frame[5] = idx + 1
            entries_seen += 1
            if entries_seen > max_entries:
                raise ContextIndexError(
                    "repository walk exceeded maximum entry count",
                    code=INPUT_LIMIT,
                )
            if _is_sensitive_segment(name):
                continue
            rel = f"{prefix}/{name}" if prefix else name
            try:
                info = os.lstat(name, dir_fd=cur_fd)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode):
                continue
            if stat.S_ISDIR(info.st_mode):
                if depth + 1 > max_depth:
                    raise ContextIndexError(
                        "repository walk exceeded maximum directory depth",
                        code=INPUT_LIMIT,
                    )
                try:
                    sub_fd = os.open(name, _DIR_FLAGS, dir_fd=cur_fd)
                except OSError:
                    continue
                stack.append([sub_fd, rel, depth + 1, True, None, 0])
            elif stat.S_ISREG(info.st_mode):
                collected.append(rel)
    finally:
        for frame in stack:
            if frame[3]:
                with contextlib.suppress(OSError):
                    os.close(frame[0])
    return sorted(collected)


def _write_readonly_file(
    dir_fd: int, filename: str, data: bytes, file_mode: int
) -> None:
    """Atomically write `data` into `dir_fd/filename` with exact read-only `file_mode` (0400 or 0444)."""
    tmp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
    out_fd: int | None = None
    try:
        out_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(out_fd, view[written:])
        os.fchmod(out_fd, file_mode)
        os.fsync(out_fd)
        os.close(out_fd)
        out_fd = None
        os.rename(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except BaseException:
        if out_fd is not None:
            os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise


def _clean_kv_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text)
    return "".join(
        ch
        for ch in norm
        if ch in ("\n", "\r", "\t") or unicodedata.category(ch) not in _INVISIBLE_CATS
    ).strip()


def _walk_json_strings(node: Any, secret_key_context: bool = False) -> Iterable[str]:
    if isinstance(node, str):
        yield node
        if secret_key_context:
            cleaned = _clean_kv_text(node)
            for tok in dict.fromkeys(_KV_VALUE_TOKEN_RE.findall(cleaned)):
                yield f"secret={tok}"
    elif isinstance(node, dict):
        for k, v in node.items():
            next_secret_ctx = secret_key_context
            if isinstance(k, str):
                yield k
                if not next_secret_ctx and _SECRET_KEY_RE.search(_clean_kv_text(k)):
                    next_secret_ctx = True
            yield from _walk_json_strings(v, next_secret_ctx)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_json_strings(item, secret_key_context)


def _scan_json_item_dlp(
    item: dict[str, Any],
    *,
    deny_terms: Sequence[str],
    allow_terms: Iterable[str],
    redact_private: bool,
) -> list[str]:
    """Scan one JSON object via bounded 64 KiB StreamRedactor batches + serialized JSON scan."""
    classes: set[str] = set()
    redactor = StreamRedactor(
        deny_terms=deny_terms,
        allow_terms=allow_terms,
        redact_private=redact_private,
    )
    batch: list[str] = []
    batch_chars = 0
    for piece in _walk_json_strings(item):
        if not piece:
            continue
        batch.append(piece)
        batch_chars += len(piece) + 1
        if batch_chars >= _SCAN_BATCH_CHARS:
            redactor.feed("\n".join(batch) + "\n")
            batch.clear()
            batch_chars = 0
    if batch:
        redactor.feed("\n".join(batch))
        batch.clear()
    redactor.flush()
    walked_summary = redactor.summary()
    if walked_summary.redacted:
        classes.update(walked_summary.classes)
    serialized_summary = scan_for_secrets(
        json.dumps(item, ensure_ascii=False),
        deny_terms=deny_terms,
        allow_terms=allow_terms,
        redact_private=redact_private,
    )
    if serialized_summary.redacted:
        classes.update(serialized_summary.classes)
    return sorted(classes)


def _read_bounded_json_array(
    json_path: Path | str, *, max_bytes: int, label: str
) -> list[dict[str, Any]]:
    raw_str = os.fspath(json_path)
    if (
        type(raw_str) is not str
        or not raw_str
        or "\x00" in raw_str
        or ".." in Path(raw_str).parts
    ):
        raise ContextIndexError(f"{label} path must not contain '..' or NUL bytes")
    path = Path(raw_str)
    dir_fd, _ = _open_trusted_dir(path.parent, create=False)
    try:
        try:
            fd = os.open(path.name, _FILE_READ_FLAGS, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ContextIndexError(
                    f"{label} path must not be a symbolic link"
                ) from None
            raise ContextIndexError(f"cannot open {label}") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ContextIndexError(f"{label} must be a regular file")
            if info.st_nlink != 1:
                raise ContextIndexError(f"{label} must not have multiple hardlinks")
            if info.st_size > max_bytes:
                raise ContextIndexError(f"{label} exceeds size limit", code=INPUT_LIMIT)
            chunks: list[bytes] = []
            total = 0
            while total <= max_bytes:
                piece = os.read(fd, min(65_536, max_bytes + 1 - total))
                if not piece:
                    break
                chunks.append(piece)
                total += len(piece)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)

    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        raise ContextIndexError(f"{label} exceeds size limit", code=INPUT_LIMIT)
    try:
        doc = _loads_strict(raw, max_bytes)
    except (ValueError, UnicodeDecodeError):
        raise ContextIndexError(f"{label} is not valid bounded JSON") from None
    if not isinstance(doc, list):
        raise ContextIndexError(f"{label} must be a JSON array of objects")
    for idx, item in enumerate(doc):
        if not isinstance(item, dict):
            raise ContextIndexError(f"{label}[{idx}] must be a JSON object")
    return doc


def _load_issues_cache(
    issues_json: Path | str,
    *,
    bundle_data_class: str,
    deny_terms: Sequence[str],
    allow_terms: Iterable[str],
    redact_private: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Load bounded regular JSON array of forge issues/PRs, enforcing data_class isolation and DLP."""
    doc = _read_bounded_json_array(
        issues_json, max_bytes=MAX_ISSUES_JSON_BYTES, label="issues-json"
    )
    bundle_rank = CLASS_RANK[bundle_data_class]
    kept: list[dict[str, Any]] = []
    skipped_dlp: list[dict[str, Any]] = []
    skipped_other: list[dict[str, Any]] = []
    for idx, item in enumerate(doc):
        raw_cls = item.get("data_class", "private")
        if type(raw_cls) is not str or raw_cls not in CLASS_RANK:
            skipped_other.append(
                {
                    "path": f"issues_cache[{idx}]",
                    "reason": "invalid-data-class",
                }
            )
            continue
        if CLASS_RANK[raw_cls] > bundle_rank:
            skipped_other.append(
                {
                    "path": f"issues_cache[{idx}]",
                    "reason": f"data-class-{raw_cls}",
                }
            )
            continue
        classes = _scan_json_item_dlp(
            item,
            deny_terms=deny_terms,
            allow_terms=allow_terms,
            redact_private=redact_private,
        )
        if classes:
            skipped_dlp.append({"path": f"issues_cache[{idx}]", "classes": classes})
        else:
            kept.append(item)
    return kept, skipped_dlp, skipped_other


def _load_memory_snapshot(
    snapshot_json: Path | str,
    *,
    bundle_data_class: str,
    deny_terms: Sequence[str],
    allow_terms: Iterable[str],
    redact_private: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Load scoped read-only memory snapshot enforcing `data_class` isolation and DLP.

    Every entry's `data_class` (defaulting fail-closed to `"private"` when omitted) must have
    `CLASS_RANK[entry_class] <= CLASS_RANK[bundle_data_class]`. Entries with unknown `data_class`
    or stricter classification are skipped with zero cross-class leakage.
    """
    doc = _read_bounded_json_array(
        snapshot_json, max_bytes=MAX_SNAPSHOT_JSON_BYTES, label="memory-snapshot"
    )
    if len(doc) > MAX_SNAPSHOT_ENTRIES:
        raise ContextIndexError(
            "memory-snapshot exceeds maximum entry count", code=INPUT_LIMIT
        )
    bundle_rank = CLASS_RANK[bundle_data_class]
    kept: list[dict[str, Any]] = []
    skipped_dlp: list[dict[str, Any]] = []
    skipped_other: list[dict[str, Any]] = []
    for idx, item in enumerate(doc):
        raw_cls = item.get("data_class", "private")
        if type(raw_cls) is not str or raw_cls not in CLASS_RANK:
            skipped_other.append(
                {
                    "path": f"memory_snapshot[{idx}]",
                    "reason": "invalid-data-class",
                }
            )
            continue
        if CLASS_RANK[raw_cls] > bundle_rank:
            skipped_other.append(
                {
                    "path": f"memory_snapshot[{idx}]",
                    "reason": f"data-class-{raw_cls}",
                }
            )
            continue
        classes = _scan_json_item_dlp(
            item,
            deny_terms=deny_terms,
            allow_terms=allow_terms,
            redact_private=redact_private,
        )
        if classes:
            skipped_dlp.append({"path": f"memory_snapshot[{idx}]", "classes": classes})
        else:
            kept.append(item)
    return kept, skipped_dlp, skipped_other


def build_bundle(
    repo_root: Path | str,
    bundle_dir: Path | str,
    *,
    swarm_id: str,
    data_class: str = "private",
    include_paths: Sequence[str] = (),
    path_policy: PathPolicy | None = None,
    dlp: DlpPolicy | None = None,
    issues_json: Path | str | None = None,
    memory_snapshot_json: Path | str | None = None,
    deny_terms: Sequence[str] = (),
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS,
    redact_private: bool = True,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    world_readable: bool = False,
    now: dt.datetime | None = None,
) -> BuildReport:
    """Build a read-only, SHA-256 content-addressed shared context bundle for a swarm."""
    clean_swarm = _validate_swarm_id(swarm_id)
    clean_class = _validate_data_class(data_class)
    if dlp is not None:
        if not isinstance(dlp, DlpPolicy):
            raise rejected("shared_index: dlp must be a DlpPolicy instance")
        dlp_floor = (
            dlp.data_class if dlp.data_class is not None else dlp.default_data_class
        )
        if CLASS_RANK[clean_class] < CLASS_RANK[dlp_floor]:
            raise rejected(
                "shared_index: bundle data_class cannot relax configured dlp policy floor"
            )
    if type(world_readable) is not bool:
        raise rejected("shared_index: world_readable must be a boolean")
    if world_readable and clean_class != "public":
        raise rejected(
            "shared_index: world_readable (0444) is only permitted for data_class=public bundles"
        )
    if world_readable and (issues_json is not None or memory_snapshot_json is not None):
        raise rejected(
            "shared_index: issues_json and memory_snapshot_json are not permitted with world_readable"
        )

    effective_path_policy = path_policy
    if dlp is not None:
        if effective_path_policy is None:
            effective_path_policy = dlp.paths
        else:
            effective_path_policy = PathPolicy(
                private_paths=tuple(
                    dict.fromkeys(
                        (*effective_path_policy.private_paths, *dlp.paths.private_paths)
                    )
                ),
                sensitive_paths=tuple(
                    dict.fromkeys(
                        (
                            *effective_path_policy.sensitive_paths,
                            *dlp.paths.sensitive_paths,
                        )
                    )
                ),
                public_paths=effective_path_policy.public_paths,
            )

    if (
        world_readable
        and (effective_path_policy is None or not effective_path_policy.configured)
        and not include_paths
    ):
        raise rejected(
            "shared_index: world_readable requires a configured PathPolicy or explicit include_paths"
        )
    if type(max_files) is not int or not (1 <= max_files <= HARD_MAX_FILES):
        raise rejected(f"shared_index: max_files must be 1..{HARD_MAX_FILES}")
    if type(max_file_bytes) is not int or not (
        1 <= max_file_bytes <= HARD_MAX_FILE_BYTES
    ):
        raise rejected(f"shared_index: max_file_bytes must be 1..{HARD_MAX_FILE_BYTES}")
    if type(max_total_bytes) is not int or not (
        1 <= max_total_bytes <= HARD_MAX_TOTAL_BYTES
    ):
        raise rejected(
            f"shared_index: max_total_bytes must be 1..{HARD_MAX_TOTAL_BYTES}"
        )

    raw_repo = os.fspath(repo_root)
    if (
        type(raw_repo) is not str
        or not raw_repo
        or "\x00" in raw_repo
        or ".." in Path(raw_repo).parts
    ):
        raise ContextIndexError(
            "repo_root must be a valid path without '..' or NUL bytes"
        )
    repo_abs = Path(raw_repo).absolute()
    raw_bundle = os.fspath(bundle_dir)
    if (
        type(raw_bundle) is not str
        or not raw_bundle
        or "\x00" in raw_bundle
        or ".." in Path(raw_bundle).parts
    ):
        raise ContextIndexError(
            "bundle output directory must not contain '..' or NUL bytes"
        )
    abs_bundle = Path(raw_bundle).absolute()
    if (
        abs_bundle == repo_abs
        or abs_bundle.is_relative_to(repo_abs)
        or repo_abs.is_relative_to(abs_bundle)
    ):
        raise rejected(
            "shared_index: bundle output directory must be outside the repository root"
        )

    repo_fd = open_dir_nofollow(repo_abs)
    if repo_fd is None:
        raise ContextIndexError(
            "repo_root must be an existing directory with no symbolic link components"
        )

    merged_deny: tuple[str, ...] = (
        tuple(dict.fromkeys((*deny_terms, *dlp.custom_terms)))
        if dlp is not None
        else tuple(deny_terms)
    )

    try:
        if include_paths:
            candidates = sorted(dict.fromkeys(include_paths))
        else:
            candidates = _walk_repo_files(repo_fd, max_files=max_files)

        file_mode = 0o444 if world_readable else 0o400
        dir_mode = 0o755 if world_readable else stat.S_IRWXU

        bundle_fd, created_leaf = _open_trusted_dir(
            abs_bundle,
            create=True,
            mode=dir_mode,
            private_only=not world_readable,
        )
        blobs_fd: int | None = None
        verified_empty = False
        created_blobs_dir = False
        written_blobs: set[str] = set()
        try:
            existing_entries = os.listdir(bundle_fd)
            if existing_entries:
                raise ContextIndexError(
                    "bundle output directory must be empty (create a fresh directory per swarm)"
                )
            verified_empty = True
            if stat.S_IMODE(os.fstat(bundle_fd).st_mode) != dir_mode:
                os.fchmod(bundle_fd, dir_mode)
            os.mkdir("blobs", dir_mode, dir_fd=bundle_fd)
            created_blobs_dir = True
            blobs_fd = os.open("blobs", _DIR_FLAGS, dir_fd=bundle_fd)
            os.fchmod(blobs_fd, dir_mode)

            indexed_files: list[dict[str, Any]] = []
            skipped_dlp: list[dict[str, Any]] = []
            skipped_other: list[dict[str, Any]] = []
            total_bytes = 0

            def _record_dlp(label: str, classes: list[str]) -> None:
                if len(skipped_dlp) < MAX_SKIPPED_DLP:
                    skipped_dlp.append({"path": label, "classes": classes})

            def _record_other(label: str, reason: str) -> None:
                if len(skipped_other) < MAX_SKIPPED_OTHER:
                    skipped_other.append({"path": label, "reason": reason})

            def _redacted_path_label(raw_label: str) -> str:
                digest12 = hashlib.sha256(
                    raw_label.encode("utf-8", "replace")
                ).hexdigest()[:12]
                return f"<redacted-path:{digest12}>"

            for rel in candidates:
                rel_str = str(rel)
                path_dlp = scan_for_secrets(
                    rel_str,
                    deny_terms=merged_deny,
                    allow_terms=allow_terms,
                    redact_private=redact_private,
                )
                if path_dlp.redacted:
                    _record_dlp(_redacted_path_label(rel_str), list(path_dlp.classes))
                    continue
                if len(indexed_files) >= max_files:
                    _record_other(rel_str, "max-files-reached")
                    continue
                confined = confine_repo_path(rel)
                if confined is None:
                    if include_paths:
                        raise ContextIndexError(
                            "explicit include path failed confinement"
                        )
                    _record_other(rel_str, "unconfined")
                    continue
                if _is_sensitive_path(confined):
                    if include_paths:
                        raise ContextIndexError(
                            "explicit include path targets sensitive path"
                        )
                    _record_other(confined, "sensitive-path")
                    continue
                if (
                    effective_path_policy is not None
                    and effective_path_policy.configured
                ):
                    cls_result = classify_path(
                        clean_class,
                        effective_path_policy,
                        confined,
                        repo_root_fd=repo_fd,
                    )
                    if (
                        not cls_result.confined
                        or CLASS_RANK[cls_result.data_class] > CLASS_RANK[clean_class]
                    ):
                        _record_other(confined, f"data-class-{cls_result.data_class}")
                        continue

                raw, skip_reason = _read_confined_repo_file(
                    repo_fd, confined, max_file_bytes
                )
                if raw is None:
                    if include_paths and skip_reason in (
                        "unconfined-or-special",
                        "not-regular-file",
                        "multi-hardlink",
                    ):
                        raise ContextIndexError(
                            f"explicit include path refused ({skip_reason})"
                        )
                    _record_other(confined, skip_reason)
                    continue
                if b"\x00" in raw:
                    _record_other(confined, "binary")
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    _record_other(confined, "non-utf8")
                    continue

                dlp_summary = scan_for_secrets(
                    text,
                    deny_terms=merged_deny,
                    allow_terms=allow_terms,
                    redact_private=redact_private,
                )
                if dlp_summary.redacted:
                    _record_dlp(confined, list(dlp_summary.classes))
                    continue

                if total_bytes + len(raw) > max_total_bytes:
                    _record_other(confined, "max-total-bytes-reached")
                    continue

                digest = hashlib.sha256(raw).hexdigest()
                if digest not in written_blobs:
                    _write_readonly_file(blobs_fd, digest, raw, file_mode)
                    written_blobs.add(digest)
                total_bytes += len(raw)
                indexed_files.append(
                    {
                        "path": confined,
                        "sha256": digest,
                        "bytes": len(raw),
                        "lines": len(text.splitlines()),
                        "symbols": _extract_symbols(confined, text),
                    }
                )

            issues_cache: list[dict[str, Any]] = []
            if issues_json is not None:
                issues_cache, issues_dlp, issues_other = _load_issues_cache(
                    issues_json,
                    bundle_data_class=clean_class,
                    deny_terms=merged_deny,
                    allow_terms=allow_terms,
                    redact_private=redact_private,
                )
                for item in issues_dlp:
                    _record_dlp(str(item["path"]), list(item["classes"]))
                for item in issues_other:
                    _record_other(str(item["path"]), str(item["reason"]))

            memory_snapshot: list[dict[str, Any]] = []
            if memory_snapshot_json is not None:
                memory_snapshot, snap_dlp, snap_other = _load_memory_snapshot(
                    memory_snapshot_json,
                    bundle_data_class=clean_class,
                    deny_terms=merged_deny,
                    allow_terms=allow_terms,
                    redact_private=redact_private,
                )
                for item in snap_dlp:
                    _record_dlp(str(item["path"]), list(item["classes"]))
                for item in snap_other:
                    _record_other(str(item["path"]), str(item["reason"]))

            repo_name_raw = repo_abs.name
            repo_name_dlp = scan_for_secrets(
                repo_name_raw,
                deny_terms=merged_deny,
                allow_terms=allow_terms,
                redact_private=redact_private,
            )
            safe_repo_name = (
                f"repo-{hashlib.sha256(repo_name_raw.encode('utf-8', 'replace')).hexdigest()[:12]}"
                if repo_name_dlp.redacted
                else repo_name_raw
            )

            stamp = (now or dt.datetime.now(dt.UTC)).isoformat()
            manifest: dict[str, Any] = {
                "v": SCHEMA_VERSION,
                "swarm_id": clean_swarm,
                "data_class": clean_class,
                "world_readable": bool(world_readable),
                "created_at": stamp,
                "repo_name": safe_repo_name,
                "file_count": len(indexed_files),
                "total_bytes": total_bytes,
                "files": indexed_files,
                "skipped_dlp": skipped_dlp,
                "skipped_other": skipped_other,
                "issues_cache": issues_cache,
                "memory_snapshot": memory_snapshot,
                "manifest_sha256": "",
            }
            manifest["manifest_sha256"] = _manifest_digest(manifest)
            manifest_bytes = (_canonical_json(manifest) + "\n").encode("utf-8")
            if len(manifest_bytes) > MAX_MANIFEST_BYTES:
                raise ContextIndexError(
                    "manifest exceeds maximum allowed size", code=INPUT_LIMIT
                )
            _write_readonly_file(bundle_fd, "manifest.json", manifest_bytes, file_mode)
            os.fsync(bundle_fd)
            return BuildReport(
                swarm_id=clean_swarm,
                data_class=clean_class,
                bundle_dir=str(abs_bundle),
                file_mode=f"0{file_mode:03o}",
                file_count=len(indexed_files),
                total_bytes=total_bytes,
                skipped_dlp_count=len(skipped_dlp),
                skipped_other_count=len(skipped_other),
                issues_count=len(issues_cache),
                snapshot_count=len(memory_snapshot),
                manifest_sha256=str(manifest["manifest_sha256"]),
            )
        except BaseException:
            if verified_empty:
                with contextlib.suppress(OSError):
                    os.unlink("manifest.json", dir_fd=bundle_fd)
                if blobs_fd is not None:
                    with contextlib.suppress(OSError):
                        for name in os.listdir(blobs_fd):
                            with contextlib.suppress(OSError):
                                os.unlink(name, dir_fd=blobs_fd)
                    os.close(blobs_fd)
                    blobs_fd = None
                if created_blobs_dir:
                    with contextlib.suppress(OSError):
                        os.rmdir("blobs", dir_fd=bundle_fd)
                with contextlib.suppress(OSError):
                    for name in os.listdir(bundle_fd):
                        with contextlib.suppress(OSError):
                            os.unlink(name, dir_fd=bundle_fd)
            os.close(bundle_fd)
            bundle_fd = -1
            if created_leaf:
                with contextlib.suppress(OSError):
                    os.rmdir(abs_bundle)
            raise
        finally:
            if blobs_fd is not None:
                os.close(blobs_fd)
            if bundle_fd >= 0:
                os.close(bundle_fd)
    finally:
        os.close(repo_fd)


def _check_readonly_stat(info: Any, *, world_readable: bool, label: str) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise BundleIntegrityError(f"{label} is not a regular file")
    if info.st_uid != os.geteuid():
        raise BundleIntegrityError(f"{label} is not owned by this user")
    if info.st_nlink != 1:
        raise BundleIntegrityError(f"{label} must not have multiple hardlinks")
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o222:
        raise BundleIntegrityError(
            f"{label} has write permission bits set (expected read-only)"
        )
    expected_mode = 0o444 if world_readable else 0o400
    if mode != expected_mode:
        raise BundleIntegrityError(
            f"{label} has mode 0{mode:03o} (expected 0{expected_mode:03o})"
        )


def _check_isolation(manifest: Mapping[str, Any], max_data_class: str | None) -> None:
    if max_data_class is None:
        return
    clean_max = _validate_data_class(max_data_class)
    bundle_cls = str(manifest["data_class"])
    if CLASS_RANK[bundle_cls] > CLASS_RANK[clean_max]:
        raise BundleIsolationError(
            f"cross-class access refused: bundle data_class={bundle_cls} exceeds allowed {clean_max}"
        )


def _read_verified_manifest(bundle_fd: int) -> dict[str, Any]:
    try:
        m_fd = os.open("manifest.json", _FILE_READ_FLAGS, dir_fd=bundle_fd)
    except FileNotFoundError:
        raise BundleIntegrityError("manifest.json is missing") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BundleIntegrityError(
                "manifest.json must not be a symbolic link"
            ) from None
        raise BundleIntegrityError("cannot open manifest.json") from None

    try:
        info = os.fstat(m_fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleIntegrityError("manifest.json is not a regular file")
        if info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise BundleIntegrityError(
                "manifest.json failed ownership or hardlink checks"
            )
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o222 or mode not in (0o400, 0o444):
            raise BundleIntegrityError(
                f"manifest.json must be read-only 0400 or 0444 (got 0{mode:03o})"
            )
        if info.st_size <= 0 or info.st_size > MAX_MANIFEST_BYTES:
            raise BundleIntegrityError("manifest.json size is out of bounds")
        raw = os.read(m_fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(m_fd)

    if len(raw) > MAX_MANIFEST_BYTES:
        raise BundleIntegrityError("manifest.json exceeds size cap")
    try:
        data = _loads_strict(raw, MAX_MANIFEST_BYTES)
    except (ValueError, UnicodeDecodeError):
        raise BundleIntegrityError("manifest.json is not valid bounded JSON") from None

    if not isinstance(data, dict) or set(data) != _MANIFEST_KEYS:
        raise BundleIntegrityError("manifest.json has invalid schema keys")
    if type(data["v"]) is not int or data["v"] != SCHEMA_VERSION:
        raise BundleIntegrityError("manifest.json has unsupported schema version")
    if type(data["swarm_id"]) is not str or not SWARM_ID_RE.fullmatch(data["swarm_id"]):
        raise BundleIntegrityError("manifest.json has invalid swarm_id")
    if type(data["data_class"]) is not str or data["data_class"] not in DATA_CLASSES:
        raise BundleIntegrityError("manifest.json has invalid data_class")
    if type(data["world_readable"]) is not bool:
        raise BundleIntegrityError("manifest.json world_readable must be boolean")
    if data["world_readable"] and data["data_class"] != "public":
        raise BundleIntegrityError("non-public bundle cannot be world-readable")
    _check_readonly_stat(
        info, world_readable=data["world_readable"], label="manifest.json"
    )

    sig = data["manifest_sha256"]
    if type(sig) is not str or not SHA256_RE.fullmatch(sig):
        raise BundleIntegrityError("manifest.json digest format is invalid")
    if not hmac.compare_digest(sig, _manifest_digest(data)):
        raise BundleIntegrityError(
            "manifest.json SHA-256 verification failed (tampered manifest)"
        )

    files = data["files"]
    if (
        not isinstance(files, list)
        or len(files) != data["file_count"]
        or len(files) > HARD_MAX_FILES
    ):
        raise BundleIntegrityError("manifest.json files list does not match file_count")
    seen_paths: set[str] = set()
    computed_bytes = 0
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != _FILE_ENTRY_KEYS:
            raise BundleIntegrityError("manifest file entry has invalid keys")
        rel = entry["path"]
        if type(rel) is not str or confine_repo_path(rel) != rel or rel in seen_paths:
            raise BundleIntegrityError(
                "manifest file entry path is invalid or duplicated"
            )
        seen_paths.add(rel)
        if type(entry["sha256"]) is not str or not SHA256_RE.fullmatch(entry["sha256"]):
            raise BundleIntegrityError("manifest sha256 invalid")
        if type(entry["bytes"]) is not int or not (
            0 <= entry["bytes"] <= HARD_MAX_FILE_BYTES
        ):
            raise BundleIntegrityError("manifest byte count invalid")
        if type(entry["lines"]) is not int or entry["lines"] < 0:
            raise BundleIntegrityError("manifest line count invalid")
        syms = entry["symbols"]
        if not isinstance(syms, list) or len(syms) > MAX_SYMBOLS_PER_FILE:
            raise BundleIntegrityError("manifest symbols list invalid")
        for sym in syms:
            if (
                not isinstance(sym, dict)
                or set(sym) != _SYMBOL_KEYS
                or type(sym["kind"]) is not str
                or type(sym["name"]) is not str
                or type(sym["line"]) is not int
                or sym["line"] < 1
            ):
                raise BundleIntegrityError("manifest symbol entry invalid")
        computed_bytes += entry["bytes"]

    if type(data["total_bytes"]) is not int or computed_bytes != data["total_bytes"]:
        raise BundleIntegrityError("manifest total_bytes mismatch")
    if (
        not isinstance(data["skipped_dlp"], list)
        or len(data["skipped_dlp"]) > MAX_SKIPPED_DLP
    ):
        raise BundleIntegrityError("manifest skipped_dlp must be a bounded list")
    for item in data["skipped_dlp"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "classes"}
            or type(item["path"]) is not str
            or not isinstance(item["classes"], list)
            or any(type(c) is not str for c in item["classes"])
        ):
            raise BundleIntegrityError("manifest skipped_dlp entry is invalid")
    if (
        not isinstance(data["skipped_other"], list)
        or len(data["skipped_other"]) > MAX_SKIPPED_OTHER
    ):
        raise BundleIntegrityError("manifest skipped_other must be a bounded list")
    for item in data["skipped_other"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "reason"}
            or type(item["path"]) is not str
            or type(item["reason"]) is not str
        ):
            raise BundleIntegrityError("manifest skipped_other entry is invalid")
    if not isinstance(data["issues_cache"], list):
        raise BundleIntegrityError("manifest issues_cache must be a list")
    bundle_rank = CLASS_RANK[data["data_class"]]
    for item in data["issues_cache"]:
        if not isinstance(item, dict):
            raise BundleIntegrityError("manifest issues_cache entry must be object")
        item_cls = item.get("data_class", "private")
        if (
            type(item_cls) is not str
            or item_cls not in CLASS_RANK
            or CLASS_RANK[item_cls] > bundle_rank
        ):
            raise BundleIsolationError(
                "manifest issues_cache contains an entry exceeding bundle data_class"
            )
    if (
        not isinstance(data["memory_snapshot"], list)
        or len(data["memory_snapshot"]) > MAX_SNAPSHOT_ENTRIES
    ):
        raise BundleIntegrityError("manifest memory_snapshot must be a bounded list")
    for item in data["memory_snapshot"]:
        if not isinstance(item, dict):
            raise BundleIntegrityError("manifest memory_snapshot entry must be object")
        item_cls = item.get("data_class", "private")
        if (
            type(item_cls) is not str
            or item_cls not in CLASS_RANK
            or CLASS_RANK[item_cls] > bundle_rank
        ):
            raise BundleIsolationError(
                "manifest memory_snapshot contains an entry exceeding bundle data_class"
            )
    if data["world_readable"] and (data["issues_cache"] or data["memory_snapshot"]):
        raise BundleIntegrityError(
            "world-readable bundle must not contain issues_cache or memory_snapshot"
        )
    return data


def _verify_all_blobs(bundle_fd: int, manifest: Mapping[str, Any]) -> None:
    world_readable = bool(manifest["world_readable"])
    expected_dir_mode = 0o755 if world_readable else 0o700
    root_info = os.fstat(bundle_fd)
    if root_info.st_uid != os.geteuid():
        raise BundleIntegrityError("bundle root directory is not owned by this user")
    root_mode = stat.S_IMODE(root_info.st_mode)
    if root_mode != expected_dir_mode:
        raise BundleIntegrityError(
            f"bundle root directory has mode 0{root_mode:03o} (expected 0{expected_dir_mode:03o})"
        )
    top_entries = set(os.listdir(bundle_fd))
    if top_entries != {"manifest.json", "blobs"}:
        raise BundleIntegrityError("unexpected extra or missing entries in bundle root")
    try:
        blobs_fd = os.open("blobs", _DIR_FLAGS, dir_fd=bundle_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise BundleIntegrityError(
                "blobs directory must not be a symbolic link or non-directory"
            ) from None
        raise BundleIntegrityError("blobs directory is missing or unreadable") from None

    try:
        b_info = os.fstat(blobs_fd)
        if b_info.st_uid != os.geteuid():
            raise BundleIntegrityError("blobs directory is not owned by this user")
        blobs_mode = stat.S_IMODE(b_info.st_mode)
        if blobs_mode != expected_dir_mode:
            raise BundleIntegrityError(
                f"blobs directory has mode 0{blobs_mode:03o} (expected 0{expected_dir_mode:03o})"
            )

        expected_digests: dict[str, int] = {}
        for entry in manifest["files"]:
            digest = str(entry["sha256"])
            size = int(entry["bytes"])
            if digest in expected_digests and expected_digests[digest] != size:
                raise BundleIntegrityError(
                    "conflicting blob sizes for identical SHA-256"
                )
            expected_digests[digest] = size

        actual_entries = set(os.listdir(blobs_fd))
        if actual_entries != set(expected_digests):
            raise BundleIntegrityError(
                "blobs directory entries do not match manifest digests"
            )

        for digest, expected_size in sorted(expected_digests.items()):
            try:
                fd = os.open(digest, _FILE_READ_FLAGS, dir_fd=blobs_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise BundleIntegrityError(
                        f"blob {digest[:12]} must not be a symbolic link"
                    ) from None
                raise BundleIntegrityError(
                    f"blob {digest[:12]} cannot be opened"
                ) from None
            try:
                info = os.fstat(fd)
                _check_readonly_stat(
                    info, world_readable=world_readable, label=f"blob {digest[:12]}"
                )
                if info.st_size != expected_size:
                    raise BundleIntegrityError(f"blob {digest[:12]} size mismatch")
                hasher = hashlib.sha256()
                total = 0
                while True:
                    chunk = os.read(fd, 65_536)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    total += len(chunk)
                    if total > expected_size:
                        raise BundleIntegrityError(
                            f"blob {digest[:12]} grew during verification"
                        )
            finally:
                os.close(fd)
            if total != expected_size or not hmac.compare_digest(
                hasher.hexdigest(), digest
            ):
                raise BundleIntegrityError(
                    f"blob {digest[:12]} SHA-256 content verification failed"
                )
    finally:
        os.close(blobs_fd)


def verify_bundle(
    bundle_dir: Path | str, *, max_data_class: str | None = None
) -> VerifyReport:
    """Verify read-only permissions, confinement, schema, isolation, manifest SHA-256, and every blob."""
    if max_data_class is not None:
        _validate_data_class(max_data_class)
    try:
        bundle_fd, _ = _open_trusted_dir(bundle_dir, create=False)
    except (ContextIndexError, FileNotFoundError) as exc:
        msg = (
            "bundle directory does not exist"
            if isinstance(exc, FileNotFoundError)
            else str(exc)
        )
        return VerifyReport(False, "", "", 0, 0, 0, 0, "", error=msg)

    try:
        manifest = _read_verified_manifest(bundle_fd)
        _check_isolation(manifest, max_data_class)
        _verify_all_blobs(bundle_fd, manifest)
        return VerifyReport(
            verified=True,
            swarm_id=str(manifest["swarm_id"]),
            data_class=str(manifest["data_class"]),
            file_count=int(manifest["file_count"]),
            total_bytes=int(manifest["total_bytes"]),
            issues_count=len(manifest["issues_cache"]),
            snapshot_count=len(manifest["memory_snapshot"]),
            manifest_sha256=str(manifest["manifest_sha256"]),
        )
    except BundleIntegrityError as exc:
        return VerifyReport(False, "", "", 0, 0, 0, 0, "", error=str(exc))
    finally:
        os.close(bundle_fd)


def load_verified_manifest(
    bundle_dir: Path | str, *, max_data_class: str | None = None
) -> dict[str, Any]:
    """Load and fully verify the bundle manifest, isolation class, and every blob."""
    if max_data_class is not None:
        _validate_data_class(max_data_class)
    try:
        bundle_fd, _ = _open_trusted_dir(bundle_dir, create=False)
    except FileNotFoundError:
        raise BundleIntegrityError("bundle directory does not exist") from None
    try:
        manifest = _read_verified_manifest(bundle_fd)
        _check_isolation(manifest, max_data_class)
        _verify_all_blobs(bundle_fd, manifest)
        return manifest
    finally:
        os.close(bundle_fd)


def read_bundle_file(
    bundle_dir: Path | str, rel_path: str, *, max_data_class: str | None = None
) -> str:
    """Read one verified file from the read-only context bundle by repo-relative path."""
    if max_data_class is not None:
        _validate_data_class(max_data_class)
    confined = confine_repo_path(rel_path)
    if confined is None:
        raise rejected("shared_index: requested path failed repo-relative confinement")
    try:
        bundle_fd, _ = _open_trusted_dir(bundle_dir, create=False)
    except FileNotFoundError:
        raise BundleIntegrityError("bundle directory does not exist") from None
    try:
        manifest = _read_verified_manifest(bundle_fd)
        _check_isolation(manifest, max_data_class)
        _verify_all_blobs(bundle_fd, manifest)
        target = next(
            (entry for entry in manifest["files"] if entry["path"] == confined), None
        )
        if target is None:
            raise ContextIndexError("path not present in context bundle")
        digest = str(target["sha256"])
        expected_size = int(target["bytes"])
        world_readable = bool(manifest["world_readable"])
        try:
            blobs_fd = os.open("blobs", _DIR_FLAGS, dir_fd=bundle_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise BundleIntegrityError(
                    "blobs directory must not be a symbolic link or non-directory"
                ) from None
            raise BundleIntegrityError(
                "blobs directory is missing or unreadable"
            ) from None
        try:
            try:
                fd = os.open(digest, _FILE_READ_FLAGS, dir_fd=blobs_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise BundleIntegrityError(
                        f"blob {digest[:12]} must not be a symbolic link"
                    ) from None
                raise BundleIntegrityError(
                    f"blob {digest[:12]} cannot be opened"
                ) from None
            try:
                info = os.fstat(fd)
                _check_readonly_stat(
                    info, world_readable=world_readable, label=f"blob {digest[:12]}"
                )
                if info.st_size != expected_size:
                    raise BundleIntegrityError("blob size mismatch")
                chunks: list[bytes] = []
                total = 0
                while True:
                    piece = os.read(fd, 65_536)
                    if not piece:
                        break
                    chunks.append(piece)
                    total += len(piece)
                    if total > expected_size:
                        raise BundleIntegrityError("blob grew during read")
            finally:
                os.close(fd)
        finally:
            os.close(blobs_fd)
        raw = b"".join(chunks)
        if total != expected_size or not hmac.compare_digest(
            hashlib.sha256(raw).hexdigest(), digest
        ):
            raise BundleIntegrityError("blob SHA-256 verification failed during read")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise BundleIntegrityError("blob is not valid UTF-8") from None
    finally:
        os.close(bundle_fd)


def search_bundle_symbols(
    bundle_dir: Path | str, query: str, *, max_data_class: str | None = None
) -> list[dict[str, Any]]:
    """Search verified symbol outlines in the context bundle by case-insensitive substring."""
    if type(query) is not str or not query.strip() or len(query) > 120:
        raise rejected("shared_index: symbol query must be 1..120 non-blank characters")
    manifest = load_verified_manifest(bundle_dir, max_data_class=max_data_class)
    needle = query.strip().casefold()
    matches: list[dict[str, Any]] = []
    for entry in manifest["files"]:
        for sym in entry["symbols"]:
            if needle in sym["name"].casefold():
                matches.append(
                    {
                        "path": entry["path"],
                        "kind": sym["kind"],
                        "name": sym["name"],
                        "line": sym["line"],
                    }
                )
    return matches


__all__ = [
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_VERIFY_FAILED",
    "HARD_MAX_FILES",
    "HARD_MAX_FILE_BYTES",
    "MAX_MANIFEST_BYTES",
    "MAX_SNAPSHOT_ENTRIES",
    "BuildReport",
    "BundleIntegrityError",
    "BundleIsolationError",
    "ContextIndexError",
    "VerifyReport",
    "build_bundle",
    "load_verified_manifest",
    "read_bundle_file",
    "search_bundle_symbols",
    "verify_bundle",
]
