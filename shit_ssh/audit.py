# SPDX-License-Identifier: Apache-2.0
"""Metadata-only 0600 JSONL audit log for shit-ssh (never logs secrets, PINs, or raw output)."""

from __future__ import annotations

import json
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import (
    OWNER_FILE_MODE,
    SshConfigError,
    ensure_private_dir,
    locked_sidecar,
    reject_git_repo_path,
    validate_safe_path_string,
)

DEFAULT_AUDIT_LOG_PATH = Path.home() / ".local" / "state" / "shit" / "ssh-audit.jsonl"
SAFE_LEASE_ID_RE = re.compile(r"^[a-f0-9]{32}$")
INVALID_LEASE_ID_LABEL = "invalid-lease-id"

_APPEND_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC


def sanitize_lease_id(lease_id: str | None) -> str | None:
    """Return lease_id only if it matches strict 32-char lowercase hex; otherwise fixed constant."""
    if lease_id is None:
        return None
    if isinstance(lease_id, str) and SAFE_LEASE_ID_RE.fullmatch(lease_id):
        return lease_id
    return INVALID_LEASE_ID_LABEL


def resolve_audit_path(override: Path | str | None = None) -> Path:
    if override is not None:
        return Path(override).expanduser()
    env_val = os.environ.get("SHIT_SSH_AUDIT_LOG", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return DEFAULT_AUDIT_LOG_PATH


def append_audit_event(
    audit_path: Path,
    *,
    action: str,
    alias: str,
    status: str,
    phase: str | None = None,
    access_mode: str = "",
    data_class: str = "",
    key_mode: str = "",
    operation: str = "",
    issue: str | None = None,
    lease_id: str | None = None,
    exit_code: int | None = None,
    redactions: dict[str, int] | None = None,
    duration_ms: int | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    """Append one metadata-only JSONL record under a bounded flock to the 0600 audit log."""
    clean = validate_safe_path_string(str(audit_path), "audit_log")
    reject_git_repo_path(clean, "audit_log")
    dir_fd = ensure_private_dir(clean.parent)
    record: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "action": action,
        "alias": alias,
        "status": status,
        "access_mode": access_mode,
        "data_class": data_class,
        "key_mode": key_mode,
        "operation": operation,
    }
    if phase is not None:
        record["phase"] = phase
    if issue is not None:
        record["issue"] = issue
    clean_lease_id = sanitize_lease_id(lease_id)
    if clean_lease_id is not None:
        record["lease_id"] = clean_lease_id
    if exit_code is not None:
        record["exit_code"] = exit_code
    if redactions is not None:
        record["redactions"] = dict(sorted(redactions.items()))
    if duration_ms is not None:
        record["duration_ms"] = duration_ms
    if reason is not None:
        record["reason"] = reason

    line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )
    fd: int | None = None
    try:
        with locked_sidecar(dir_fd, f".{clean.name}.lock"):
            fd = os.open(clean.name, _APPEND_FLAGS, OWNER_FILE_MODE, dir_fd=dir_fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise SshConfigError(
                    f"audit log must be a regular single-link file: {clean}"
                )
            if info.st_uid != os.geteuid():
                raise SshConfigError(
                    f"audit log must be owned by current user: {clean}"
                )
            if stat.S_IMODE(info.st_mode) != OWNER_FILE_MODE:
                os.fchmod(fd, OWNER_FILE_MODE)
            view = memoryview(line)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dir_fd)
    return record
