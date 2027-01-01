# SPDX-License-Identifier: Apache-2.0
"""Hardened SSH subprocess runner with bounded streaming I/O, DLP redaction, FIDO2 UX, and lease checks."""

from __future__ import annotations

import contextlib
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from shit import stdout_dlp

from .config import SshConfigError, SshTarget, open_owner_file_readonly
from .keys import (
    FIDO2_PRESENCE_PROMPT,
    KeyErrorPolicy,
    clean_subprocess_env,
    is_interactive_tty,
    resolve_trusted_binary,
    validate_existing_key_path,
)
from .probes import format_remote_command

MAX_OUTPUT_BYTES = 1_048_576
READ_CHUNK_BYTES = 8192
SSH_CONNECT_TIMEOUT = 10


class SshRunnerError(RuntimeError):
    """Raised when SSH execution is denied, misconfigured, exceeds output cap, or times out."""


@dataclass(frozen=True)
class SshRunResult:
    """Scrubbed result of a brokered SSH invocation."""

    returncode: int
    stdout: str
    stderr: str
    redactions: dict[str, int]
    duration_ms: int
    argv: tuple[str, ...]


def validate_known_hosts(path: Path) -> Path:
    """Verify pinned known_hosts file exists, is regular, non-symlink, and owner-only."""
    fd, _ = open_owner_file_readonly(path, allow_read_only_mode=True)
    os.close(fd)
    return path


def build_ssh_argv(
    target: SshTarget,
    remote_argv: Sequence[str],
    *,
    ssh_bin: str = "ssh",
    non_interactive: bool = False,
) -> list[str]:
    """Build the hardened OpenSSH argv list with zero shell=True and strict pinning."""
    remote_cmd = format_remote_command(remote_argv)
    return [
        ssh_bin,
        "-F",
        os.devnull,
        "-T",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={target.known_hosts_path}",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
        "-o",
        "BatchMode=yes" if non_interactive else "BatchMode=no",
        "-i",
        str(target.key_path),
        "-p",
        str(target.port),
        "--",
        f"{target.user}@{target.host}",
        remote_cmd,
    ]


def authorize_write_lease(
    target: SshTarget,
    *,
    issue: str,
    lease_id: str | None,
    lease_config_path: Path | None = None,
    broker_call: Callable[[dict[str, Any], str, dict[str, Any]], dict[str, Any]]
    | None = None,
) -> dict[str, Any]:
    """Authorize a single write call via shit_lease_broker bound to issue and ssh-write:<alias>."""
    if not lease_id:
        raise SshRunnerError(
            f"lease-gated-write target '{target.alias}' requires --lease-id bound to scope 'ssh-write:{target.alias}'"
        )
    cfg_path = lease_config_path or target.lease_config_path
    if cfg_path is None:
        raise SshRunnerError(
            f"lease-gated-write target '{target.alias}' has no lease_config_path configured (pass --lease-config)"
        )
    import shit_lease_broker as broker

    try:
        cfg = broker.read_config(cfg_path, server=False)
        caller = broker.call if broker_call is None else broker_call
        return caller(
            cfg,
            "authorize",
            {
                "lease_id": lease_id,
                "scope": f"ssh-write:{target.alias}",
                "issue": issue,
                "cost_microusd": 0,
            },
        )
    except (ValueError, OSError, PermissionError, KeyError, TypeError) as exc:
        raise SshRunnerError(
            f"lease authorization denied for scope 'ssh-write:{target.alias}' on {issue}: {exc}"
        ) from None


def _merge_redactions(
    first: stdout_dlp.RedactionSummary, second: stdout_dlp.RedactionSummary
) -> dict[str, int]:
    merged: dict[str, int] = {}
    for label, count in first.counts:
        merged[label] = merged.get(label, 0) + count
    for label, count in second.counts:
        merged[label] = merged.get(label, 0) + count
    return merged


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=5)


def _read_bounded_pipes(
    proc: subprocess.Popen[bytes],
    *,
    timeout: int,
    max_output_bytes: int,
    alias: str,
) -> tuple[bytes, bytes, int]:
    """Incrementally drain stdout/stderr under a strict byte cap and monotonic deadline."""
    assert proc.stdout is not None and proc.stderr is not None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    deadline = time.monotonic() + timeout

    selector = selectors.DefaultSelector()
    try:
        selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_reap(proc)
                raise SshRunnerError(
                    f"SSH command timed out after {timeout}s on target '{alias}'"
                )
            events = selector.select(timeout=remaining)
            if not events:
                _kill_and_reap(proc)
                raise SshRunnerError(
                    f"SSH command timed out after {timeout}s on target '{alias}'"
                )
            for key, _ in events:
                fd = key.fileobj.fileno()
                budget = (max_output_bytes + 1) - total_bytes
                chunk = os.read(fd, min(READ_CHUNK_BYTES, max(1, budget)))
                if not chunk:
                    selector.unregister(key.fileobj)
                    with contextlib.suppress(OSError):
                        key.fileobj.close()
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_output_bytes:
                    _kill_and_reap(proc)
                    raise SshRunnerError(
                        f"SSH output exceeded {max_output_bytes} byte limit on target '{alias}'"
                    )
                if key.data == "stdout":
                    out_chunks.append(chunk)
                else:
                    err_chunks.append(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_and_reap(proc)
            raise SshRunnerError(
                f"SSH command timed out after {timeout}s on target '{alias}'"
            )
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_and_reap(proc)
            raise SshRunnerError(
                f"SSH command timed out after {timeout}s on target '{alias}'"
            ) from None
        return b"".join(out_chunks), b"".join(err_chunks), returncode
    finally:
        selector.close()


def run_ssh(
    target: SshTarget,
    remote_argv: Sequence[str],
    *,
    ssh_bin: str = "ssh",
    non_interactive: bool = False,
    timeout_seconds: int | None = None,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
) -> SshRunResult:
    """Execute a validated remote command over hardened SSH and scrub stdout/stderr through stdout_dlp."""
    err = sys.stderr if stderr is None else stderr

    try:
        resolved_ssh = resolve_trusted_binary(ssh_bin, default_name="ssh")
        validate_existing_key_path(target.key_path, allow_read_only=True)
        validate_known_hosts(target.known_hosts_path)
    except (SshConfigError, KeyErrorPolicy) as exc:
        raise SshRunnerError(str(exc)) from None

    if target.key_mode == "fido2-sk":
        if non_interactive or not is_interactive_tty(stdin=stdin, stderr=err):
            raise SshRunnerError(
                f"FIDO2 target '{target.alias}' requires an interactive terminal for security key presence/PIN"
            )
        print(FIDO2_PRESENCE_PROMPT, file=err, flush=True)

    if target.data_class == "private":
        print(
            f"WARNING: data_class=private target '{target.alias}' - output redacted via stdout_dlp; "
            "do not paste into public channels.",
            file=err,
            flush=True,
        )

    argv = build_ssh_argv(
        target,
        remote_argv,
        ssh_bin=resolved_ssh,
        non_interactive=non_interactive,
    )
    timeout = target.timeout_seconds if timeout_seconds is None else timeout_seconds
    env = clean_subprocess_env()
    start = time.monotonic()

    with subprocess.Popen(
        argv,
        env=env,
        start_new_session=True,
        stdin=subprocess.DEVNULL if non_interactive else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        raw_out, raw_err, returncode = _read_bounded_pipes(
            proc,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            alias=target.alias,
        )

    duration_ms = int((time.monotonic() - start) * 1000)
    out_text = raw_out.decode("utf-8", errors="replace")
    err_text = raw_err.decode("utf-8", errors="replace")

    redact_private = target.data_class == "private"
    clean_out, out_summary = stdout_dlp.redact_text(
        out_text, redact_private=redact_private
    )
    clean_err, err_summary = stdout_dlp.redact_text(
        err_text, redact_private=redact_private
    )
    redactions = _merge_redactions(out_summary, err_summary)

    return SshRunResult(
        returncode=returncode,
        stdout=clean_out,
        stderr=clean_err,
        redactions=redactions,
        duration_ms=duration_ms,
        argv=tuple(argv),
    )
