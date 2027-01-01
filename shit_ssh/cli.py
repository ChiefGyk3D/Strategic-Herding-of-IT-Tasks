# SPDX-License-Identifier: Apache-2.0
"""CLI entrypoint for brokered shit-ssh onboarding and troubleshooting runner."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from .audit import append_audit_event, resolve_audit_path
from .config import (
    ACCESS_MODES,
    DATA_CLASSES,
    DEFAULT_KNOWN_HOSTS_PATH,
    KEY_MODES,
    SshConfigError,
    SshTarget,
    ensure_private_dir,
    load_targets,
    locked_sidecar,
    reject_git_repo_path,
    resolve_config_path,
    save_targets,
    validate_alias,
    validate_allowed_units,
    validate_host,
    validate_port,
    validate_safe_path_string,
    validate_timeout,
    validate_user,
)
from .keys import KeyErrorPolicy, prepare_key, read_public_key
from .probes import (
    DEFAULT_JOURNAL_LINES,
    PROBES,
    ProbeError,
    build_probe_command,
    validate_exec_command,
    validate_issue,
)
from .runner import SshRunnerError, SshRunResult, authorize_write_lease, run_ssh

READ_ONLY_DISPATCH_COMMAND = "/usr/local/libexec/shit-ro-dispatch"
MAINT_DISPATCH_COMMAND = "/usr/local/libexec/shit-maint-dispatch"


def authorized_keys_options(access_mode: str = "read-only") -> str:
    """Return mode-appropriate OpenSSH forced-command authorized_keys options."""
    dispatch = (
        MAINT_DISPATCH_COMMAND
        if access_mode == "lease-gated-write"
        else READ_ONLY_DISPATCH_COMMAND
    )
    return (
        "restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,"
        f'no-pty,command="{dispatch}"'
    )


def render_remote_setup(
    alias: str,
    user: str,
    pubkey: str | None,
    *,
    access_mode: str = "read-only",
) -> str:
    """Render enterprise-portable copy-paste remote setup and rollback commands using placeholder 'host'."""
    key_placeholder = pubkey or "<PASTE_PUBLIC_KEY_LINE>"
    auth_line = f"{authorized_keys_options(access_mode)} {key_placeholder}"
    dispatch_note = (
        "#    (shit-maint-dispatch enforces the same closed maintenance allowlist on the remote host)"
        if access_mode == "lease-gated-write"
        else "#    (shit-ro-dispatch enforces the closed read-only diagnostic allowlist on the remote host)"
    )
    lines = [
        f"# Remote onboarding for alias '{alias}' (access_mode={access_mode}; replace 'host' with your target):",
        "# 1) Create an unprivileged diagnostic user (no sudo, no docker group):",
        f"ssh -t host 'sudo useradd --system --create-home --shell /bin/sh {user} && sudo install -d -m 0700 -o {user} -g {user} /home/{user}/.ssh'",
        "# 2) Install the forced-command authorized_keys entry:",
        dispatch_note,
        f"# authorized_keys line: {auth_line}",
        f"ssh -t host 'sudo tee -a /home/{user}/.ssh/authorized_keys >/dev/null && sudo chown {user}:{user} /home/{user}/.ssh/authorized_keys && sudo chmod 0600 /home/{user}/.ssh/authorized_keys' <<'EOF'\n{auth_line}\nEOF",
        "# 3) Fail-closed host-key pinning (compare against out-of-band fingerprint before appending):",
        "#    Read out-of-band on host: ssh -t host 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'",
        "#    Set EXPECTED_FP to that exact SHA256:... fingerprint, then run:",
        'TMP_KH=$(mktemp) && ssh-keyscan -t ed25519 host > "$TMP_KH" && GOT_FP=$(ssh-keygen -lf "$TMP_KH" | awk \'{print $2}\') && [ "$GOT_FP" = "$EXPECTED_FP" ] && cat "$TMP_KH" >> ~/.config/shit/ssh-known-hosts && chmod 0600 ~/.config/shit/ssh-known-hosts && rm -f "$TMP_KH" || { rm -f "$TMP_KH"; echo \'Host key fingerprint mismatch; aborted.\' >&2; exit 1; }',
        "# 4) Revoke / rollback (one-line removal of key and user):",
        f"ssh -t host 'sudo rm -f /home/{user}/.ssh/authorized_keys && sudo userdel -r {user}'",
        f"# Next required step: target '{alias}' is staged until verified. Run 'shit-ssh test {alias}' after installing the key and pinned host key to complete end-to-end verification.",
    ]
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shit-ssh",
        description="Configurable brokered SSH troubleshooting runner and onboarding wizard.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to local 0600 target config JSON (default: ~/.config/shit/ssh-targets.json).",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=None,
        help="Path to 0600 metadata-only JSONL audit log (default: ~/.local/state/shit/ssh-audit.jsonl).",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Fail fast if hardware presence/PIN or interactive prompts are required.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init",
        help="Onboard a target and create/bind its SSH key.",
        allow_abbrev=False,
    )
    p_init.add_argument(
        "alias", help="Target alias (lowercase alphanumeric, '_' or '-')."
    )
    p_init.add_argument("--host", required=True, help="Target hostname or IP address.")
    p_init.add_argument(
        "--user",
        default="ops-diag",
        help="Remote unprivileged user (default: ops-diag).",
    )
    p_init.add_argument("--port", type=int, default=22, help="SSH port (default: 22).")
    p_init.add_argument(
        "--key-mode",
        choices=sorted(KEY_MODES),
        default="fido2-sk",
        help="Key onboarding mode (default: fido2-sk).",
    )
    p_init.add_argument(
        "--key-path", type=Path, default=None, help="Explicit private key path."
    )
    p_init.add_argument(
        "--known-hosts",
        type=Path,
        default=DEFAULT_KNOWN_HOSTS_PATH,
        help="Pinned UserKnownHostsFile path.",
    )
    p_init.add_argument(
        "--resident",
        action="store_true",
        help="Pass -O resident when generating a FIDO2 ed25519-sk key.",
    )
    p_init.add_argument(
        "--access-mode",
        choices=sorted(ACCESS_MODES),
        default="read-only",
        help="Target access policy (default: read-only).",
    )
    p_init.add_argument(
        "--data-class",
        choices=sorted(DATA_CLASSES),
        default="private",
        help="Data sensitivity class (default: private).",
    )
    p_init.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="SSH command timeout in seconds (1..300).",
    )
    p_init.add_argument(
        "--lease-config",
        type=Path,
        default=None,
        help="Optional trusted shit.toml path for lease-gated-write targets.",
    )
    p_init.add_argument(
        "--unencrypted-local-key",
        action="store_true",
        help="Allow non-interactive local-ed25519 generation without a passphrase.",
    )
    p_init.add_argument(
        "--allowed-unit",
        action="append",
        default=[],
        help="Explicit unit permitted for lease-gated systemctl/service reload or restart (repeatable).",
    )
    p_init.add_argument(
        "--overwrite", action="store_true", help="Overwrite an existing alias entry."
    )

    p_list = sub.add_parser(
        "list", help="List configured SSH targets.", allow_abbrev=False
    )
    p_list.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_test = sub.add_parser(
        "test",
        help="Verify pinned key/known_hosts and run read-only uptime probe.",
        allow_abbrev=False,
    )
    p_test.add_argument("alias", help="Configured target alias.")

    p_diag = sub.add_parser(
        "diag",
        help="Run a closed-allowlist read-only diagnostic probe.",
        allow_abbrev=False,
    )
    p_diag.add_argument("alias", help="Configured target alias.")
    p_diag.add_argument(
        "probe", choices=sorted(PROBES), help="Allowed read-only diagnostic probe."
    )
    p_diag.add_argument(
        "unit",
        nargs="?",
        default=None,
        help="Systemd unit for service-status or journal.",
    )
    p_diag.add_argument(
        "--lines",
        type=int,
        default=DEFAULT_JOURNAL_LINES,
        help="Number of journal lines (1..500, default: 50).",
    )

    p_exec = sub.add_parser(
        "exec",
        help="Run a lease-gated command on a lease-gated-write target (denied on read-only targets).",
        allow_abbrev=False,
    )
    p_exec.add_argument("alias", help="Configured target alias.")
    p_exec.add_argument(
        "--issue", required=True, help="Tracking issue in OWNER/REPO#N format."
    )
    p_exec.add_argument(
        "--lease-id",
        default=None,
        help="Signed approval lease ID for ssh-write:<alias>.",
    )
    p_exec.add_argument(
        "--lease-config",
        type=Path,
        default=None,
        help="Trusted shit.toml path for lease broker.",
    )
    p_exec.add_argument("cmd", nargs="*", help="Remote command after '--'.")

    return parser


def _require_target(targets: dict[str, SshTarget], alias: str) -> SshTarget:
    validate_alias(alias)
    if alias not in targets:
        raise SshConfigError(f"unknown SSH target alias: {alias!r}")
    return targets[alias]


def _run_audited_ssh(
    *,
    action: str,
    operation: str,
    target: SshTarget,
    remote_argv: Sequence[str],
    audit_path: Path,
    ssh_bin: str,
    non_interactive: bool,
    out: TextIO,
    err: TextIO,
    stdin: TextIO | None,
    issue: str | None = None,
    lease_id: str | None = None,
) -> int:
    """Record pre-run attempt (fail-closed), execute SSH, and always record outcome without masking completed runs."""
    append_audit_event(
        audit_path,
        action=action,
        phase="attempt",
        alias=target.alias,
        status="started",
        access_mode=target.access_mode,
        data_class=target.data_class,
        key_mode=target.key_mode,
        operation=operation,
        issue=issue,
        lease_id=lease_id,
    )

    result: SshRunResult | None = None
    outcome_status = "error"
    outcome_exit: int | None = 2
    outcome_redactions: dict[str, int] | None = None
    outcome_duration: int | None = None
    outcome_reason: str | None = None
    try:
        result = run_ssh(
            target,
            remote_argv,
            ssh_bin=ssh_bin,
            non_interactive=non_interactive,
            stderr=err,
            stdin=stdin,
        )
        outcome_status = "ok" if result.returncode == 0 else "error"
        outcome_exit = result.returncode
        outcome_redactions = result.redactions
        outcome_duration = result.duration_ms
    except SshRunnerError:
        outcome_reason = "runner_error"
        raise
    finally:
        try:
            append_audit_event(
                audit_path,
                action=action,
                phase="outcome",
                alias=target.alias,
                status=outcome_status,
                access_mode=target.access_mode,
                data_class=target.data_class,
                key_mode=target.key_mode,
                operation=operation,
                issue=issue,
                lease_id=lease_id,
                exit_code=outcome_exit,
                redactions=outcome_redactions,
                duration_ms=outcome_duration,
                reason=outcome_reason,
            )
        except (SshConfigError, OSError):
            if result is not None:
                print(
                    f"WARNING: remote command completed (exit={result.returncode}) "
                    "but post-exec audit append failed; do NOT blindly retry.",
                    file=err,
                )
            else:
                print(
                    "WARNING: post-run audit outcome append failed after runner error.",
                    file=err,
                )

    if result.stdout:
        out.write(result.stdout)
    if result.stderr:
        err.write(result.stderr)
    return result.returncode


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    ssh_bin: str = "ssh",
    ssh_keygen_bin: str = "ssh-keygen",
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    config_path = resolve_config_path(args.config)
    audit_path = resolve_audit_path(args.audit_log)

    try:
        if args.command == "list":
            targets = load_targets(config_path)
            rows = [targets[k].public_summary() for k in sorted(targets)]
            if args.json:
                print(json.dumps(rows, sort_keys=True), file=out)
            else:
                if not rows:
                    print("No SSH targets configured.", file=out)
                for row in rows:
                    print(
                        f"{row['alias']}  user={row['user']}  port={row['port']}  "
                        f"key_mode={row['key_mode']}  access={row['access_mode']}  "
                        f"data_class={row['data_class']}",
                        file=out,
                    )
            return 0

        if args.command == "init":
            alias = validate_alias(args.alias)
            host = validate_host(args.host)
            user = validate_user(args.user)
            port = validate_port(args.port)
            timeout = validate_timeout(args.timeout)
            clean_cfg = validate_safe_path_string(str(config_path), "config_path")
            reject_git_repo_path(clean_cfg, "config_path")
            known_hosts_path = validate_safe_path_string(
                str(args.known_hosts.expanduser()), "--known-hosts"
            )
            reject_git_repo_path(known_hosts_path, "--known-hosts")
            lease_cfg = (
                validate_safe_path_string(
                    str(args.lease_config.expanduser()), "--lease-config"
                )
                if args.lease_config
                else None
            )
            allowed_units = validate_allowed_units(args.allowed_unit)

            cfg_dir_fd = ensure_private_dir(clean_cfg.parent)
            try:
                with locked_sidecar(cfg_dir_fd, f".{clean_cfg.name}.lock"):
                    targets = load_targets(clean_cfg)
                    if alias in targets and not args.overwrite:
                        raise SshConfigError(
                            f"target '{alias}' already exists (pass --overwrite to replace)"
                        )
                    key_path = prepare_key(
                        alias,
                        key_mode=args.key_mode,
                        key_path=args.key_path,
                        resident=args.resident,
                        non_interactive=args.non_interactive,
                        unencrypted_local_key=args.unencrypted_local_key,
                        stderr=err,
                        stdin=stdin,
                        ssh_keygen_bin=ssh_keygen_bin,
                    )
                    target = SshTarget(
                        alias=alias,
                        host=host,
                        user=user,
                        port=port,
                        key_mode=args.key_mode,
                        key_path=key_path,
                        known_hosts_path=known_hosts_path,
                        access_mode=args.access_mode,
                        data_class=args.data_class,
                        timeout_seconds=timeout,
                        resident=bool(args.resident),
                        lease_config_path=lease_cfg,
                        allowed_units=allowed_units,
                    )
                    targets[alias] = target
                    save_targets(clean_cfg, targets)
            finally:
                os.close(cfg_dir_fd)

            append_audit_event(
                audit_path,
                action="init",
                alias=alias,
                status="ok",
                access_mode=target.access_mode,
                data_class=target.data_class,
                key_mode=target.key_mode,
                operation="init",
                exit_code=0,
            )
            pubkey = read_public_key(key_path)
            print(f"Configured target '{alias}' in {clean_cfg}", file=out)
            print(
                render_remote_setup(
                    alias, user, pubkey, access_mode=target.access_mode
                ),
                file=out,
            )
            return 0

        if args.command == "test":
            targets = load_targets(config_path)
            target = _require_target(targets, args.alias)
            remote_argv = build_probe_command("uptime")
            return _run_audited_ssh(
                action="test",
                operation="uptime",
                target=target,
                remote_argv=remote_argv,
                audit_path=audit_path,
                ssh_bin=ssh_bin,
                non_interactive=args.non_interactive,
                out=out,
                err=err,
                stdin=stdin,
            )

        if args.command == "diag":
            targets = load_targets(config_path)
            target = _require_target(targets, args.alias)
            remote_argv = build_probe_command(
                args.probe, unit=args.unit, lines=args.lines
            )
            return _run_audited_ssh(
                action="diag",
                operation=args.probe,
                target=target,
                remote_argv=remote_argv,
                audit_path=audit_path,
                ssh_bin=ssh_bin,
                non_interactive=args.non_interactive,
                out=out,
                err=err,
                stdin=stdin,
            )

        if args.command == "exec":
            targets = load_targets(config_path)
            target = _require_target(targets, args.alias)
            issue = validate_issue(args.issue)
            raw_cmd = list(args.cmd)
            if raw_cmd and raw_cmd[0] == "--":
                raw_cmd = raw_cmd[1:]

            if target.access_mode != "lease-gated-write":
                append_audit_event(
                    audit_path,
                    action="exec",
                    alias=target.alias,
                    status="denied",
                    access_mode=target.access_mode,
                    data_class=target.data_class,
                    key_mode=target.key_mode,
                    operation="blocked-command",
                    issue=issue,
                    lease_id=args.lease_id,
                    exit_code=3,
                    reason="read_only_target",
                )
                print(
                    f"shit-ssh: exec denied on read-only target '{target.alias}'. "
                    "Hand off privileged changes to the operator via: ssh -t host 'sudo ...'",
                    file=err,
                )
                return 3

            try:
                remote_argv = validate_exec_command(
                    raw_cmd, allowed_units=target.allowed_units
                )
            except ProbeError as exc:
                append_audit_event(
                    audit_path,
                    action="exec",
                    alias=target.alias,
                    status="denied",
                    access_mode=target.access_mode,
                    data_class=target.data_class,
                    key_mode=target.key_mode,
                    operation="blocked-command",
                    issue=issue,
                    lease_id=args.lease_id,
                    exit_code=3,
                    reason="command_blocked",
                )
                print(f"shit-ssh: {exc}", file=err)
                return 3

            validated_op = remote_argv[0]
            try:
                authorize_write_lease(
                    target,
                    issue=issue,
                    lease_id=args.lease_id,
                    lease_config_path=args.lease_config,
                )
            except SshRunnerError as exc:
                append_audit_event(
                    audit_path,
                    action="exec",
                    alias=target.alias,
                    status="denied",
                    access_mode=target.access_mode,
                    data_class=target.data_class,
                    key_mode=target.key_mode,
                    operation=validated_op,
                    issue=issue,
                    lease_id=args.lease_id,
                    exit_code=4,
                    reason="lease_denied",
                )
                print(f"shit-ssh: {exc}", file=err)
                return 4

            return _run_audited_ssh(
                action="exec",
                operation=validated_op,
                target=target,
                remote_argv=remote_argv,
                audit_path=audit_path,
                ssh_bin=ssh_bin,
                non_interactive=args.non_interactive,
                out=out,
                err=err,
                stdin=stdin,
                issue=issue,
                lease_id=args.lease_id,
            )

        return 2
    except (SshConfigError, KeyErrorPolicy, ProbeError, SshRunnerError, OSError) as exc:
        print(f"shit-ssh: {exc}", file=err)
        return 2
