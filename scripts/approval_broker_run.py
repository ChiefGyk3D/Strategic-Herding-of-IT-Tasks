#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Isolated Unix-domain socket transport and hook runner for the approval broker (SHIT #294, #334, #432).

This script sits outside the `shit/` package so `shit/` imports zero socket or process modules
(tests/test_hostile.py H-29d / H-29f). It launches no subprocesses.

Usage:
    /usr/bin/python3 -I scripts/approval_broker_run.py --check-socket [--socket PATH]
    /usr/bin/python3 -I scripts/approval_broker_run.py --request --route ROUTE --model MODEL --prompt TEXT --client NAME
    /usr/bin/python3 -I scripts/approval_broker_run.py --hook --client {claude,codex,antigravity} --policy PATH
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pwd
import select
import socket
import struct
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shit import approvalbroker as broker
from shit import denialbreaker


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    """Return kernel-supplied (pid, uid, gid) via SO_PEERCRED for an AF_UNIX socket."""
    if sock.family != socket.AF_UNIX:
        raise OSError("peer is not a unix socket")
    return struct.unpack(
        "3i",
        sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")),
    )


def resolve_peer_uids(
    expected_uid: int | None,
    expected_peer_uid: int | None,
    expected_peer_user: str | None,
) -> frozenset[int] | None:
    """Resolve accepted SO_PEERCRED UIDs independently from the root-owned socket path owner.

    In production, the socket unit is owned by root (expected_uid=0) while the broker daemon
    runs unprivileged as `expected_peer_user` (default `shit-approval-broker`). Returns None
    only when UID checks are explicitly disabled (`expected_uid=None` and `expected_peer_uid=None`).
    """
    if expected_peer_uid is not None:
        return frozenset({expected_peer_uid})
    if expected_uid is None:
        return None
    if expected_uid != 0:
        return frozenset({expected_uid})
    if not expected_peer_user:
        return frozenset()
    try:
        return frozenset({pwd.getpwnam(expected_peer_user).pw_uid})
    except KeyError:
        return frozenset()


def send_canonical_body(
    body: bytes,
    *,
    socket_path: str | Path = broker.DEFAULT_SOCKET,
    timeout: float = broker.DEFAULT_TIMEOUT_SECONDS,
    expected_uid: int | None = 0,
    expected_peer_uid: int | None = None,
    expected_peer_user: str | None = broker.DEFAULT_PEER_USER,
    clock: Callable[[], float] = time.monotonic,
) -> broker.BrokerDecision:
    """Connect to the verified Unix-domain broker socket, check SO_PEERCRED, and send one canonical body."""
    try:
        broker.parse_request(body)
    except broker.Refusal as exc:
        return broker.BrokerDecision(False, "refused", exc.code, "request-invalid")

    try:
        verified_path = broker.verify_socket_path(
            socket_path, expected_uid=expected_uid
        )
    except FileNotFoundError:
        return broker.BrokerDecision(
            False, "unavailable", "unavailable", "socket-missing"
        )
    except (PermissionError, ValueError, OSError):
        return broker.BrokerDecision(
            False, "unavailable", "socket-untrusted", "socket-untrusted"
        )

    bounded_timeout = min(
        broker.MAX_TIMEOUT_SECONDS, max(broker.MIN_TIMEOUT_SECONDS, float(timeout))
    )
    end = clock() + bounded_timeout
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        return broker.BrokerDecision(
            False, "unavailable", "unavailable", "socket-create-failed"
        )
    try:
        left = end - clock()
        if left <= 0:
            return broker.BrokerDecision(
                False, "unavailable", "timeout", "connect-timeout"
            )
        sock.settimeout(left)
        sock.connect(verified_path)
        allowed_peer_uids = resolve_peer_uids(
            expected_uid, expected_peer_uid, expected_peer_user
        )
        if allowed_peer_uids is not None:
            _, peer_uid, _ = peer_credentials(sock)
            if peer_uid not in allowed_peer_uids:
                return broker.BrokerDecision(
                    False, "unavailable", "socket-untrusted", "peer-uid-mismatch"
                )
        remaining = end - clock()
        if remaining <= 0:
            return broker.BrokerDecision(
                False, "unavailable", "timeout", "connect-timeout"
            )
        return broker.send_request_on_socket(sock, body, timeout=remaining, clock=clock)
    except TimeoutError:
        return broker.BrokerDecision(False, "unavailable", "timeout", "socket-timeout")
    except OSError:
        return broker.BrokerDecision(
            False, "unavailable", "unavailable", "socket-connect-failed"
        )
    finally:
        sock.close()


def send_body_with_policy(
    body: bytes,
    policy: broker.BrokerPolicy,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> broker.BrokerDecision:
    """Transport adapter matching `shit.approvalbroker.evaluate_broker_gate`."""
    return send_canonical_body(
        body,
        socket_path=policy.socket_path,
        timeout=policy.timeout_seconds,
        expected_uid=policy.expected_uid,
        expected_peer_uid=policy.expected_peer_uid,
        expected_peer_user=policy.expected_peer_user,
        clock=clock,
    )


def request_approval(
    *,
    model: str,
    route: str,
    prompt: str,
    client: str,
    issue: str = "",
    task: str = "dispatch-approval",
    system: str = "",
    socket_path: str | Path = broker.DEFAULT_SOCKET,
    timeout: float = broker.DEFAULT_TIMEOUT_SECONDS,
    expected_uid: int | None = 0,
    expected_peer_uid: int | None = None,
    expected_peer_user: str | None = broker.DEFAULT_PEER_USER,
    now: dt.datetime | None = None,
    ttl_seconds: int = broker.DEFAULT_TTL_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> broker.BrokerDecision:
    """Validate, submit, and evaluate one approval broker request. Always fails closed."""
    try:
        body = broker.build_request(
            model=model,
            route=route,
            prompt=prompt,
            client=broker.sanitize_client_name(client),
            issue=issue,
            task=task,
            system=system,
            now=now,
            ttl_seconds=ttl_seconds,
        )
    except broker.Refusal as exc:
        return broker.BrokerDecision(False, "refused", exc.code, "request-invalid")
    except Exception:  # noqa: BLE001
        return broker.BrokerDecision(
            False, "unavailable", "request-error", "request-error"
        )
    return send_canonical_body(
        body,
        socket_path=socket_path,
        timeout=timeout,
        expected_uid=expected_uid,
        expected_peer_uid=expected_peer_uid,
        expected_peer_user=expected_peer_user,
        clock=clock,
    )


def request_action_approval(
    *,
    action_payload: str,
    route: str,
    model: str,
    client: str,
    task: str = "action-approval",
    issue: str = "",
    socket_path: str | Path = broker.DEFAULT_SOCKET,
    timeout: float = broker.DEFAULT_TIMEOUT_SECONDS,
    expected_uid: int | None = 0,
    expected_peer_uid: int | None = None,
    expected_peer_user: str | None = broker.DEFAULT_PEER_USER,
    now: dt.datetime | None = None,
    ttl_seconds: int = broker.DEFAULT_TTL_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> broker.BrokerDecision:
    """Submit an exact-parameter canonical action payload to the approval broker (fail-closed)."""
    if not isinstance(action_payload, str) or not action_payload:
        return broker.BrokerDecision(False, "refused", "schema", "request-invalid")
    return request_approval(
        model=model,
        route=route,
        prompt=action_payload,
        client=client,
        issue=issue,
        task=task,
        socket_path=socket_path,
        timeout=timeout,
        expected_uid=expected_uid,
        expected_peer_uid=expected_peer_uid,
        expected_peer_user=expected_peer_user,
        now=now,
        ttl_seconds=ttl_seconds,
        clock=clock,
    )


def _read_bounded_stdin(limit: int = 256 * 1024, timeout_s: float = 2.0) -> bytes:
    fd = sys.stdin.fileno()
    deadline = time.monotonic() + timeout_s
    result = bytearray()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError("stdin timeout")
            try:
                chunk = os.read(fd, min(65536, limit + 1 - len(result)))
            except BlockingIOError:
                continue
            if not chunk:
                return bytes(result)
            result.extend(chunk)
            if len(result) > limit:
                raise ValueError("stdin size limit exceeded")
    finally:
        os.set_blocking(fd, blocking)


def _check_json_depth(value: object, *, max_depth: int = broker.MAX_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("nesting depth exceeded")
        if isinstance(current, dict):
            for item in current.values():
                stack.append((item, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))


def _strict_json_object(raw: bytes) -> dict:
    def unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("duplicate key")
        return out

    def reject_const(_token):
        raise ValueError("invalid constant")

    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_const
        )
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid json") from exc
    if not isinstance(data, dict):
        raise TypeError("expected JSON object")
    _check_json_depth(data)
    return data


def _format_hook_output(client: str, ok: bool, reason: str) -> str:
    decision = "allow" if ok else "deny"
    if client in ("claude", "codex"):
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason,
                }
            }
        )
    out = {"decision": decision}
    if not ok:
        out["reason"] = reason
    return json.dumps(out)


def _extract_session_id(payload: dict) -> str | None:
    for key in ("session_id", "sessionId", "conversation_id"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return None


def _run_hook(args: argparse.Namespace) -> tuple[bool, str]:
    payload = _strict_json_object(_read_bounded_stdin())
    policy_path = args.policy or args.user_policy
    if policy_path is None:
        return False, "Approval broker hook requires --policy or --user-policy."
    policy = broker.load_policy(
        policy_path,
        allow_user_owned=args.user_policy is not None,
        min_floor=args.min_floor,
    )
    breaker_active = (
        args.denial_breaker_dir is not None
        or args.denial_breaker_mode is not None
        or bool(os.environ.get(denialbreaker.ENV_PREFIX, "").strip())
    )
    db_cfg = (
        denialbreaker.parse_config(os.environ, mode_override=args.denial_breaker_mode)
        if breaker_active
        else None
    )
    db_folder = (
        denialbreaker.state_folder(os.environ, override=args.denial_breaker_dir)
        if breaker_active
        else None
    )
    session_id = _extract_session_id(payload)

    tool = payload.get("tool_name")
    fields = payload.get("tool_input")
    if not isinstance(tool, str) or not tool.strip() or not isinstance(fields, dict):
        return False, "Malformed hook payload."

    command_vals = [
        fields[key]
        for key in ("command", "CommandLine", "command_line")
        if key in fields
    ]
    if any(not isinstance(val, str) for val in command_vals) or len(command_vals) > 1:
        return False, "Ambiguous or invalid command field in hook payload."
    command = command_vals[0] if command_vals else None

    if breaker_active and db_cfg is not None:
        if command is not None:
            reset_refusal = denialbreaker.refuse_breaker_reset(command)
            if reset_refusal is not None:
                _, diag = denialbreaker.post_tool_record(
                    db_folder, session_id, "deny", db_cfg
                )
                suffix = f" ({diag})" if diag else ""
                return False, reset_refusal + suffix
        pre = denialbreaker.pre_tool_check(db_folder, session_id, db_cfg)
        if pre.refuse:
            return False, pre.message

    cli_route = str(args.route or "").strip().lower()
    cli_model = str(args.model or "").strip().lower()
    field_route = (
        fields["route"].strip().lower() if isinstance(fields.get("route"), str) else ""
    )
    field_model = (
        fields["model"].strip().lower() if isinstance(fields.get("model"), str) else ""
    )
    tool_action = tool.strip().lower()
    field_action = (
        fields["action"].strip().lower()
        if isinstance(fields.get("action"), str)
        else ""
    )
    # Operator CLI flags and tool_name can never be suppressed by untrusted tool_input.
    gated = args.require_always or any(
        (
            policy.requires_broker(route=cli_route),
            policy.requires_broker(route=field_route),
            policy.requires_broker(model=cli_model),
            policy.requires_broker(model=field_model),
            policy.requires_broker(action=tool_action),
            policy.requires_broker(action=field_action),
        )
    )
    effective_route = (
        cli_route
        if policy.requires_broker(route=cli_route)
        else field_route
        if policy.requires_broker(route=field_route)
        else (cli_route or field_route or "hook-action")
    )
    effective_model = (
        cli_model
        if policy.requires_broker(model=cli_model)
        else field_model
        if policy.requires_broker(model=field_model)
        else (cli_model or field_model or "hook-tool")
    )
    effective_action = (
        tool_action
        if policy.requires_broker(action=tool_action)
        else (field_action or tool_action)
    )

    prompt = json.dumps(
        {"tool_name": tool, "tool_input": fields},
        sort_keys=True,
        separators=(",", ":"),
    )
    if len(prompt.encode("utf-8")) > broker.MAX_TEXT_BYTES:
        return False, "Approval broker refused (request-too-large)."

    raw_issue = fields.get("issue", "")
    if raw_issue is None:
        issue = ""
    elif not isinstance(raw_issue, str):
        return False, "Approval broker refused (invalid-issue)."
    elif len(raw_issue) > broker.MAX_ISSUE_CHARS:
        return False, "Approval broker refused (issue-too-large)."
    else:
        issue = raw_issue

    if not gated:
        decision = broker.BrokerDecision(True, "approved", "not-gated", "")
    else:
        decision = broker.evaluate_broker_gate(
            policy,
            route=effective_route,
            model=effective_model,
            action=effective_action,
            prompt=prompt,
            client=args.client,
            issue=issue,
            task=args.task,
            require_always=True,
            transport_fn=send_body_with_policy,
        )
    ok = decision.approved
    reason = (
        "Approval broker verified."
        if decision.approved and decision.code == "ok"
        else "Not gated by approval broker policy."
        if decision.approved
        else f"Approval broker refused ({decision.code})."
    )
    if breaker_active and db_cfg is not None:
        force_deny, diag = denialbreaker.post_tool_record(
            db_folder, session_id, "allow" if ok else "deny", db_cfg
        )
        if force_deny:
            return (
                False,
                f"Denial circuit breaker: state persistence failed in enforce mode ({diag}); call refused.",
            )
        if not ok and diag:
            reason = f"{reason} ({diag})"
    return ok, reason


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check-socket", action="store_true")
    modes.add_argument("--request", action="store_true")
    modes.add_argument("--hook", action="store_true")

    parser.add_argument("--socket", type=Path, default=Path(broker.DEFAULT_SOCKET))
    parser.add_argument("--policy", type=Path, default=None)
    parser.add_argument("--user-policy", type=Path, default=None)
    parser.add_argument("--expected-uid", type=int, default=0)
    parser.add_argument("--no-uid-check", action="store_true")
    parser.add_argument("--expected-peer-uid", type=int, default=None)
    parser.add_argument("--expected-peer-user", default=broker.DEFAULT_PEER_USER)
    parser.add_argument("--timeout", type=float, default=broker.DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--ttl", type=int, default=broker.DEFAULT_TTL_SECONDS)

    parser.add_argument("--client", choices=("antigravity", "claude", "codex"))
    parser.add_argument("--caller", default="shit-cli")
    parser.add_argument("--route", default="")
    parser.add_argument("--model", default="")
    parser.add_argument("--prompt", default="")
    parser.add_argument("--issue", default="")
    parser.add_argument("--task", default="dispatch-approval")
    parser.add_argument("--require-always", action="store_true")
    parser.add_argument(
        "--min-floor",
        choices=("none", "key", "broker"),
        default="broker",
    )
    parser.add_argument("--denial-breaker-dir", type=Path, default=None)
    parser.add_argument(
        "--denial-breaker-mode", choices=denialbreaker.MODES, default=None
    )

    args = parser.parse_args(argv)
    if args.policy and args.user_policy:
        parser.error("use either --policy or --user-policy, not both")
    if args.hook and not args.client:
        parser.error("--hook requires --client")
    if args.request and (not args.route or not args.model or not args.prompt):
        parser.error("--request requires --route, --model, and --prompt")

    expected_uid = None if args.no_uid_check else args.expected_uid

    if args.check_socket:
        sock_path = args.socket
        if args.policy or args.user_policy:
            try:
                pol = broker.load_policy(
                    args.policy or args.user_policy,
                    allow_user_owned=args.user_policy is not None,
                )
            except broker.Refusal as exc:
                print(
                    json.dumps({"available": False, "error": exc.code}, sort_keys=True)
                )
                return 2
            sock_path = Path(pol.socket_path)
            expected_uid = pol.expected_uid
        avail = broker.socket_available(sock_path, expected_uid=expected_uid)
        print(
            json.dumps(
                {
                    "available": avail,
                    "socket": str(sock_path),
                    "notice": broker.PARTIAL_GATE_NOTICE,
                },
                sort_keys=True,
            )
        )
        return 0 if avail else 2

    if args.request:
        decision = request_approval(
            model=args.model,
            route=args.route,
            prompt=args.prompt,
            client=args.caller,
            issue=args.issue,
            task=args.task,
            socket_path=args.socket,
            timeout=args.timeout,
            expected_uid=expected_uid,
            expected_peer_uid=args.expected_peer_uid,
            expected_peer_user=args.expected_peer_user,
            ttl_seconds=args.ttl,
        )
        print(
            json.dumps(
                {
                    "approved": decision.approved,
                    "status": decision.status,
                    "code": decision.code,
                    "diagnostic": decision.diagnostic,
                },
                sort_keys=True,
            )
        )
        return 0 if decision.approved else 2

    try:
        ok, reason = _run_hook(args)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        TimeoutError,
        RecursionError,
        OverflowError,
        broker.Refusal,
    ):
        ok, reason = False, "Approval broker hook failed closed."
    print(_format_hook_output(args.client, ok, reason), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
