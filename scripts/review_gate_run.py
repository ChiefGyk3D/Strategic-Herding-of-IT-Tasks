#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Isolated process boundary for the local pre-PR review gate, Stage-2 frameworks, denial breaker, and approval broker."""

import argparse
import hashlib
import json
import os
import select
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if not sys.flags.isolated:
    sys.exit("Use /usr/bin/python3 -I to run the review gate.")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import approval_broker_run
from shit import approvalbroker as broker_mod
from shit import denialbreaker, frameworks, trust
from shit import review_gate as gate


def bounded(fd, deadline, limit=gate.MIB):
    result = bytearray()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError
            try:
                chunk = os.read(fd, min(65536, limit + 1 - len(result)))
            except BlockingIOError:
                continue
            if not chunk:
                return bytes(result)
            result.extend(chunk)
            if len(result) > limit:
                raise ValueError("size limit exceeded")
    finally:
        os.set_blocking(fd, blocking)


def trusted_git():
    binary = Path("/usr/bin/git")
    for path in (*binary.parents, binary):
        info = path.lstat()
        # A read-only system mount can expose unmapped owners in a user namespace.
        if (
            info.st_mode & 0o022
            or (info.st_uid != 0 and not os.statvfs(path).f_flag & os.ST_RDONLY)
            or not (stat.S_ISREG if path == binary else stat.S_ISDIR)(info.st_mode)
        ):
            raise ValueError("untrusted Git installation")
    if not os.access(binary, os.X_OK):
        raise ValueError("missing Git executable")
    return binary


def git(*args, optional=False):
    deadline = time.monotonic() + 10
    env = {
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
    }
    with subprocess.Popen(
        [trusted_git(), "--no-pager", "-c", "core.fsmonitor=false", *args],
        shell=False,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            data = bounded(proc.stdout.fileno(), deadline)
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
            if rc:
                if optional and rc > 0:
                    return b""
                raise ValueError("Git failed")
            return data
        finally:
            if proc.poll() is None:
                proc.kill()


def worktree_identity():
    raw_head = git("symbolic-ref", "--quiet", "HEAD", optional=True).strip()
    if not raw_head.startswith(b"refs/heads/"):
        return None, None
    try:
        expected_head = raw_head.removeprefix(b"refs/heads/").decode("utf-8")
    except UnicodeDecodeError:
        return None, None
    if not expected_head:
        return None, None
    raw_fetch = git("config", "--get-all", "-z", "remote.origin.url", optional=True)
    if not raw_fetch or not raw_fetch.endswith(b"\0"):
        return None, None
    raw_push = git("config", "--get-all", "-z", "remote.origin.pushurl", optional=True)
    if raw_push and not raw_push.endswith(b"\0"):
        return None, None
    try:
        fetch_urls = [
            entry.decode("utf-8").strip()
            for entry in raw_fetch[:-1].split(b"\0")
            if entry.strip()
        ]
        push_urls = (
            [
                entry.decode("utf-8").strip()
                for entry in raw_push[:-1].split(b"\0")
                if entry.strip()
            ]
            if raw_push
            else []
        )
    except UnicodeDecodeError:
        return None, None
    expected_repo = None
    if len(fetch_urls) == 1:
        try:
            fetch_repo = gate.parse_remote_repo(fetch_urls[0])
            if not push_urls or (
                len(push_urls) == 1
                and gate.parse_remote_repo(push_urls[0]) == fetch_repo
            ):
                expected_repo = fetch_repo
        except ValueError:
            expected_repo = None
    if expected_repo is None:
        return None, None
    return expected_head, expected_repo


def resolve_default_base(configured_base):
    if configured_base is not None:
        return gate.checked_base(configured_base)
    origin_head = git(
        "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD", optional=True
    ).strip()
    if origin_head:
        if origin_head != b"refs/remotes/origin/main":
            return None
        return "main"
    if git("config", "--get-all", "-z", "remote.origin.url", optional=True).strip():
        return None
    return "main"


def write_receipt(path, receipt):
    data = json.dumps(receipt, sort_keys=True).encode()
    if len(data) > gate.MIB // 4:
        raise ValueError("oversize receipt")
    if ".." in path.parts or path.parent.resolve() != path.parent.absolute():
        raise ValueError("unsafe receipts directory")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.parent.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or trust.unsafe_write(info)
    ):
        raise ValueError("unsafe receipts directory")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _extract_session_id(payload):
    for key in ("session_id", "sessionId", "conversation_id"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _extract_shell_command(payload):
    tool = payload["tool_name"]
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("missing tool")
    fields = payload["tool_input"]
    if not isinstance(fields, dict):
        if tool in ("Bash", "run_command"):
            raise TypeError("invalid tool input")
        return None, None
    commands = [
        fields[k] for k in ("command", "CommandLine", "command_line") if k in fields
    ]
    if tool in ("Bash", "run_command"):
        if len(commands) != 1 or not isinstance(commands[0], str):
            raise ValueError("missing or ambiguous command")
        return commands[0], fields
    if not commands:
        return None, None
    if len(commands) != 1 or not isinstance(commands[0], str):
        raise ValueError("ambiguous or invalid command field")
    return commands[0], fields


def _classify_hook_payload(payload, args):
    command, fields = _extract_shell_command(payload)
    if command is None:
        return False, None, None, None
    expected_head = expected_repo = None
    if "gh" in command and any(
        flag in command for flag in ("--head", "--repo", "-H", "-R")
    ):
        expected_head, expected_repo = worktree_identity()
    creation, target = gate.classify_pr_command(
        command,
        args.pattern,
        expected_head=expected_head,
        expected_repo=expected_repo,
    )
    if not creation:
        return False, None, None, None
    for cwd in (
        payload.get("Cwd"),
        payload.get("cwd"),
        payload.get("workdir"),
        payload.get("working_directory"),
        payload.get("workingDirectory"),
        fields.get("Cwd"),
        fields.get("cwd"),
        fields.get("workdir"),
        fields.get("working_directory"),
        fields.get("workingDirectory"),
    ):
        if cwd is not None and not Path(cwd).samefile(Path.cwd()):
            raise ValueError("different working directory")
    return creation, target, expected_head, expected_repo


def _resolve_required_frameworks(entries, args):
    enabled = tuple(args.enable_framework) if args.enable_framework else None
    extra_rules = (
        gate.parse_extra_framework_rules(args.extra_framework_rule)
        if args.extra_framework_rule
        else None
    )
    req = set(
        gate.required_frameworks_for_diff(
            entries, enabled=enabled, extra_rules=extra_rules
        )
    )
    if args.require_framework:
        for fw in args.require_framework:
            if fw not in frameworks.FRAMEWORKS:
                raise ValueError(f"unknown framework: {fw}")
            req.add(fw)
    return tuple(fw for fw in frameworks.FRAMEWORKS if fw in req)


def _check_approval_broker(
    args, *, commit, tree, base, resolved_base_sha, payload=None
):
    policy_path = args.approval_broker_policy or args.approval_broker_user_policy
    if policy_path is None and args.approval_broker_socket is None:
        return gate.ReceiptVerdict(True, "")
    action_body = {
        "action": "pr-create",
        "base_ref": base,
        "base_sha": resolved_base_sha,
        "commit_sha": commit,
        "tree_sha": tree,
    }
    if isinstance(payload, dict):
        action_body["tool_name"] = payload.get("tool_name")
        action_body["tool_input"] = payload.get("tool_input")
    action_payload = json.dumps(
        action_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    if len(action_payload.encode("utf-8")) > broker_mod.MAX_TEXT_BYTES:
        return gate.ReceiptVerdict(
            False, "Approval broker denied PR creation (request-too-large)."
        )
    client = args.client or "review-gate"
    if policy_path is not None:
        policy = broker_mod.load_policy(
            policy_path,
            allow_user_owned=args.approval_broker_user_policy is not None,
            min_floor="broker",
        )
        decision = broker_mod.evaluate_broker_gate(
            policy,
            route=args.approval_broker_route,
            model=args.approval_broker_model,
            action="pr-create",
            prompt=action_payload,
            client=client,
            task="pr-create",
            require_always=True,
            transport_fn=approval_broker_run.send_body_with_policy,
        )
    else:
        expected_uid = (
            None if args.approval_broker_no_uid_check else args.approval_broker_uid
        )
        decision = approval_broker_run.request_action_approval(
            action_payload=action_payload,
            route=args.approval_broker_route,
            model=args.approval_broker_model,
            client=client,
            task="pr-create",
            socket_path=args.approval_broker_socket,
            timeout=args.approval_broker_timeout,
            expected_uid=expected_uid,
            expected_peer_uid=args.approval_broker_peer_uid,
            expected_peer_user=args.approval_broker_peer_user,
        )
    if decision.approved:
        return gate.ReceiptVerdict(True, "")
    return gate.ReceiptVerdict(
        False, f"Approval broker denied PR creation ({decision.code})."
    )


def _breaker_active(args):
    return (
        args.denial_breaker_dir is not None
        or args.denial_breaker_mode is not None
        or bool(os.environ.get(denialbreaker.ENV_PREFIX, "").strip())
    )


def _run_core(args, payload=None):
    broker = bool(args.broker) or gate.broker_mode()
    if args.record and broker:
        raise ValueError("broker mode is read-only")
    target = verified_head = verified_repo = None
    if args.hook:
        if payload is None:
            payload = gate.strict_object(
                bounded(sys.stdin.fileno(), time.monotonic() + 2, 256 * 1024)
            )
        creation, target, verified_head, verified_repo = _classify_hook_payload(
            payload, args
        )
        if not creation:
            return gate.ReceiptVerdict(True, "No PR creation.")
    strict = broker or args.strict_base or args.base_sha is not None
    if target is not None and not strict and args.base is None:
        base = gate.checked_base(target)
    else:
        configured_base = resolve_default_base(args.base)
        if configured_base is None:
            return gate.ReceiptVerdict(
                False,
                "Specify --base explicitly when refs/remotes/origin/HEAD is unset or differs from main.",
            )
        base = gate.checked_base(target) if target is not None else configured_base
        if base != configured_base and strict:
            return gate.ReceiptVerdict(
                False, "PR target differs from the configured base."
            )
    diff_base = base
    if args.base_sha is not None:
        if not gate._SHA_RE.fullmatch(args.base_sha):
            raise ValueError("invalid base sha")
        diff_base = args.base_sha
    elif not base.startswith(("origin/", "refs/")):
        if git(
            "rev-parse",
            "--verify",
            "--quiet",
            f"refs/remotes/origin/{base}",
            optional=True,
        ):
            diff_base = f"refs/remotes/origin/{base}"
    resolved_base_sha = (
        git("rev-parse", "--verify", f"{diff_base}^{{commit}}").decode().strip()
    )
    commit = git("rev-parse", "--verify", "HEAD").decode().strip()
    tree = git("rev-parse", "--verify", "HEAD^{tree}").decode().strip()
    if verified_head is not None or verified_repo is not None:
        current_head, current_repo = worktree_identity()
        if (current_head, current_repo) != (verified_head, verified_repo):
            raise ValueError("worktree identity changed")

    diff = git(
        "diff",
        "--raw",
        "-z",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=none",
        "--merge-base",
        resolved_base_sha,
        "HEAD",
        "--",
    )
    if (
        git("rev-parse", "--verify", "HEAD").decode().strip() != commit
        or git("rev-parse", "--verify", "HEAD^{tree}").decode().strip() != tree
    ):
        raise ValueError("HEAD changed")
    diff_entries = gate.parse_diff(diff) if diff else []
    req_frameworks = _resolve_required_frameworks(diff_entries, args)
    explicit_stage2_override = bool(args.require_framework) or (
        bool(args.extra_framework_rule) and req_frameworks != ("CIA",)
    )
    docs_only_allowed = (
        not args.record
        and not explicit_stage2_override
        and (args.base_sha is not None or not broker)
    )
    if (
        docs_only_allowed
        and diff
        and not gate.requires_review(diff_entries, args.docs or gate.DOCS)
    ):
        if args.prompt:
            return {
                "docs_only": True,
                "required_frameworks": [],
                "prompt": "",
            }
        if args.hook:
            broker_verdict = _check_approval_broker(
                args,
                commit=commit,
                tree=tree,
                base=base,
                resolved_base_sha=resolved_base_sha,
                payload=payload,
            )
            if not broker_verdict.ok:
                return broker_verdict
        return gate.ReceiptVerdict(True, "Documentation only.")

    if args.prompt:
        if not diff_entries:
            raise ValueError("no changed paths for framework prompt")
        enabled = tuple(args.enable_framework) if args.enable_framework else None
        extra_rules = (
            gate.parse_extra_framework_rules(args.extra_framework_rule)
            if args.extra_framework_rule
            else None
        )
        changed_paths = list(
            dict.fromkeys(entry.path for entry in diff_entries if entry.path)
        )
        prompt_text = frameworks.format_framework_prompt(
            changed_paths,
            enabled=enabled,
            extra_rules=extra_rules,
            extra_required=tuple(args.require_framework)
            if args.require_framework
            else None,
        )
        return {
            "docs_only": False,
            "required_frameworks": list(req_frameworks),
            "prompt": prompt_text,
        }

    key = hashlib.sha256(base.encode()).hexdigest()
    path = args.receipts_dir / f"{commit}-{tree}-{resolved_base_sha}-{key}.json"
    policy = {
        "review_class": args.review_class,
        "required_classes": args.require or [args.review_class],
        "max_age_s": args.max_age,
        "broker": broker,
        "required_frameworks": req_frameworks,
        "approved_waivers": tuple(args.approve_waiver) if args.approve_waiver else None,
    }
    if args.record:
        receipt = gate.receipt_for_run(
            args.ledger, args.run_id, commit, tree, base, resolved_base_sha, **policy
        )
        write_receipt(path, receipt)
    verdict = gate.verify_review_receipt(
        path, args.ledger, commit, tree, base, resolved_base_sha, **policy
    )
    if verdict.ok and args.hook:
        broker_verdict = _check_approval_broker(
            args,
            commit=commit,
            tree=tree,
            base=base,
            resolved_base_sha=resolved_base_sha,
            payload=payload,
        )
        if not broker_verdict.ok:
            return broker_verdict
    return verdict


def run(args):
    if args.breaker_reset:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return gate.ReceiptVerdict(
                False,
                "Denial circuit breaker reset requires an interactive human TTY.",
            )
        folder = denialbreaker.state_folder(
            os.environ, override=args.denial_breaker_dir
        )
        if folder is None:
            return gate.ReceiptVerdict(
                False, "Denial circuit breaker state folder is unavailable."
            )
        diag = denialbreaker.reset(folder, args.session)
        if diag:
            return gate.ReceiptVerdict(
                False, f"Denial circuit breaker reset failed ({diag})."
            )
        return gate.ReceiptVerdict(True, "Denial circuit breaker reset.")

    if not args.hook or not _breaker_active(args):
        return _run_core(args)

    db_cfg = denialbreaker.parse_config(
        os.environ, mode_override=args.denial_breaker_mode
    )
    db_folder = denialbreaker.state_folder(os.environ, override=args.denial_breaker_dir)
    payload = gate.strict_object(
        bounded(sys.stdin.fileno(), time.monotonic() + 2, 256 * 1024)
    )
    session_id = _extract_session_id(payload)

    # Check breaker self-tamper / reset evasion on shell commands before checking trip state.
    try:
        shell_cmd, _ = _extract_shell_command(payload)
    except (KeyError, TypeError, ValueError):
        shell_cmd = None
    if shell_cmd is not None:
        refusal = denialbreaker.refuse_breaker_reset(shell_cmd)
        if refusal is not None:
            _, diag = denialbreaker.post_tool_record(
                db_folder, session_id, "deny", db_cfg
            )
            suffix = f" ({diag})" if diag else ""
            return gate.ReceiptVerdict(False, refusal + suffix)

    pre = denialbreaker.pre_tool_check(db_folder, session_id, db_cfg)
    if pre.refuse:
        # Own breaker refusal is never fed back into record() (own=True).
        return gate.ReceiptVerdict(False, pre.message)

    try:
        verdict = _run_core(args, payload=payload)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        OverflowError,
        RecursionError,
        subprocess.TimeoutExpired,
        broker_mod.Refusal,
    ):
        verdict = gate.ReceiptVerdict(
            False,
            "Check hook input, Git base and evidence. Record a passing review with --record --run-id ID.",
        )

    decision_str = "allow" if verdict.ok else "deny"
    force_deny, diag = denialbreaker.post_tool_record(
        db_folder, session_id, decision_str, db_cfg
    )
    if force_deny:
        return gate.ReceiptVerdict(
            False,
            f"Denial circuit breaker: state persistence failed in enforce mode ({diag}); call refused.",
        )
    if not verdict.ok and diag:
        return gate.ReceiptVerdict(False, f"{verdict.reason} ({diag})")
    return verdict


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ("hook", "record", "verify", "prompt", "breaker-reset"):
        modes.add_argument("--" + mode, action="store_true")
    parser.add_argument("--client", choices=("antigravity", "claude", "codex"))
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--receipts-dir", type=Path)
    parser.add_argument(
        "--base",
        default=None,
        help="PR base branch (defaults to main when refs/remotes/origin/HEAD points to main or no origin remote exists).",
    )
    parser.add_argument("--base-sha")
    parser.add_argument(
        "--strict-base",
        action="store_true",
        help="Require explicit targets to match --base (automatic with --broker or --base-sha).",
    )
    parser.add_argument("--run-id")
    parser.add_argument("--review-class", default="security")
    parser.add_argument("--require", action="append")
    parser.add_argument("--docs", action="append")
    parser.add_argument("--pattern", action="append", default=[])
    parser.add_argument("--max-age", type=int, default=86400)
    parser.add_argument("--broker", action="store_true")

    # Stage-2 multi-framework options (SHIT #432).
    parser.add_argument("--enable-framework", action="append")
    parser.add_argument("--extra-framework-rule", action="append")
    parser.add_argument("--require-framework", action="append")
    parser.add_argument("--approve-waiver", action="append")

    # Denial circuit breaker options (SHIT #320 / #432).
    parser.add_argument("--denial-breaker-dir", type=Path, default=None)
    parser.add_argument(
        "--denial-breaker-mode", choices=denialbreaker.MODES, default=None
    )
    parser.add_argument("--session", default="")

    # Approval broker options (SHIT #294 / #334 / #432).
    parser.add_argument("--approval-broker-socket", type=Path, default=None)
    parser.add_argument("--approval-broker-policy", type=Path, default=None)
    parser.add_argument("--approval-broker-user-policy", type=Path, default=None)
    parser.add_argument("--approval-broker-uid", type=int, default=0)
    parser.add_argument("--approval-broker-no-uid-check", action="store_true")
    parser.add_argument("--approval-broker-peer-uid", type=int, default=None)
    parser.add_argument(
        "--approval-broker-peer-user", default=broker_mod.DEFAULT_PEER_USER
    )
    parser.add_argument("--approval-broker-route", default="pr-create")
    parser.add_argument("--approval-broker-model", default="review-gate")
    parser.add_argument(
        "--approval-broker-timeout",
        type=float,
        default=broker_mod.DEFAULT_TIMEOUT_SECONDS,
    )

    args = parser.parse_args()
    if args.hook and not args.client:
        parser.error("--hook requires --client")
    if args.record and not args.run_id:
        parser.error("--record requires --run-id")
    if args.breaker_reset and not args.session:
        parser.error("--breaker-reset requires --session")
    if (args.hook or args.record or args.verify) and (
        args.ledger is None or args.receipts_dir is None
    ):
        parser.error("--ledger and --receipts-dir are required")
    if args.approval_broker_policy and args.approval_broker_user_policy:
        parser.error(
            "use either --approval-broker-policy or --approval-broker-user-policy"
        )
    if args.approval_broker_socket and (
        args.approval_broker_policy or args.approval_broker_user_policy
    ):
        parser.error(
            "use either --approval-broker-socket or an approval broker policy file"
        )

    try:
        result = run(args)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        OverflowError,
        RecursionError,
        subprocess.TimeoutExpired,
        broker_mod.Refusal,
    ):
        if args.prompt:
            print(
                json.dumps(
                    {
                        "cleared": False,
                        "reason": "Unable to compute framework prompt from current diff.",
                    }
                ),
                file=sys.stderr,
            )
            return 2
        result = gate.ReceiptVerdict(
            False,
            "Check hook input, Git base and evidence. Record a passing review with --record --run-id ID.",
        )

    if args.prompt:
        if isinstance(result, dict):
            print(json.dumps(result, sort_keys=True), flush=True)
            return 0
        print(result.reason, file=sys.stderr)
        return 2

    if args.hook:
        decision = "allow" if result.ok else "deny"
        if args.client in ("claude", "codex"):
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": result.reason,
                }
            }
        else:
            output = {"decision": decision}
            if not result.ok:
                output["reason"] = result.reason
        print(json.dumps(output), flush=True)
        return 0
    print(result.reason, file=sys.stdout if result.ok else sys.stderr)
    return 0 if result.ok else 2


if __name__ == "__main__":
    sys.exit(main())
