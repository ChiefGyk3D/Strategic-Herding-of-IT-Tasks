#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Isolated process boundary for the local pre-PR review gate."""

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
        or info.st_mode & 0o022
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


def hook_target(args):
    payload = gate.strict_object(
        bounded(sys.stdin.fileno(), time.monotonic() + 2, 256 * 1024)
    )
    tool = payload["tool_name"]
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("missing tool")
    if tool not in ("Bash", "run_command"):
        return False, None, None, None
    fields = payload["tool_input"]
    if not isinstance(fields, dict):
        raise TypeError("invalid tool input")
    commands = [
        fields[k] for k in ("command", "CommandLine", "command_line") if k in fields
    ]
    if len(commands) != 1 or not isinstance(commands[0], str):
        raise ValueError("missing or ambiguous command")
    expected_head = expected_repo = None
    if "gh" in commands[0] and any(
        flag in commands[0] for flag in ("--head", "--repo", "-H", "-R")
    ):
        expected_head, expected_repo = worktree_identity()
    creation, target = gate.classify_pr_command(
        commands[0],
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


def run(args):
    broker = bool(args.broker) or gate.broker_mode()
    if args.record and broker:
        raise ValueError("broker mode is read-only")
    target = verified_head = verified_repo = None
    if args.hook:
        creation, target, verified_head, verified_repo = hook_target(args)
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
    if not args.record and (args.base_sha or not broker):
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
        if diff and not gate.requires_review(
            gate.parse_diff(diff), args.docs or gate.DOCS
        ):
            return gate.ReceiptVerdict(True, "Documentation only.")
    key = hashlib.sha256(base.encode()).hexdigest()
    path = args.receipts_dir / f"{commit}-{tree}-{resolved_base_sha}-{key}.json"
    policy = {
        "review_class": args.review_class,
        "required_classes": args.require or [args.review_class],
        "max_age_s": args.max_age,
        "broker": broker,
    }
    if args.record:
        receipt = gate.receipt_for_run(
            args.ledger, args.run_id, commit, tree, base, resolved_base_sha, **policy
        )
        write_receipt(path, receipt)
    return gate.verify_review_receipt(
        path, args.ledger, commit, tree, base, resolved_base_sha, **policy
    )


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ("hook", "record", "verify"):
        modes.add_argument("--" + mode, action="store_true")
    parser.add_argument("--client", choices=("antigravity", "claude", "codex"))
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--receipts-dir", type=Path, required=True)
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
    args = parser.parse_args()
    if args.hook and not args.client:
        parser.error("--hook requires --client")
    if args.record and not args.run_id:
        parser.error("--record requires --run-id")
    try:
        verdict = run(args)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        OverflowError,
        RecursionError,
        subprocess.TimeoutExpired,
    ):
        verdict = gate.ReceiptVerdict(
            False,
            "Check hook input, Git base and evidence. Record a passing review with --record --run-id ID.",
        )
    if args.hook:
        decision = "allow" if verdict.ok else "deny"
        if args.client in ("claude", "codex"):
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": verdict.reason,
                }
            }
        else:
            output = {"decision": decision}
            if not verdict.ok:
                output["reason"] = verdict.reason
        print(json.dumps(output), flush=True)
        return 0
    print(verdict.reason, file=sys.stdout if verdict.ok else sys.stderr)
    return 0 if verdict.ok else 2


if __name__ == "__main__":
    sys.exit(main())
