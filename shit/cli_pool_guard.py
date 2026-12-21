"""CLI entry point for `shit pool-guard` (issue #351).

    shit pool-guard --config FILE [--snapshot PATH] [--highwater PATH]
        [--hook [--host-client CLIENT] | --target-pool NAME [--task-class CLASS] | --status] [--json]

Exit 0 means allow (or `--status` printed cleanly); exit 2 means deny or any error, including `--help`
in every mode, so a launcher or hook that treats exit 0 as allow cannot be bypassed by `--help`.

In `--hook` mode the PreToolUse event is read from standard input (bounded). Nothing is written to
standard output; a deny writes its sanitized reason to standard error and exits 2, which is the protocol
`scripts/failclosed_run.py` turns into a native deny for each client.
"""

from __future__ import annotations

import json
import os
import sys
import time

from . import _cli, pool_guard
from .errors import ShitError

_PROJECT_CONFIG = os.path.join(".shit", "config.toml")


def _build_parser():
    parser = _cli.SafeParser(
        prog="shit pool-guard",
        add_help=False,
        allow_abbrev=False,
        description=(
            "Check quota spread or use primary_pool and ordered spillover_pools for pace routing. "
            "Pace routing defaults to primary_pace_limit=1.0 and window_seconds=604800. "
            "Exits 0 on allow and 2 on deny (fail closed, including --help)."
        ),
    )
    parser.add_argument(
        "-h",
        "--help",
        action="store_true",
        help="show this help message and exit with status 2 (deny)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="policy file (.toml or .json with a pool_guard table); default is .shit/config.toml",
    )
    parser.add_argument(
        "--snapshot",
        default=None,
        help="read-only JSON usage snapshot; overrides snapshot_path from the policy",
    )
    parser.add_argument(
        "--highwater",
        metavar="PATH",
        help="store per-window usage peaks here, overriding highwater_path from the policy",
    )
    parser.add_argument(
        "--hook",
        action="store_true",
        help="read one PreToolUse event from standard input",
    )
    parser.add_argument(
        "--host-client",
        action="append",
        metavar="CLIENT",
        help="identify the client running --hook from the trusted hook command",
    )
    parser.add_argument(
        "--target-pool",
        default=None,
        help="check whether the named pool may receive new work",
    )
    parser.add_argument(
        "--task-class",
        default=None,
        help="task class for --target-pool (a security class is never blocked)",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="print trusted usage and configured readiness",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="write a structured JSON verdict to standard output (not with --hook)",
    )
    return parser


def _read_event(stdin) -> object:
    stream = getattr(stdin, "buffer", stdin)
    data = stream.read(pool_guard.MAX_EVENT_BYTES + 1)
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    if len(data) > pool_guard.MAX_EVENT_BYTES:
        raise pool_guard.EventError("event exceeds size limit")
    if b"\x00" in data:
        raise pool_guard.EventError("event contains forbidden characters")
    try:
        return pool_guard.parse_json(data)
    except (ValueError, UnicodeError, RecursionError):
        raise pool_guard.EventError("event is not valid JSON") from None


def _load_policy(config_path, cwd):
    if config_path is not None:
        return pool_guard.load_policy_file(config_path, cwd=cwd)
    try:
        return pool_guard.load_policy_file(_PROJECT_CONFIG, cwd=cwd, standalone=False)
    except pool_guard.PolicyError as exc:
        if exc.missing:
            raise pool_guard.PolicyError(
                "pool_guard: no policy found; pass --config FILE"
            ) from None
        raise


def _emit(result: pool_guard.Result, *, as_json: bool, out, err) -> int:
    code = pool_guard.ALLOW_EXIT if result.allowed else pool_guard.DENY_EXIT
    if as_json:
        payload = {
            "allowed": result.allowed,
            "kind": result.kind,
            "reason": result.reason,
            "target_pool": result.target,
            "suggested_pool": result.suggestion,
        }
        print(json.dumps(payload, ensure_ascii=True), file=out)
        return code
    if result.reason and result.kind in ("deny", "warn", "notice"):
        label = "" if result.kind == "deny" else f"{result.kind}: "
        print(f"pool-guard: {label}{result.reason}", file=err)
    return code


def _deny(reason: str, *, as_json: bool, out, err) -> int:
    return _emit(
        pool_guard.Result(False, "deny", pool_guard.sanitize(reason)),
        as_json=as_json,
        out=out,
        err=err,
    )


def _status(policy, usage, now, *, as_json: bool, out) -> int:
    rows = pool_guard.describe(policy, usage, now)
    if as_json:
        doc = {
            "mode": policy.mode,
            "snapshot": usage.problem or "ok",
            "pools": rows,
        }
        print(json.dumps(doc, ensure_ascii=True), file=out)
        return pool_guard.ALLOW_EXIT
    print(f"mode={policy.mode} snapshot={usage.problem or 'ok'}", file=out)
    for row in rows:
        weekly = row["weekly_used_pct"]
        short = row["short_used_pct"]
        print(
            "pool={pool} role={role} priority={priority} weekly={weekly} short={short} state={state}".format(
                pool=row["pool"],
                role=row["role"],
                priority=row["priority"],
                weekly="unknown" if weekly is None else f"{weekly:.1f}%",
                short="unknown" if short is None else f"{short:.1f}%",
                state=row["state"],
            )
            + (f" readiness={row['readiness']}" if "readiness" in row else ""),
            file=out,
        )
    return pool_guard.ALLOW_EXIT


def main(argv=None, *, cwd=None, stdout=None, stderr=None, stdin=None, now=None) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    inp = sys.stdin if stdin is None else stdin
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv and "--hook" not in raw_argv
    try:
        parser = _build_parser()
        if any(arg in ("-h", "--help") for arg in raw_argv):
            if wants_json:
                return _deny("help requested", as_json=True, out=out, err=err)
            print(parser.format_help(), end="", file=out)
            return pool_guard.DENY_EXIT
        try:
            args = parser.parse_args(raw_argv)
        except (SystemExit, ShitError):
            return _deny(
                "invalid command arguments", as_json=wants_json, out=out, err=err
            )

        wants_json = bool(args.json)
        chosen = [args.hook, args.target_pool is not None, args.status]
        if (
            sum(1 for flag in chosen if flag) != 1
            or (args.task_class is not None and args.target_pool is None)
            or (args.hook and args.json)
            or (
                args.host_client is not None
                and (not args.hook or len(args.host_client) != 1)
            )
            or (args.highwater is not None and not args.highwater.strip())
        ):
            return _deny(
                "invalid command arguments", as_json=wants_json, out=out, err=err
            )

        base = os.getcwd() if cwd is None else cwd
        stamp = time.time() if now is None else now
        try:
            policy = _load_policy(args.config, base)
        except pool_guard.PolicyError as exc:
            return _deny(exc.reason, as_json=wants_json, out=out, err=err)

        if args.hook:
            try:
                host_client = (
                    pool_guard.normalize_host_client(args.host_client[0])
                    if args.host_client is not None
                    else None
                )
                event = _read_event(inp)
            except pool_guard.EventError as exc:
                return _deny(
                    f"pool guard: {exc.reason}", as_json=False, out=out, err=err
                )
            if policy.mode == "off":
                return pool_guard.ALLOW_EXIT

        usage = pool_guard.load_usage(
            args.snapshot or policy.snapshot_path,
            cwd=base,
            now=stamp,
            policy=policy,
            highwater_path=args.highwater,
        )
        if args.hook:
            result = pool_guard.evaluate_pool_event(
                event, policy, usage, now=stamp, host_client=host_client
            )
            return _emit(result, as_json=False, out=out, err=err)
        if args.status:
            return _status(policy, usage, stamp, as_json=wants_json, out=out)
        result = pool_guard.evaluate_target(
            policy, usage, args.target_pool, args.task_class, now=stamp
        )
        return _emit(result, as_json=wants_json, out=out, err=err)
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected error
        reason = pool_guard.sanitize(f"pool guard failed closed ({type(exc).__name__})")
        return _emit(
            pool_guard.Result(False, "deny", reason),
            as_json=wants_json,
            out=out,
            err=err,
        )


if __name__ == "__main__":
    raise SystemExit(main())
