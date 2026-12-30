# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit tools`: offline advisory, check plan, and offline binary verify.

    shit tools advisory [--manifest PATH] [--cache PATH] [--cooldown-days N] [--json]
    shit tools check [--manifest PATH] [--cache PATH] [--cooldown-days N] [--timeout S] [--tool NAME] [--json]
    shit tools verify [TOOL] [--manifest PATH] [--json]

Pure offline package module (zero subprocesses, zero network calls). Live upstream cooldown
queries and live `--version` / `--help` probes execute through `scripts/tools_run.py`.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import _cli, tools_registry
from .errors import INTERNAL, OK, USAGE, ShitError


def _add_path_options(parser: Any, *, include_cache: bool) -> None:
    parser.add_argument(
        "--manifest",
        default="",
        help="0600 approved-tools JSON manifest path (default: ~/.config/shit/approved-tools.json)",
    )
    if include_cache:
        parser.add_argument(
            "--cache",
            default="",
            help="0600 tool-updates cache JSON path (default: ~/.local/state/shit/tool-updates-cache.json)",
        )


def build_parser() -> _cli.SafeParser:
    parser = _cli.SafeParser(
        prog="shit tools",
        allow_abbrev=False,
        description=(
            "Offline tool update advisory, upstream check plan validation, "
            "and offline binary digest verification."
        ),
    )
    sub = parser.add_subparsers(dest="action", required=True)

    advisory = sub.add_parser(
        "advisory",
        allow_abbrev=False,
        help="strictly offline, non-blocking cache reader printing one concise line only past cooldown",
    )
    _add_path_options(advisory, include_cache=True)
    advisory.add_argument(
        "--cooldown-days",
        type=int,
        default=None,
        help="override cooldown window in days",
    )
    advisory.add_argument(
        "--json", dest="as_json", action="store_true", help="emit JSON output"
    )

    check = sub.add_parser(
        "check",
        allow_abbrev=False,
        help="validate manifest/upstream settings and print the execution plan for scripts/tools_run.py check",
    )
    _add_path_options(check, include_cache=True)
    check.add_argument(
        "--cooldown-days",
        type=int,
        default=None,
        help=(
            "cooldown window in days "
            f"(default: manifest setting or {tools_registry.DEFAULT_COOLDOWN_DAYS})"
        ),
    )
    check.add_argument(
        "--timeout",
        type=float,
        default=tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS,
        help=(
            "per-request upstream timeout in seconds "
            f"(default: {tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS:g})"
        ),
    )
    check.add_argument(
        "--tool",
        action="append",
        default=[],
        help="limit check to one or more named tools (repeatable)",
    )
    check.add_argument(
        "--json", dest="as_json", action="store_true", help="emit JSON output"
    )

    verify = sub.add_parser(
        "verify",
        allow_abbrev=False,
        help="verify trusted PATH discovery and binary_sha256 offline; run scripts/tools_run.py verify for live --help probes",
    )
    _add_path_options(verify, include_cache=False)
    verify.add_argument(
        "tool",
        nargs="?",
        default="",
        help="optional single tool name to verify (default: all configured tools)",
    )
    verify.add_argument(
        "--json", dest="as_json", action="store_true", help="emit JSON output"
    )
    return parser


def _json_line(payload: Mapping[str, Any]) -> str:
    return json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).replace("::", ":\\u003a")


def _resolve_paths(
    env: Mapping[str, str], args: Any, *, need_cache: bool
) -> tuple[Path, Path]:
    raw_manifest = str(args.manifest or "")
    manifest_path = (
        tools_registry.validate_file_path(raw_manifest, "--manifest", env=env)
        if raw_manifest
        else tools_registry.default_manifest_path(env)
    )
    if not need_cache:
        return manifest_path, Path("/")
    raw_cache = str(args.cache or "")
    cache_path = (
        tools_registry.validate_file_path(raw_cache, "--cache", env=env)
        if raw_cache
        else tools_registry.default_cache_path(env)
    )
    return manifest_path, cache_path


def _run_advisory(
    args: Any, env: Mapping[str, str], now: dt.datetime, out: Any, err: Any
) -> int:
    manifest_path, cache_path = _resolve_paths(env, args, need_cache=True)
    report = tools_registry.read_advisory(
        manifest_path=manifest_path,
        cache_path=cache_path,
        now=now,
        cooldown_days=args.cooldown_days,
    )
    if args.as_json:
        payload = {
            "status": report.status,
            "line": report.line,
            "diagnostic": report.diagnostic,
            "advisories": [asdict(item) for item in report.advisories],
        }
        print(_json_line(payload), file=out)
        return OK
    if report.diagnostic:
        print(f"shit tools advisory: {report.diagnostic}", file=err)
    if report.line:
        print(report.line, file=out)
    return OK


def _run_check(args: Any, env: Mapping[str, str], out: Any) -> int:
    manifest_path, cache_path = _resolve_paths(env, args, need_cache=True)
    manifest = tools_registry.load_manifest(manifest_path, required=False)
    plan = tools_registry.build_check_plan(
        manifest,
        manifest_path=manifest_path,
        cache_path=cache_path,
        cooldown_days=args.cooldown_days,
        timeout=args.timeout,
        only_tools=args.tool,
    )
    if args.as_json:
        print(_json_line(plan), file=out)
        return OK
    for item in plan["tools"]:
        src = item["source_url"] or "-"
        avail = item["availability"] or "auto"
        print(
            f"plan       {item['name']:<16} availability={avail:<12} source={src}",
            file=out,
        )
    print(
        "Run live upstream check outside the package with: /usr/bin/python3 -I scripts/tools_run.py check",
        file=out,
    )
    return OK


def _run_verify(args: Any, env: Mapping[str, str], out: Any) -> int:
    manifest_path, _ = _resolve_paths(env, args, need_cache=False)
    manifest = tools_registry.load_manifest(manifest_path, required=False)
    selected = [args.tool] if args.tool else []
    results, exit_code = tools_registry.verify_tools_offline(
        manifest, env, tool_names=selected
    )
    if args.as_json:
        payload = {
            "ok": exit_code == OK,
            "mode": "offline",
            "live_runner": "scripts/tools_run.py verify",
            "results": [asdict(r) for r in results],
        }
        print(_json_line(payload), file=out)
        return exit_code
    for r in results:
        suffix = f" ({'; '.join(r.issues)})" if r.issues else ""
        path_text = r.binary_path or "-"
        print(f"{r.status:<12} {r.name:<16} path={path_text}{suffix}", file=out)
    return exit_code


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    active_env = os.environ if env is None else env
    active_now = dt.datetime.now(dt.UTC) if now is None else now
    try:
        args = build_parser().parse_args(argv)
        if args.action == "advisory":
            return _run_advisory(args, active_env, active_now, out, err)
        if args.action == "check":
            return _run_check(args, active_env, out)
        return _run_verify(args, active_env, out)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else OK
    except ShitError as exc:
        code = exc.code if exc.code in _cli.ALL_MESSAGES else INTERNAL
        print(f"shit: {_cli.ALL_MESSAGES[code]} (exit {code})", file=err)
        return code
    except (ValueError, OSError, LookupError, TypeError):
        print(f"shit: {_cli.ALL_MESSAGES[USAGE]} (exit {USAGE})", file=err)
        return USAGE


if __name__ == "__main__":
    raise SystemExit(main())
