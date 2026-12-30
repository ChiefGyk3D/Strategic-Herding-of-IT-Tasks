# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit registry`: verify installed skills, hooks, plugins, MCP definitions, and binaries.

    shit registry verify [--manifest PATH] [--json]

Requires an operator-configured 0600 JSON manifest. Runs 100% offline with descriptor-relative
O_NOFOLLOW | O_NONBLOCK opens, st_nlink == 1 enforcement, bounded reads, and constant-time
SHA-256 verification.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any

from . import _cli, tools_registry
from .errors import INTERNAL, OK, USAGE, ShitError


def build_parser() -> _cli.SafeParser:
    parser = _cli.SafeParser(
        prog="shit registry",
        allow_abbrev=False,
        description=(
            "Verify installed skills, hooks, plugins, MCP definitions, and binaries "
            "against 0600 SHA-256 manifest pins."
        ),
    )
    sub = parser.add_subparsers(dest="action", required=True)
    verify = sub.add_parser(
        "verify",
        allow_abbrev=False,
        help="hash installed skills, hooks, plugins, MCP definitions, and binaries against 0600 manifest pins",
    )
    verify.add_argument(
        "--manifest",
        default="",
        help="0600 approved-tools JSON manifest path (default: ~/.config/shit/approved-tools.json)",
    )
    verify.add_argument(
        "--json", dest="as_json", action="store_true", help="emit JSON output"
    )
    return parser


def _json_line(payload: Mapping[str, Any]) -> str:
    return json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).replace("::", ":\\u003a")


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    active_env = os.environ if env is None else env
    try:
        args = build_parser().parse_args(argv)
        raw_manifest = str(args.manifest or "")
        manifest_path = (
            tools_registry.validate_file_path(
                raw_manifest, "--manifest", env=active_env
            )
            if raw_manifest
            else tools_registry.default_manifest_path(active_env)
        )
        manifest = tools_registry.load_manifest(
            manifest_path, required=True, include_defaults=False
        )
        results, exit_code = tools_registry.verify_registry(manifest, active_env)
        if args.as_json:
            payload = {
                "ok": exit_code == OK,
                "manifest": str(manifest_path),
                "results": [asdict(r) for r in results],
            }
            print(_json_line(payload), file=out)
            return exit_code

        if not results:
            print("OK: manifest contains no pinned artifacts to verify", file=out)
            return OK

        for r in results:
            suffix = f" ({r.detail})" if r.detail else ""
            print(f"{r.status:<10} {r.kind:<8} {r.id:<36} {r.path}{suffix}", file=out)
        return exit_code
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
