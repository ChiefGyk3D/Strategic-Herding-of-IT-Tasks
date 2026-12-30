# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit query` (issue #439).

Lists virtual ledger table schemas (`--tables`) and validates read-only SQL query plans inside the
pure package (zero database connections, zero subprocesses, zero network calls). Run the validated
query against an ephemeral in-memory relational engine with `python3 scripts/ledger_query.py`.
"""

from __future__ import annotations

import datetime as dt
import os
import sys
from collections.abc import Mapping

from . import _cli, observability, query_spec
from .errors import OK


def _build_parser():
    parser = _cli.SafeParser(
        prog="shit query",
        description=(
            "Inspect virtual ledger table schemas (--tables) or statically validate a read-only "
            "SELECT query plan for the ephemeral in-memory runner (scripts/ledger_query.py)."
        ),
    )
    parser.add_argument(
        "sql",
        nargs="?",
        default="",
        help="read-only SELECT (or non-recursive WITH) query to validate",
    )
    parser.add_argument(
        "--tables",
        action="store_true",
        help="list available virtual ledger tables and their columns",
    )
    parser.add_argument(
        "--since",
        default="",
        help="window pre-filter (e.g. 24h, 7d, ISO-8601)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=query_spec.DEFAULT_QUERY_LIMIT,
        help=(
            f"maximum rows returned (1..{query_spec.MAX_QUERY_ROWS}, default {query_spec.DEFAULT_QUERY_LIMIT})"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=query_spec.DEFAULT_QUERY_TIMEOUT_S,
        help=(
            f"timeout in seconds "
            f"(0.05..{query_spec.MAX_QUERY_TIMEOUT_S:g}, default {query_spec.DEFAULT_QUERY_TIMEOUT_S:g})"
        ),
    )
    parser.add_argument(
        "--state-dir",
        default="",
        help="override the SHIT state directory (default: $SHIT_STATE_DIR, $XDG_STATE_HOME/shit, or ~/.local/state/shit)",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
    out=None,
    err=None,
) -> int:
    env_map = os.environ if env is None else env
    stamp = now or dt.datetime.now(dt.UTC)

    def _run(args):
        if args.tables:
            tables = query_spec.describe_tables()
            if args.as_json:
                return OK, [
                    observability.format_json_payload(
                        "shit query", {"tables": tables}, now=stamp, ok=True
                    )
                ]
            lines = [
                f"{item['table']}: "
                + ", ".join(f"{c['name']} {c['type']}" for c in item["columns"])
                for item in tables
            ]
            return OK, lines

        if not args.sql.strip():
            raise query_spec.QueryRefusedError(
                "pass a SQL SELECT statement or --tables"
            )

        validated = query_spec.validate_sql_text(args.sql)
        limit, timeout_s = query_spec.validate_query_bounds(
            limit=args.limit, timeout_s=args.timeout
        )
        since_dt = observability.parse_since(args.since, stamp) if args.since else None
        state_dir = observability.resolve_state_dir(env_map, args.state_dir)
        runner_argv = [
            "python3",
            "scripts/ledger_query.py",
            validated,
            "--limit",
            str(limit),
            "--timeout",
            f"{timeout_s:g}",
            "--state-dir",
            str(state_dir),
        ]
        if args.since:
            runner_argv.extend(["--since", args.since])
        if args.as_json:
            runner_argv.append("--json")
        plan = {
            "mode": "plan",
            "runner": "scripts/ledger_query.py",
            "sql": validated,
            "since": observability.format_ts(since_dt) if since_dt else "",
            "limit": limit,
            "timeout_s": timeout_s,
            "state_dir": str(state_dir),
            "allowed_tables": sorted(query_spec.ALLOWED_TABLES),
            "argv": runner_argv,
        }
        if args.as_json:
            return OK, [
                observability.format_json_payload(
                    "shit query", plan, now=stamp, ok=True
                )
            ]
        return OK, [
            "shit query: static read-only validation passed (pure-package plan)",
            f"  runner: {plan['runner']}",
            f"  state_dir: {observability.clean_line(str(state_dir))}",
            f"  limit={limit} timeout={timeout_s:g}s"
            + (f" since={plan['since']}" if plan["since"] else ""),
            "  run with: python3 scripts/ledger_query.py --help",
        ]

    def _parser():
        parser = _build_parser()
        parser.set_defaults(func=_run)
        return parser

    return _cli.run(
        _parser,
        argv,
        out=sys.stdout if out is None else out,
        err=sys.stderr if err is None else err,
    )


if __name__ == "__main__":
    raise SystemExit(main())
