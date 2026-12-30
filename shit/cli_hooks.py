# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit hooks` (issue #439).

Provides windowed `shit hooks status` inspection over local guard JSONL logs with uniform `--json` output.
"""

from __future__ import annotations

import datetime as dt
import os
import sys
from collections.abc import Mapping

from . import _cli, observability
from .errors import OK


def _build_parser():
    parser = _cli.SafeParser(
        prog="shit hooks",
        description="Inspect local hook and dispatch guard telemetry.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    status = sub.add_parser(
        "status",
        help="show windowed guard decision counts, models, rules, clients, and health",
    )
    status.add_argument(
        "--since",
        default="",
        help="window filter (e.g. 24h, 7d, 2w, or ISO-8601 timestamp)",
    )
    status.add_argument(
        "--client",
        default="auto",
        help="filter guard rows by client name, or 'auto' for all clients",
    )
    status.add_argument(
        "--repo",
        default="",
        help="filter guard rows by repository (owner/name)",
    )
    status.add_argument(
        "--rule",
        default="",
        help="filter guard rows flagging this rule name",
    )
    status.add_argument(
        "--state-dir",
        default="",
        help="override the SHIT state directory (default: $SHIT_STATE_DIR, $XDG_STATE_HOME/shit, or ~/.local/state/shit)",
    )
    status.add_argument(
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
        state_dir = observability.resolve_state_dir(env_map, args.state_dir)
        summary = observability.summarize_hooks_window(
            state_dir,
            now=stamp,
            since=args.since,
            client=args.client,
            repo=args.repo,
            rule=args.rule,
        )
        if args.as_json:
            return OK, [
                observability.format_json_payload(
                    "shit hooks status", summary, now=stamp, ok=True
                )
            ]
        return OK, observability.render_hooks_window_lines(summary)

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
