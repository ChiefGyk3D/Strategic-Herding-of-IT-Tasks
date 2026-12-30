# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit trace` (issue #439).

Stitches disconnected local JSONL ledgers into one deterministic hierarchical execution tree.
Runs 100% offline with zero GPU or network assumptions.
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
        prog="shit trace",
        description=(
            "Build a deterministic hierarchical execution tree from local JSONL ledgers "
            "(hooks, worker runs, outcomes, egress). 100% offline Tier-0 baseline."
        ),
    )
    parser.add_argument(
        "--since",
        default="",
        help="only include events at or after this window (e.g. 24h, 7d, 2w, or ISO-8601 timestamp)",
    )
    parser.add_argument(
        "--issue",
        default="",
        help="filter events matching this issue ref (e.g. owner/repo#439 or #439)",
    )
    parser.add_argument(
        "--session",
        default="",
        help="filter events matching this session id",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=observability.DEFAULT_TRACE_LIMIT,
        help=(
            f"maximum number of events to stitch "
            f"(1..{observability.MAX_TRACE_LIMIT}, default {observability.DEFAULT_TRACE_LIMIT})"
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
        state_dir = observability.resolve_state_dir(env_map, args.state_dir)
        bundle = observability.load_ledgers(state_dir)
        report = observability.build_trace(
            bundle,
            now=stamp,
            since=args.since,
            issue=args.issue,
            session=args.session,
            limit=args.limit,
        )
        if args.as_json:
            return OK, [
                observability.format_json_payload(
                    "shit trace", report, now=stamp, ok=True
                )
            ]
        return OK, observability.render_trace_text(report)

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
