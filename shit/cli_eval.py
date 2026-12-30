# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit eval` (issue #439).

Provides immutable SHA-256-sealed benchmark snapshots (`shit eval snapshot`) and deterministic
side-by-side experiment diffs (`shit eval diff`) with uniform `--json` output.
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

from . import _cli, eval_diff, observability
from ._cli import COMMAND_FAILED
from .errors import OK


def _build_parser():
    parser = _cli.SafeParser(
        prog="shit eval",
        description="Seal immutable benchmark snapshots and compare experiments side-by-side.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    snap = sub.add_parser(
        "snapshot",
        help="seal a runs.jsonl benchmark into an immutable 0600 SHA-256 JSON snapshot",
    )
    snap.add_argument(
        "--runs",
        required=True,
        help="path to a runs.jsonl benchmark file",
    )
    snap.add_argument(
        "--out",
        required=True,
        help="destination path for the sealed snapshot JSON (mode 0600)",
    )
    snap.add_argument("--model", default="", help="filter runs to one model name")
    snap.add_argument("--quant", default="", help="quantization label to record")
    snap.add_argument(
        "--context-length",
        dest="context_length",
        type=int,
        default=None,
        help="context window length to record",
    )
    snap.add_argument(
        "--prompt-sha256",
        dest="prompt_sha256",
        default="",
        help="optional SHA-256 digest of the prompt template",
    )
    snap.add_argument("--label", default="", help="human-readable experiment label")
    snap.add_argument(
        "--overwrite",
        action="store_true",
        help="allow replacing an existing regular snapshot file",
    )
    snap.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )

    diff_cmd = sub.add_parser(
        "diff",
        help="compare two sealed snapshots or runs.jsonl files side-by-side",
    )
    diff_cmd.add_argument("baseline", help="baseline snapshot JSON or runs.jsonl")
    diff_cmd.add_argument("candidate", help="candidate snapshot JSON or runs.jsonl")
    diff_cmd.add_argument(
        "--model-a",
        dest="model_a",
        default="",
        help="filter baseline runs to one model",
    )
    diff_cmd.add_argument(
        "--model-b",
        dest="model_b",
        default="",
        help="filter candidate runs to one model",
    )
    diff_cmd.add_argument(
        "--fail-on-regression",
        dest="fail_on_regression",
        action="store_true",
        help="exit 14 when one or more fixture regressions are detected",
    )
    diff_cmd.add_argument(
        "--out",
        default="",
        help="optional output path for saving the rendered diff (mode 0600)",
    )
    diff_cmd.add_argument(
        "--overwrite",
        action="store_true",
        help="allow replacing an existing regular --out file",
    )
    diff_cmd.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    now: dt.datetime | None = None,
    out=None,
    err=None,
) -> int:
    stamp = now or dt.datetime.now(dt.UTC)

    def _run(args):
        if args.action == "snapshot":
            doc = eval_diff.build_snapshot_doc(
                Path(args.runs),
                model=args.model,
                quantization=args.quant,
                context_length=args.context_length,
                prompt_sha256=args.prompt_sha256,
                label=args.label,
                now=stamp,
            )
            out_path = Path(args.out)
            eval_diff.write_snapshot(out_path, doc, overwrite=bool(args.overwrite))
            payload = {
                "out": str(out_path),
                "format": doc["format"],
                "snapshot_sha256": doc["snapshot_sha256"],
                "metadata": doc["metadata"],
                "summary": doc["summary"],
            }
            if args.as_json:
                return OK, [
                    observability.format_json_payload(
                        "shit eval snapshot", payload, now=stamp, ok=True
                    )
                ]
            return OK, [
                f"shit eval snapshot: sealed {doc['metadata']['model']} ({doc['summary']['runs']} cases)",
                f"  out: {observability.clean_line(str(out_path))}",
                f"  snapshot_sha256: {doc['snapshot_sha256']}",
            ]

        base = eval_diff.load_snapshot(Path(args.baseline), model_filter=args.model_a)
        cand = eval_diff.load_snapshot(Path(args.candidate), model_filter=args.model_b)
        diff = eval_diff.diff_snapshots(base, cand)
        has_regressions = diff["counts"]["regressions"] > 0
        exit_code = (
            COMMAND_FAILED if (args.fail_on_regression and has_regressions) else OK
        )
        if args.as_json:
            rendered = eval_diff.format_diff_json(diff, now=stamp, ok=(exit_code == OK))
            lines = [rendered]
            file_body = rendered + "\n"
        else:
            lines = eval_diff.render_diff_text(diff)
            file_body = "\n".join(lines) + "\n"
        if args.out:
            eval_diff.write_text_private(
                Path(args.out), file_body, overwrite=bool(args.overwrite)
            )
        return exit_code, lines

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
