# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit merge-queue` (issue #433).

    shit merge-queue --repo OWNER/NAME [PR [PR ...]] [--discover] [--limit N]
        [--update-behind] [--wait SECONDS] [--gate NAME | --required-check NAME ...]
        [--gate-app-id ID] [--method squash|merge|rebase]
        [--stage production|development] [--data-class public|internal|private|sensitive]
        [--merge-dev] [--delete-branch] [--require-review-gate]
        [--config PATH] [--dry-run]

This command stays strictly inside the pure package boundary (zero subprocesses,
zero network, zero environment reads; docs/hostile-fixtures.md H-29d). It
validates configuration, PR numbers, and the non-auto-merge guard, and prints
one strict JSON plan to stdout for `scripts/merge_queue_run.py --plan PLAN.json`.
Never accepts `--admin` or `--auto`.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from . import _cli, merge_queue, review_gate
from .errors import OK, USAGE, ShitError

_DIGITS = re.compile(r"[0-9]{1,9}")


def _positive_int(text: str) -> int:
    if not _DIGITS.fullmatch(text) or int(text) < 1:
        raise ShitError(USAGE)
    return int(text)


def _nonneg_int(text: str) -> int:
    if not _DIGITS.fullmatch(text):
        raise ShitError(USAGE)
    return int(text)


def _build() -> _cli.SafeParser:
    parser = _cli.SafeParser(
        prog="shit merge-queue",
        allow_abbrev=False,
        description=(
            "Validate policy and print a strict JSON plan for sequential multi-PR merge-queue verification. "
            "Execute the plan with `python3 scripts/merge_queue_run.py --plan PLAN.json`. "
            "Public and production repos never auto-merge. See docs/merge-queue.md."
        ),
    )
    parser.add_argument(
        "--config", default=None, help="optional TOML config file below cwd"
    )
    parser.add_argument("--repo", default=None, help="OWNER/NAME (or set in --config)")
    parser.add_argument("--host", default=None, help="code host (default: github.com)")
    parser.add_argument(
        "prs",
        nargs="*",
        type=_positive_int,
        help="ordered pull request numbers (omit only when using --discover)",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="discover open non-draft pull requests targeting the default branch (oldest first)",
    )
    parser.add_argument(
        "--limit",
        type=_positive_int,
        default=merge_queue.DEFAULT_DISCOVER_LIMIT,
        help=f"maximum discovered PRs (1 to {merge_queue.MAX_QUEUE_PRS})",
    )
    parser.add_argument(
        "--update-behind",
        action="store_true",
        help="update a behind head PR via non-force gh pr update-branch (at most once per PR)",
    )
    parser.add_argument(
        "--wait",
        type=_nonneg_int,
        default=0,
        help=f"bounded poll seconds while CI or mergeability is pending (0 to {merge_queue.MAX_WAIT_SECONDS})",
    )
    parser.add_argument(
        "--gate",
        "--required-check",
        dest="required_checks",
        action="append",
        default=None,
        help="required check-run name on the head SHA (repeatable; default: 'CI green')",
    )
    parser.add_argument(
        "--gate-app-id",
        type=_positive_int,
        default=None,
        help="optional GitHub App ID pinning required checks",
    )
    parser.add_argument(
        "--method",
        choices=merge_queue.MERGE_METHODS,
        default=None,
        help="merge method for handoff command or --merge-dev (default: squash)",
    )
    parser.add_argument(
        "--stage",
        choices=merge_queue.STAGES,
        default=None,
        help="repository stage: production (default) or development",
    )
    parser.add_argument(
        "--data-class",
        choices=merge_queue.DATA_CLASSES,
        default=None,
        help="repository data class (default: public; public repos never auto-merge)",
    )
    parser.add_argument(
        "--merge-dev",
        action="store_true",
        help="opt in to sequential merge ONLY for private development repositories",
    )
    parser.add_argument(
        "--delete-branch",
        action="store_true",
        help="with --merge-dev, also delete the head branch after merging",
    )
    parser.add_argument(
        "--require-review-gate",
        action="store_true",
        help="require a verified review-gate receipt on each head PR",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="plan/verify only: never update branches or merge",
    )
    return parser


def main(argv=None, *, cwd=None, out=None, err=None) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    try:
        args = _build().parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else OK
    except ShitError as exc:
        print(
            f"shit: {_cli.ALL_MESSAGES.get(exc.code, _cli.ALL_MESSAGES[USAGE])} (exit {exc.code})",
            file=err,
        )
        return exc.code

    base = Path(cwd) if cwd is not None else Path.cwd()
    cfg: dict[str, object] = {}
    try:
        if args.config is not None:
            cfg = merge_queue.load_queue_config(base / args.config, base)
        repo = args.repo if args.repo is not None else cfg.get("repo")
        if not isinstance(repo, str):
            raise merge_queue.MergeQueueError("--repo is required")
        host = args.host if args.host is not None else cfg.get("host")
        stage = args.stage if args.stage is not None else cfg.get("stage", "production")
        data_class = (
            args.data_class
            if args.data_class is not None
            else cfg.get("data_class", "public")
        )
        required_checks = (
            args.required_checks
            if args.required_checks is not None
            else cfg.get("required_checks", ("CI green",))
        )
        gate_app_id = (
            args.gate_app_id if args.gate_app_id is not None else cfg.get("gate_app_id")
        )
        merge_method = (
            args.method
            if args.method is not None
            else cfg.get("merge_method", "squash")
        )
        require_rg = bool(
            args.require_review_gate or cfg.get("require_review_gate", False)
        )
        raw_docs = cfg.get("docs_globs", review_gate.DOCS)
        raw_req_classes = cfg.get("required_review_classes", ("security",))
        policy = merge_queue.validate_policy(
            repo=repo,
            host=host,
            stage=stage,
            data_class=data_class,
            required_checks=tuple(required_checks)
            if isinstance(required_checks, (list, tuple))
            else (),
            gate_app_id=gate_app_id,
            merge_method=merge_method,
            docs_globs=tuple(raw_docs) if isinstance(raw_docs, (list, tuple)) else (),
            review_class=cfg.get("review_class", "security"),
            required_review_classes=tuple(raw_req_classes)
            if isinstance(raw_req_classes, (list, tuple))
            else (),
            review_max_age_s=cfg.get("review_max_age_s", 86400),
            require_review_gate=require_rg,
        )
        plan = merge_queue.build_plan(
            policy,
            args.prs,
            discover=bool(args.discover),
            limit=args.limit,
            update_behind=bool(args.update_behind),
            wait=args.wait,
            merge_dev=bool(args.merge_dev),
            delete_branch=bool(args.delete_branch),
            dry_run=bool(args.dry_run),
        )
    except ShitError as exc:
        print(
            f"shit: {_cli.ALL_MESSAGES.get(exc.code, _cli.ALL_MESSAGES[USAGE])} (exit {exc.code})",
            file=err,
        )
        return exc.code
    except merge_queue.MergeQueueError as exc:
        print(f"merge-queue: {merge_queue.sanitize_line(str(exc))}", file=err)
        return exc.code

    print(merge_queue.render_plan(plan), file=out)
    return OK


if __name__ == "__main__":
    raise SystemExit(main())
