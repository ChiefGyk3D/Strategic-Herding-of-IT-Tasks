# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for `shit revert-proof` (issue #433).

    shit revert-proof [--base REF] [--head REF] [--commit SHA]
        [--target PATH ...] --test TARGET [--test TARGET ...]
        [--runner pytest|unittest] [--skip-baseline] [--timeout SECONDS]
        [--test-glob GLOB ...]

This command stays strictly inside the pure package boundary (zero subprocesses,
zero network, zero environment reads; docs/hostile-fixtures.md H-29d). It
validates every input and prints one strict JSON plan to stdout for the
isolated runner `scripts/revert_proof_run.py --plan PLAN.json`.
"""

from __future__ import annotations

import re

from . import _cli, revert_proof
from .errors import OK, USAGE, ShitError

_DIGITS = re.compile(r"[0-9]{1,6}")


def _timeout_arg(text: str) -> int:
    if not _DIGITS.fullmatch(text):
        raise ShitError(USAGE)
    value = int(text)
    if not revert_proof.MIN_TIMEOUT <= value <= revert_proof.MAX_TIMEOUT:
        raise ShitError(USAGE)
    return value


def _build() -> _cli.SafeParser:
    parser = _cli.SafeParser(
        prog="shit revert-proof",
        allow_abbrev=False,
        description=(
            "Validate inputs and print a strict JSON plan for isolated revert-proof verification. "
            "Execute the plan with `python3 scripts/revert_proof_run.py --plan PLAN.json`. "
            "See docs/revert-proof.md."
        ),
    )
    parser.add_argument(
        "--base",
        default="origin/main",
        help="base git ref to revert production files against (default: origin/main)",
    )
    parser.add_argument(
        "--head",
        default="HEAD",
        help="head git ref containing both the fix and the tests (default: HEAD)",
    )
    parser.add_argument(
        "--commit",
        dest="commit_ref",
        default="",
        help="optional specific commit SHA whose production changes are reverted against its parent",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="relative production file path to revert (repeatable; default: all non-test changed files)",
    )
    parser.add_argument(
        "--test",
        "--pytest",
        dest="test_targets",
        action="append",
        required=True,
        help="test file or pytest nodeid to run (repeatable, required)",
    )
    parser.add_argument(
        "--runner",
        choices=revert_proof.TEST_RUNNERS,
        default="pytest",
        help="test runner module (default: pytest)",
    )
    parser.add_argument(
        "--skip-baseline",
        action="store_true",
        help="skip the initial with-fix baseline test run (not recommended)",
    )
    parser.add_argument(
        "--timeout",
        type=_timeout_arg,
        default=revert_proof.DEFAULT_TIMEOUT,
        help=(
            f"per-run test timeout in seconds "
            f"({revert_proof.MIN_TIMEOUT} to {revert_proof.MAX_TIMEOUT}; default {revert_proof.DEFAULT_TIMEOUT})"
        ),
    )
    parser.add_argument(
        "--test-glob",
        action="append",
        default=[],
        help="additional relative POSIX glob classifying test files to keep intact (repeatable)",
    )
    parser.set_defaults(func=_run)
    return parser


def _run(args) -> tuple[int, list[str]]:
    try:
        plan = revert_proof.build_plan(
            base_ref=args.base,
            head_ref=args.head,
            commit_ref=args.commit_ref,
            targets=tuple(args.target),
            test_targets=tuple(args.test_targets),
            runner=args.runner,
            skip_baseline=bool(args.skip_baseline),
            timeout=args.timeout,
            test_globs=tuple(args.test_glob),
        )
    except revert_proof.RevertProofError:
        raise ShitError(USAGE) from None
    return OK, [revert_proof.render_plan(plan)]


def main(argv=None) -> int:
    return _cli.run(_build, argv)


if __name__ == "__main__":
    raise SystemExit(main())
