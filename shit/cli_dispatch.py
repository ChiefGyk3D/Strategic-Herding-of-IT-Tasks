"""One bounded dispatch pass, with fixed-content output."""

import argparse
import json
import os
import sys

from . import cli_tasks, config, dispatch
from .errors import DISPATCH_FAILED, MESSAGES, OK, PRECONDITION, USAGE, ShitError


def main(argv=None, *, cwd=None, stdout=None, stderr=None):
    out, err = stdout or sys.stdout, stderr or sys.stderr
    project = None
    try:
        parser = cli_tasks._Parser(prog="shit dispatch")
        parser.add_argument("--limit", type=int)
        parser.add_argument("--max-seconds", type=int)
        parser.add_argument("--dry-run", action="store_true")
        args = parser.parse_args(argv)
        for value, kind in (
            (args.limit, "dispatch_limit"),
            (args.max_seconds, "dispatch_seconds"),
        ):
            if value is not None:
                try:
                    config._check_value(kind, value)
                except config.ContractError:
                    raise ShitError(USAGE) from None
        project = cli_tasks._open(argparse.Namespace(cwd=cwd or os.getcwd()))
        settings = config.read_in(project) or {}
        now = cli_tasks.commands._now
        exporter = None
        if not args.dry_run:
            factory = dispatch.exporter_factory_hook or dispatch.plan_exporter
            exporter = (
                factory(project, None)
                if dispatch.exporter_factory_hook
                else factory(project, None, settings)
            )
        result = dispatch.dispatch_pass(
            project,
            exporter,
            limit=args.limit,
            max_seconds=args.max_seconds,
            now=now,
            config=settings,
            provider_policy=config.queue_providers(settings)
            if "queue_providers" in settings
            else None,
            dry_run=args.dry_run,
        )
        counts = result["counts"]
        print(
            " ".join(
                f"{key}={counts[key]}"
                for key in (
                    ("exported", "failed", "held", "held-for-capacity")
                    if args.dry_run
                    else (
                        "exported",
                        "failed",
                        "held",
                        "held-for-capacity",
                        "contended",
                    )
                )
            )
            + f" stopped-early={'yes' if result['stopped_early'] else 'no'}"
            + f" reason={result['reason'] or 'none'} untouched={result['untouched']}",
            file=out,
        )
        for task, outcome, reason in result["entries"]:
            if args.dry_run:
                outcome = {
                    "held": "would-hold",
                    "exported": "would-export",
                    "held-for-capacity": "would-stay-ready",
                }.get(outcome, outcome)
            print(
                f"{json.dumps(task, ensure_ascii=True)[1:-1]} {outcome} {reason or 'none'}",
                file=out,
            )
        if result["cause"]:
            print(result["cause"], file=err)
        if any(reason == "plan-exists" for _, _, reason in result["entries"]):
            print(
                "dispatch: a plan for this task already exists in the export directory",
                file=err,
            )
        return DISPATCH_FAILED if counts["failed"] else OK
    except SystemExit as exc:
        return exc.code
    except (
        ShitError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        NotImplementedError,
    ) as exc:
        code = exc.code if isinstance(exc, ShitError) else PRECONDITION
        if isinstance(exc, ShitError) and exc.message in (
            "dispatch: no adapter is configured",
            "dispatch: the export directory is not usable",
            "dispatch: the export directory is not private (chmod 700)",
        ):
            print(exc.message, file=err)
        print(f"shit: {MESSAGES[code]}", file=err)
        return code
    finally:
        if project is not None:
            project.close()
