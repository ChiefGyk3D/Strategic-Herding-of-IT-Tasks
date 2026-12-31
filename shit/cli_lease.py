"""CLI for broker-mediated approval leases."""

import json
import re
from pathlib import Path

from . import _cli
from .errors import LEASE_REFUSED, OK, USAGE, ShitError


def _parser():
    parser = _cli.SafeParser(prog="shit lease", allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for name, description in (
        ("serve", "run the broker under its dedicated account"),
        ("grant", "sign a lease for the configured caller"),
        ("list", "show visible leases and their counters"),
        ("revoke", "revoke a lease immediately"),
        ("authorize", "charge one call before the approved operation"),
    ):
        command = actions.add_parser(name, help=description, allow_abbrev=False)
        command.set_defaults(func=_execute)
        command.add_argument(
            "--config",
            type=Path,
            required=name == "serve",
            help="absolute path to trusted shit.toml (clients default to ./shit.toml)",
        )
        if name != "serve":
            command.add_argument("--json", action="store_true", help="compact JSON")
        if name == "list":
            command.add_argument(
                "--offset", type=_integer, default=0, help="skip this many rows"
            )
            command.add_argument(
                "--limit", type=_integer, help="maximum rows in a page"
            )
        if name in ("authorize", "revoke"):
            command.add_argument("lease_id")
        if name in ("grant", "authorize"):
            command.add_argument("--scope", required=True)
        if name == "grant":
            command.add_argument(
                "--issues",
                required=True,
                nargs="+",
                help="comma or space separated owner/repo#N",
            )
            command.add_argument(
                "--ttl",
                required=True,
                help="integer duration, suffix s (default), m, h or d",
            )
            command.add_argument(
                "--budget-usd", required=True, help="USD with up to six decimal places"
            )
            command.add_argument("--max-calls", required=True, type=_integer)
            command.add_argument("--note", default="")
        if name == "authorize":
            command.add_argument("--issue", required=True)
            command.add_argument("--cost-microusd", required=True, type=_integer)
    return parser


def _integer(text):
    if not re.fullmatch("[0-9]{1,16}", text):
        raise ShitError(USAGE)
    return int(text)


def _request(args):
    if args.action == "grant":
        match = re.fullmatch(r"([0-9]{1,10})([smhd]?)", args.ttl)
        if not match or not re.fullmatch(
            r"[0-9]{1,10}(?:\.[0-9]{1,6})?", args.budget_usd
        ):
            raise ShitError(USAGE)
        ttl = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
        whole, _, fraction = args.budget_usd.partition(".")
        return {
            "scope": args.scope,
            "issues": [issue for group in args.issues for issue in group.split(",")],
            "ttl_seconds": ttl,
            "budget_microusd_cap": int(whole) * 1_000_000 + int(fraction.ljust(6, "0")),
            "max_calls": args.max_calls,
            "note": args.note,
        }
    if args.action == "authorize":
        return {
            "lease_id": args.lease_id,
            "scope": args.scope,
            "issue": args.issue,
            "cost_microusd": args.cost_microusd,
        }
    if args.action == "revoke":
        return {"lease_id": args.lease_id}
    return {"offset": args.offset, "limit": args.limit}


def _execute(args):
    import shit_lease_broker as broker

    try:
        if args.action == "serve":
            broker.serve(broker.read_config(args.config, server=True))
            return OK, []
        request = _request(args)
        config = broker.read_config(
            args.config or Path.cwd() / "shit.toml", server=False
        )
        result = broker.call(config, args.action, request)
        return OK, [json.dumps(result, sort_keys=True, indent=None if args.json else 2)]
    except (ValueError, OSError, RecursionError, OverflowError):
        return LEASE_REFUSED, []


def main(argv=None, out=None, err=None):
    return _cli.run(_parser, argv, out, err)
