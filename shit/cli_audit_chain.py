"""Command line for a standalone local audit ledger."""

import json
import sys

from . import _cli, audit_chain
from .errors import OK, USAGE, ShitError


def _parser():
    parser = _cli.SafeParser(prog="shit audit-chain", allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("init", "create a new empty ledger and checkpoint"),
        ("append", "add an event to the verified ledger"),
        ("verify", "check the full ledger and report its head"),
        ("checkpoint", "republish the verified checkpoint"),
        ("export", "print verified records as JSON lines"),
    ):
        command = actions.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument("--ledger", required=True, help="local ledger path")
        command.add_argument(
            "--json", action="store_true", help="print a JSON object or export array"
        )
        if name in ("verify", "export"):
            command.add_argument(
                "--anchor-seq",
                type=int,
                metavar="N",
                help="trusted sequence (requires --anchor-hash)",
            )
            command.add_argument(
                "--anchor-hash",
                metavar="HEX",
                help="trusted lowercase SHA-256 digest (requires --anchor-seq)",
            )
        if name == "append":
            command.add_argument("--event", required=True)
            command.add_argument("--actor", required=True)
            command.add_argument("--detail", help="event details as a JSON object")
        elif name == "export":
            command.add_argument(
                "--limit",
                type=int,
                default=1000,
                help="maximum records (1 to 10000, default 1000)",
            )
            command.add_argument(
                "--after-seq",
                type=int,
                default=0,
                help="exclude records through this sequence",
            )
    return parser


def _execute(args):
    if args.action == "init":
        return audit_chain.init_ledger(args.ledger)
    if args.action == "append":
        detail = (
            audit_chain.parse_detail(args.detail) if args.detail is not None else None
        )
        return audit_chain.append(args.ledger, args.event, args.actor, detail)
    if args.action == "export":
        return audit_chain.export_since(
            args.ledger,
            args.after_seq,
            limit=args.limit,
            anchor_seq=args.anchor_seq,
            anchor_hash=args.anchor_hash,
        )
    if args.action == "checkpoint":
        return audit_chain.checkpoint(args.ledger)
    return audit_chain.verify(
        args.ledger, anchor_seq=args.anchor_seq, anchor_hash=args.anchor_hash
    )


def main(argv=None, out=None, err=None):
    try:
        args = _parser().parse_args(argv)
        result = _execute(args)
        if args.json:
            print(
                json.dumps(
                    result, ensure_ascii=False, separators=(",", ":"), sort_keys=True
                ),
                file=out,
            )
        elif args.action == "export":
            for record in result:
                print(
                    json.dumps(
                        record,
                        ensure_ascii=False,
                        separators=(",", ":"),
                        sort_keys=True,
                    ),
                    file=out,
                )
        else:
            print(f"seq={result['seq']} entry_hash={result['entry_hash']}", file=out)
        return OK
    except SystemExit as exc:  # --help
        return exc.code
    except ShitError:
        print("shit: usage error", file=err if err is not None else sys.stderr)
    except (audit_chain.AuditChainError, OSError, ValueError, RecursionError):
        print(
            "shit: audit-chain operation failed",
            file=err if err is not None else sys.stderr,
        )
    return USAGE
