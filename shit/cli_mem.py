"""Local memory commands. Never echo rejected arguments or raw exceptions."""

import json
import sys

from . import _cli, mem
from .errors import OK, USAGE, ShitError


def build_parser():
    parser = _cli.SafeParser(prog="shit mem", allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)

    def command(name, help_text):
        sub = actions.add_parser(name, help=help_text, allow_abbrev=False)
        sub.add_argument("--root", help="local memory directory")
        sub.add_argument("--json", action="store_true", help="print one JSON object")
        if name != "zones":
            sub.add_argument("--zone", required=True, help="one memory zone")
        return sub

    add = command("add", "append a sourced record")
    add.add_argument("--source-ref", required=True)
    add.add_argument("--title", required=True)
    add.add_argument("--body", required=True)
    add.add_argument("--tag", action="append", default=[], help="repeat for each tag")
    search = command("search", "find records in one zone")
    search.add_argument("query")
    search.add_argument(
        "--limit", type=int, default=10, help="result limit (default 10)"
    )
    command("get", "read one record").add_argument("seq", type=int)
    command("verify", "check zone integrity")
    command("checkpoint", "checkpoint a zone")
    command("backup", "back up a zone").add_argument("dest")
    command("zones", "list local zones")
    return parser


def _dispatch(args):
    if args.root == "" or (args.action == "backup" and not args.dest):
        raise ShitError(USAGE)
    root = mem.default_root() if args.root is None else args.root
    if args.action == "zones":
        return {"zones": mem.zones(root)}
    zone = args.zone
    if args.action == "add":
        return mem.add(
            root,
            zone,
            source_ref=args.source_ref,
            title=args.title,
            body=args.body,
            tags=args.tag,
        )
    if args.action == "search":
        return {
            "trust_notice": mem.TRUST_NOTICE,
            "results": mem.search(root, zone, args.query, limit=args.limit),
        }
    if args.action == "get":
        return mem.get(root, zone, args.seq)
    if args.action == "verify":
        return mem.verify(root, zone)
    if args.action == "checkpoint":
        return mem.checkpoint(root, zone)
    if args.action == "backup":
        return mem.backup_zone(root, zone, args.dest)
    raise ValueError("unknown memory action")


def _render(result, as_json):
    if as_json:
        return json.dumps(result, sort_keys=True)
    # Quote all stored values, including newlines and terminal controls.
    lines = [mem.TRUST_NOTICE] if "trust_notice" in result else []
    for key, value in result.items():
        if key != "trust_notice":
            lines.append(f"{key} = {json.dumps(value, sort_keys=True)}")
    return "\n".join(lines)


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        print(_render(_dispatch(args), args.json))
        return OK
    except SystemExit as exc:  # --help
        return exc.code
    except ShitError:
        print("shit mem: usage error. See 'shit mem --help'.", file=sys.stderr)
    except mem.MemIntegrityError:
        print("shit mem: cannot verify memory integrity", file=sys.stderr)
    except (ValueError, OSError, OverflowError):
        print("shit mem: memory operation failed", file=sys.stderr)
    return USAGE
