"""Inspect policy metadata without printing policy contents."""

import json
from pathlib import Path

from . import _cli
from .errors import OK, USAGE
from .system_policy import (
    DEFAULT_SYSTEM_DIR,
    SystemPolicyError,
    audit_system_dir,
    resolve_policy_file,
)


def _build():
    parser = _cli.SafeParser(prog="shit system-policy", allow_abbrev=False)
    commands = parser.add_subparsers(required=True)
    status = commands.add_parser(
        "status", help="audit the system directory", allow_abbrev=False
    )
    resolve = commands.add_parser(
        "resolve", help="locate a policy file", allow_abbrev=False
    )
    resolve.add_argument("name", metavar="NAME")
    resolve.add_argument("--user-dir", metavar="DIR", type=Path)
    for command in (status, resolve):
        command.add_argument(
            "--system-dir", metavar="DIR", type=Path, default=DEFAULT_SYSTEM_DIR
        )
        command.add_argument("--json", action="store_true")
        command.set_defaults(func=_run)
    return parser


def _resolve(args):
    try:
        source = resolve_policy_file(
            args.name,
            system_dir=args.system_dir,
            user_dir=args.user_dir or Path.home() / ".config" / "shit",
        )
    except SystemPolicyError as exc:
        return {"status": "unsafe", "reason": exc.reason}
    if source is None:
        return {"status": "absent"}
    return {
        "status": "resolved",
        "scope": source.scope,
        "path": str(source.path),
        "read_only": source.read_only,
        "uid": source.uid,
        "mode": source.mode,
    }


def _run(args):
    result = (
        _resolve(args) if hasattr(args, "name") else audit_system_dir(args.system_dir)
    )
    status = result["status"]
    if args.json:
        lines = [json.dumps(result, sort_keys=True)]
    elif status == "resolved":
        lines = [f"{status} {result['scope']} {json.dumps(result['path'])}"]
    elif status == "unsafe":
        lines = [f"unsafe: {result['reason']}"]
    else:
        lines = [status, *result.get("files", [])]
    return (USAGE if status == "unsafe" else OK), lines


def main(argv=None):
    return _cli.run(_build, argv)
