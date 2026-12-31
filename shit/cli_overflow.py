"""Send one bounded stdin prompt to the local lease broker."""

import json
import sys
from pathlib import Path

from . import _cli
from .approvalbroker import MAX_TEXT_BYTES
from .dlp_policy import DATA_CLASSES
from .errors import LEASE_REFUSED, OK, USAGE


def _parser():
    parser = _cli.SafeParser(prog="shit overflow", allow_abbrev=False)
    parser.add_argument(
        "--config", type=Path, required=True, help="absolute client policy path"
    )
    parser.add_argument("--lease-id", required=True)
    parser.add_argument("--issue", required=True)
    parser.add_argument("--provider", required=True)
    parser.add_argument(
        "--data-class", required=True, choices=DATA_CLASSES, action="append"
    )
    parser.set_defaults(func=_execute)
    return parser


def _execute(args):
    import shit_lease_broker as broker

    if len(args.data_class) != 1:
        return USAGE, []
    try:
        cfg = broker.read_config(args.config, server=False)
        raw = sys.stdin.buffer.read(MAX_TEXT_BYTES + 1)
        if not raw.strip() or len(raw) > MAX_TEXT_BYTES:
            raise ValueError
        result = broker.call(
            cfg,
            "overflow",
            {
                "lease_id": args.lease_id,
                "issue": args.issue,
                "provider": args.provider,
                "data_class": args.data_class[0],
                "prompt": raw.decode("utf-8"),
            },
        )
        if result.keys() != {"content"} or type(result["content"]) is not str:
            raise ValueError
        return OK, [json.dumps(result, ensure_ascii=True)]
    except (ValueError, OSError, RecursionError, OverflowError):
        return LEASE_REFUSED, []


def main(argv=None, out=None, err=None):
    return _cli.run(_parser, argv, out, err)
