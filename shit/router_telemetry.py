"""Local outcome metrics. Each group compares like tiers, models and efforts."""

import io
import json
import os

from . import router
from .observability import MAX_FILE_BYTES, parse_bounded_json
from .router_activity import locked_file

_GROUP = ("deterministic_tier", "model", "effort")
_FIELDS = {*_GROUP, "escalated", "rounds_to_clear", "quota_pct_delta"}


def _validate(row):
    if not isinstance(row, dict) or row.keys() != _FIELDS:
        raise ValueError("router: expected an outcome object with six fields")
    router._check_id(row["model"])
    delta = row["quota_pct_delta"]
    rounds = row["rounds_to_clear"]
    if (
        row["deterministic_tier"] not in router.TIERS
        or row["effort"] not in router._EFFORTS
        or type(row["escalated"]) is not bool
        or type(rounds) is not int
        or not 0 <= rounds <= 1_000_000
        or type(delta) not in (int, float)
        or not -100 <= delta <= 100
    ):
        raise ValueError("router: invalid outcome")


def record(path, row):
    """Append only validated metadata, never task content or client events."""
    _validate(row)
    data = json.dumps(row, sort_keys=True, allow_nan=False).encode() + b"\n"
    with locked_file(path, append=True) as f:
        size = f.seek(0, io.SEEK_END)
        if size + len(data) > MAX_FILE_BYTES:
            raise ValueError("router: outcome file full")
        if size:
            f.seek(-1, io.SEEK_END)
            if f.read(1) != b"\n":
                raise ValueError("router: incomplete previous outcome")
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def report(path):
    """Refuse incomplete or malformed logs to avoid biased averages."""
    totals = {}
    count = 0
    with locked_file(path) as f:
        if f is not None:
            size = 0
            while line := f.readline(1025):
                size += len(line)
                if size > MAX_FILE_BYTES or not line.endswith(b"\n"):
                    raise ValueError("router: oversized or incomplete outcome data")
                row = parse_bounded_json(line, 1024)
                _validate(row)
                key = tuple(row[k] for k in _GROUP)
                stats = totals.setdefault(key, [0, 0, 0, 0.0])
                stats[0] += 1
                stats[1] += row["escalated"]
                stats[2] += row["rounds_to_clear"]
                stats[3] += row["quota_pct_delta"]
                count += 1
    groups = [
        {
            **dict(zip(_GROUP, key, strict=True)),
            "count": n,
            "escalation_rate": escalated / n,
            "mean_rounds_to_clear": rounds / n,
            "mean_quota_pct_delta": delta / n,
        }
        for key, (n, escalated, rounds, delta) in sorted(totals.items())
    ]
    return {"count": count, "groups": groups}
