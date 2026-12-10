# SPDX-License-Identifier: Apache-2.0
r"""Count closed issues in configured MVP groups from a local gh JSON export.

Membership uses r"^\s*Epic:\s*#(\d+)\b" with re.MULTILINE.
"""

import argparse
import json
import os
import re
import stat
import sys
from typing import Any

DEFAULT_CONFIG = {
    "epics": [1, 6, 7, 138, 123],
    "extra_issues": [214, 220, 221, 222, 223],
}
EPIC_LINE = re.compile(r"^\s*Epic:\s*#(\d+)\b", re.MULTILINE)


MAX_BYTES = 16 * 1024 * 1024


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def reject_constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


def read_json(path: str) -> Any:
    absolute = os.path.abspath(path)
    current = os.path.sep
    checked = os.lstat(current)
    for component in absolute.split(os.path.sep)[1:]:
        if not component:
            continue
        current = os.path.join(current, component)
        checked = os.lstat(current)
        if stat.S_ISLNK(checked.st_mode):
            raise ValueError("no path component may be a symlink")
    fd = os.open(absolute, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (checked.st_dev, checked.st_ino):
            raise ValueError("input changed during open")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("input must be a regular file")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as stream:
        if info.st_size > MAX_BYTES:
            raise ValueError("input exceeds 16 MiB")
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("input exceeds 16 MiB")
    return json.loads(
        data, object_pairs_hook=unique_object, parse_constant=reject_constant
    )


def calculate(issues: Any, config: Any) -> list[tuple[str, int, int]]:
    if not isinstance(issues, list) or not issues:
        raise ValueError("issues must be a non-empty JSON array")
    if not isinstance(config, dict) or set(config) != {"epics", "extra_issues"}:
        raise ValueError("config must contain epics and extra_issues arrays")
    for values in config.values():
        if not isinstance(values, list) or any(
            type(n) is not int or n <= 0 for n in values
        ):
            raise ValueError("config entries must be arrays of positive issue numbers")
        if len(set(values)) != len(values):
            raise ValueError("duplicate config issue number")
    by_number = {}
    for issue in issues:
        if not isinstance(issue, dict):
            raise TypeError("each issue must be an object")
        number, state, body = issue.get("number"), issue.get("state"), issue.get("body")
        if (
            type(number) is not int
            or number <= 0
            or state not in ("OPEN", "CLOSED")
            or not isinstance(body, str)
        ):
            raise ValueError(
                "issue requires a positive number, OPEN or CLOSED state, and text body"
            )
        if number in by_number:
            raise ValueError("duplicate issue number")
        by_number[number] = issue
    groups = []
    included: set[int] = set()
    for epic in config["epics"]:
        members = {
            n
            for n, issue in by_number.items()
            if n == epic
            or any(int(m) == epic for m in EPIC_LINE.findall(issue["body"]))
        }
        included.update(members)
        groups.append(
            (
                f"Epic #{epic}",
                sum(by_number[n]["state"] == "CLOSED" for n in members),
                len(members),
            )
        )
    extras = set(config["extra_issues"]) & by_number.keys()
    included.update(extras)
    groups.append(
        (
            "Extra issues",
            sum(by_number[n]["state"] == "CLOSED" for n in extras),
            len(extras),
        )
    )
    groups.append(
        (
            "Total",
            sum(by_number[n]["state"] == "CLOSED" for n in included),
            len(included),
        )
    )
    return groups


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("issues", help="gh issue list JSON file")
    parser.add_argument(
        "config", nargs="?", help="JSON file with epics and extra_issues arrays"
    )
    parser.add_argument("--warning-limit", type=int, default=1000)
    args = parser.parse_args()
    try:
        if args.warning_limit <= 0:
            raise ValueError("warning limit must be positive")
        issues = read_json(args.issues)
        if isinstance(issues, list) and len(issues) >= args.warning_limit:
            raise ValueError("export reached warning limit and may be truncated")
        groups = calculate(
            issues,
            read_json(args.config) if args.config else DEFAULT_CONFIG,
        )
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError) as exc:
        print(
            f"mvp_percent: {str(exc).splitlines()[0] if str(exc) else type(exc).__name__}",
            file=sys.stderr,
        )
        return 1
    for label, closed, total in groups:
        print(f"{label}: {closed}/{total} ({closed * 100 // total if total else 0}%)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
