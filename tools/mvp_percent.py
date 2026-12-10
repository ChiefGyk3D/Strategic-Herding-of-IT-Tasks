# SPDX-License-Identifier: Apache-2.0
"""Count closed issues in configured MVP groups from a local gh JSON export."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_CONFIG = {
    "epics": [1, 6, 7, 138, 123],
    "extra_issues": [214, 220, 221, 222, 223],
}
EPIC_LINE = re.compile(r"^\s*Epic:\s*#(\d+)\s*$", re.MULTILINE)


def read_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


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
    args = parser.parse_args()
    try:
        groups = calculate(
            read_json(args.issues),
            read_json(args.config) if args.config else DEFAULT_CONFIG,
        )
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError) as exc:
        print(f"mvp_percent: {exc}", file=sys.stderr)
        return 1
    for label, closed, total in groups:
        print(f"{label}: {closed}/{total} ({closed * 100 // total if total else 0}%)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
