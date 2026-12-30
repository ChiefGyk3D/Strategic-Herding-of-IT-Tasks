# SPDX-License-Identifier: Apache-2.0
"""Pure-package virtual ledger table catalog, SQL static pre-validation, and result rendering (issue #439).

This module performs zero database connections, zero subprocess calls, and zero network calls so the
core package preserves its store-confinement invariants. The ephemeral read-only in-memory runner lives
outside the package in `scripts/ledger_query.py` and shares these exact schemas, bounds, and formatters.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import USAGE
from .observability import ObservabilityError, clean_line

MAX_SQL_CHARS = 4096
DEFAULT_QUERY_LIMIT = 200
MAX_QUERY_ROWS = 2000
DEFAULT_QUERY_TIMEOUT_S = 2.0
MAX_QUERY_TIMEOUT_S = 10.0
PROGRESS_INTERVAL_OPS = 1000
MAX_PROGRESS_TICKS = 500
MAX_CELL_BYTES = 65_536
MAX_RESULT_BYTES = 4 * 1024 * 1024
MAX_POPULATED_ROWS = 200_000

ALLOWED_TABLES: frozenset[str] = frozenset(
    {
        "hooks_log",
        "hooks_rules",
        "worker_runs",
        "outcomes",
        "audit_events",
        "contextrot",
        "all_events",
    }
)

# Closed allowlist of safe read-only scalar, aggregate, date, and JSON SQL functions.
ALLOWED_SQL_FUNCTIONS: frozenset[str] = frozenset(
    {
        "abs",
        "avg",
        "coalesce",
        "count",
        "date",
        "datetime",
        "glob",
        "group_concat",
        "ifnull",
        "iif",
        "instr",
        "json_array_length",
        "json_extract",
        "json_type",
        "julianday",
        "length",
        "like",
        "lower",
        "ltrim",
        "max",
        "min",
        "nullif",
        "round",
        "rtrim",
        "strftime",
        "substr",
        "substring",
        "sum",
        "time",
        "total",
        "trim",
        "typeof",
        "unixepoch",
        "upper",
    }
)

TABLE_SCHEMAS: Mapping[str, tuple[tuple[str, str], ...]] = {
    "hooks_log": (
        ("line_no", "INTEGER"),
        ("ts", "TEXT"),
        ("decision", "TEXT"),
        ("mode", "TEXT"),
        ("model", "TEXT"),
        ("local_reachable", "INTEGER"),
        ("local_step", "INTEGER"),
        ("na", "INTEGER"),
        ("rules_json", "TEXT"),
        ("health", "TEXT"),
        ("diagnostic", "TEXT"),
        ("check_ms", "INTEGER"),
        ("task_class", "TEXT"),
        ("pace_mode", "TEXT"),
        ("route", "TEXT"),
        ("override", "INTEGER"),
        ("client", "TEXT"),
        ("repo", "TEXT"),
        ("issue", "TEXT"),
        ("session_id", "TEXT"),
    ),
    "hooks_rules": (
        ("line_no", "INTEGER"),
        ("ts", "TEXT"),
        ("decision", "TEXT"),
        ("model", "TEXT"),
        ("rule", "TEXT"),
        ("client", "TEXT"),
        ("repo", "TEXT"),
    ),
    "worker_runs": (
        ("source", "TEXT"),
        ("line_no", "INTEGER"),
        ("run_id", "TEXT"),
        ("parent_run_id", "TEXT"),
        ("task_id", "TEXT"),
        ("issue", "TEXT"),
        ("session_id", "TEXT"),
        ("status", "TEXT"),
        ("ts", "TEXT"),
        ("task_class", "TEXT"),
        ("model", "TEXT"),
        ("client", "TEXT"),
        ("provider", "TEXT"),
        ("role", "TEXT"),
        ("exit_code", "INTEGER"),
        ("seconds", "REAL"),
        ("prompt_bytes", "INTEGER"),
        ("attempt", "INTEGER"),
    ),
    "outcomes": (
        ("line_no", "INTEGER"),
        ("date", "TEXT"),
        ("card", "TEXT"),
        ("issue", "TEXT"),
        ("agent", "TEXT"),
        ("shape", "TEXT"),
        ("review_rounds", "INTEGER"),
        ("rework_rounds", "INTEGER"),
        ("findings_total", "INTEGER"),
        ("findings_critical", "INTEGER"),
        ("findings_important", "INTEGER"),
        ("findings_minor", "INTEGER"),
        ("tokens", "INTEGER"),
        ("requests", "INTEGER"),
        ("model", "TEXT"),
        ("credits_used", "INTEGER"),
        ("outcome", "TEXT"),
        ("attempts", "INTEGER"),
        ("intervention_minutes", "INTEGER"),
        ("defects_after_approval", "INTEGER"),
    ),
    "audit_events": (
        ("source", "TEXT"),
        ("line_no", "INTEGER"),
        ("seq", "INTEGER"),
        ("ts", "TEXT"),
        ("event", "TEXT"),
        ("actor", "TEXT"),
        ("detail_json", "TEXT"),
    ),
    "contextrot": (
        ("session_id", "TEXT"),
        ("start_ts", "INTEGER"),
        ("compactions", "INTEGER"),
        ("turns", "INTEGER"),
        ("total_turns", "INTEGER"),
        ("degraded", "INTEGER"),
    ),
    "all_events": (
        ("source", "TEXT"),
        ("ts", "TEXT"),
        ("kind", "TEXT"),
        ("session_id", "TEXT"),
        ("run_id", "TEXT"),
        ("parent_run_id", "TEXT"),
        ("issue", "TEXT"),
        ("client", "TEXT"),
        ("model", "TEXT"),
        ("decision", "TEXT"),
        ("status", "TEXT"),
        ("rule", "TEXT"),
        ("exit_code", "INTEGER"),
        ("seconds", "REAL"),
        ("tokens", "INTEGER"),
    ),
}

_BAD_SQL_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_LEADING_SELECT_RE = re.compile(r"^\s*(?:SELECT|WITH)\b", re.IGNORECASE)
_RECURSIVE_CTE_RE = re.compile(r"^\s*WITH\s+RECURSIVE\b", re.IGNORECASE)


class QueryRefusedError(ObservabilityError):
    """A SQL query was rejected by static validation, read-only authorizer, or resource bounds."""

    def __init__(self, message: str) -> None:
        super().__init__(message, USAGE)


@dataclass(frozen=True)
class QueryResult:
    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    truncated: bool
    row_count: int
    limit: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "columns": list(self.columns),
            "rows": [dict(zip(self.columns, row, strict=True)) for row in self.rows],
            "row_count": self.row_count,
            "limit": self.limit,
            "truncated": self.truncated,
            "elapsed_ms": self.elapsed_ms,
        }


def validate_sql_text(sql: str) -> str:
    """Static pre-check before preparation: single read-only SELECT/WITH, bounded length, no NUL/controls."""
    if not isinstance(sql, str):
        raise QueryRefusedError("SQL query must be a string")
    if len(sql) > MAX_SQL_CHARS:
        raise QueryRefusedError(
            f"SQL query exceeds maximum length of {MAX_SQL_CHARS} characters"
        )
    if _BAD_SQL_CTRL.search(sql):
        raise QueryRefusedError(
            "SQL query contains forbidden control or NUL characters"
        )
    stripped = sql.strip()
    if not stripped:
        raise QueryRefusedError("SQL query is empty")
    if not _LEADING_SELECT_RE.match(stripped):
        raise QueryRefusedError(
            "only read-only SELECT or non-recursive WITH queries are allowed"
        )
    if _RECURSIVE_CTE_RE.match(stripped):
        raise QueryRefusedError("recursive CTEs (WITH RECURSIVE) are not allowed")
    return stripped


def validate_query_bounds(
    *,
    limit: int = DEFAULT_QUERY_LIMIT,
    timeout_s: float = DEFAULT_QUERY_TIMEOUT_S,
) -> tuple[int, float]:
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_QUERY_ROWS
    ):
        raise QueryRefusedError(f"--limit must be between 1 and {MAX_QUERY_ROWS}")
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, int | float)
        or not math.isfinite(float(timeout_s))
        or not 0.05 <= float(timeout_s) <= MAX_QUERY_TIMEOUT_S
    ):
        raise QueryRefusedError(
            f"--timeout must be between 0.05 and {MAX_QUERY_TIMEOUT_S} seconds"
        )
    return limit, float(timeout_s)


def sanitize_cell(value: Any) -> Any:
    """Normalize SQL cell values for safe JSON and text output (non-finite floats -> None, no surrogates)."""
    if value is None or isinstance(value, (int, bool)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bytes):
        return value[:MAX_CELL_BYTES].decode("utf-8", errors="replace")
    return _SURROGATE_RE.sub("", str(value)[:MAX_CELL_BYTES])


def disambiguate_columns(raw_cols: Sequence[str]) -> tuple[str, ...]:
    """Ensure duplicate SQL column aliases never collapse silently in dict serialization."""
    used: set[str] = set()
    out: list[str] = []
    for raw in raw_cols:
        name = raw or "col"
        if name not in used:
            used.add(name)
            out.append(name)
            continue
        suffix = 2
        while f"{name}_{suffix}" in used:
            suffix += 1
        chosen = f"{name}_{suffix}"
        used.add(chosen)
        out.append(chosen)
    return tuple(out)


def describe_tables() -> list[dict[str, Any]]:
    return [
        {
            "table": name,
            "columns": [{"name": col, "type": col_type} for col, col_type in cols],
        }
        for name, cols in TABLE_SCHEMAS.items()
    ]


def render_query_text(result: QueryResult) -> list[str]:
    if not result.columns:
        return ["(no columns)"]
    safe_cols = [clean_line(c) for c in result.columns]
    header = " | ".join(safe_cols)
    sep = "-+-".join("-" * max(3, len(c)) for c in safe_cols)
    lines = [header, sep]
    for row in result.rows:
        lines.append(
            " | ".join("NULL" if v is None else clean_line(str(v)) for v in row)
        )
    suffix = " (truncated at limit)" if result.truncated else ""
    lines.append(f"({result.row_count} rows, {result.elapsed_ms} ms){suffix}")
    return lines
