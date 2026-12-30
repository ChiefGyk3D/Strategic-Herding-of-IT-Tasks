#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only ephemeral in-memory SQLite query runner over local SHIT JSONL ledgers (issue #439).

Lives outside `shit/` so the package keeps its strict store-confinement rule (`tests/test_store_lint.py`:
only `shit/store.py` imports `sqlite3`). Zero subprocesses and zero network calls.

Defense-in-depth read-only guarantees:
1. Ephemeral `:memory:` database only; no on-disk SQLite files are ever opened or created.
2. Static pre-check rejects empty, oversized, NUL/control-laden, non-SELECT/WITH, or WITH RECURSIVE SQL.
3. C-level SQLite limits are applied BEFORE population (0 attached DBs, 0 triggers, 0 worker threads,
   expression depth, LIKE length, compound selects, columns, SQL length, and `SQLITE_LIMIT_LENGTH`).
4. Parameterized population enforces explicit row cap and wall-clock deadline across both scanned and
   inserted rows, plus `since_dt` window filtering across all tables including `contextrot`.
5. After population, `PRAGMA query_only = ON`, `enable_load_extension(False)`, and a strict allowlist
   `set_authorizer` allow ONLY `SQLITE_SELECT`, `SQLITE_READ` on allowlisted ledger tables, and a closed
   allowlist of safe read-only SQL functions; writes, `ATTACH`, `PRAGMA`, `DROP`, `CREATE`, `ALTER`,
   `VACUUM`, `SQLITE_RECURSIVE`, `sqlite_master`, `load_extension`, `zeroblob`, and `randomblob` are denied.
6. A progress handler enforces both wall-clock timeout and VM step count bounds.
7. Single-statement `conn.execute()` plus `fetchmany(limit + 1)` strictly caps returned rows, normalizes
   non-finite floats to `None`, disambiguates duplicate column names, and escapes text output safely.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any


def _sanitize_sys_path(repo_root: Path) -> None:
    """Put verified repository root first and drop untrusted cwd/site-packages entries when run as CLI."""
    real_root = str(repo_root.resolve())
    stdlib_prefixes = tuple(
        os.path.realpath(p)
        for p in (sys.base_prefix, sys.base_exec_prefix)
        if isinstance(p, str) and p
    )
    banned_segments = {
        "site-packages",
        "dist-packages",
        "vendor-packages",
        "local-packages",
    }
    cleaned = [real_root]
    for entry in sys.path:
        if not entry:
            continue
        real = os.path.realpath(entry)
        if real == real_root or real in cleaned:
            continue
        if any(seg in banned_segments for seg in Path(real).parts):
            continue
        if any(real == p or real.startswith(p + os.sep) for p in stdlib_prefixes):
            cleaned.append(real)
    sys.path[:] = cleaned


ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    _sanitize_sys_path(ROOT)
elif str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shit import _cli
from shit.errors import OK
from shit.observability import (
    LedgerBundle,
    clean_str,
    format_json_payload,
    format_ts,
    load_ledgers,
    normalize_issue,
    parse_since,
    parse_timestamp,
    resolve_state_dir,
    safe_float,
    safe_int,
    safe_rules,
)
from shit.query_spec import (
    ALLOWED_SQL_FUNCTIONS,
    ALLOWED_TABLES,
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_TIMEOUT_S,
    MAX_CELL_BYTES,
    MAX_POPULATED_ROWS,
    MAX_PROGRESS_TICKS,
    MAX_QUERY_ROWS,
    MAX_QUERY_TIMEOUT_S,
    MAX_RESULT_BYTES,
    MAX_SQL_CHARS,
    PROGRESS_INTERVAL_OPS,
    QueryRefusedError,
    QueryResult,
    describe_tables,
    disambiguate_columns,
    render_query_text,
    sanitize_cell,
    validate_query_bounds,
    validate_sql_text,
)


def _create_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE hooks_log ("
        "line_no INTEGER, ts TEXT, decision TEXT, mode TEXT, model TEXT, "
        "local_reachable INTEGER, local_step INTEGER, na INTEGER, rules_json TEXT, "
        "health TEXT, diagnostic TEXT, check_ms INTEGER, task_class TEXT, pace_mode TEXT, "
        "route TEXT, override INTEGER, client TEXT, repo TEXT, issue TEXT, session_id TEXT)"
    )
    conn.execute(
        "CREATE TABLE hooks_rules ("
        "line_no INTEGER, ts TEXT, decision TEXT, model TEXT, rule TEXT, client TEXT, repo TEXT)"
    )
    conn.execute(
        "CREATE TABLE worker_runs ("
        "source TEXT, line_no INTEGER, run_id TEXT, parent_run_id TEXT, task_id TEXT, "
        "issue TEXT, session_id TEXT, status TEXT, ts TEXT, task_class TEXT, model TEXT, "
        "client TEXT, provider TEXT, role TEXT, exit_code INTEGER, seconds REAL, "
        "prompt_bytes INTEGER, attempt INTEGER)"
    )
    conn.execute(
        "CREATE TABLE outcomes ("
        "line_no INTEGER, date TEXT, card TEXT, issue TEXT, agent TEXT, shape TEXT, "
        "review_rounds INTEGER, rework_rounds INTEGER, findings_total INTEGER, "
        "findings_critical INTEGER, findings_important INTEGER, findings_minor INTEGER, "
        "tokens INTEGER, requests INTEGER, model TEXT, credits_used INTEGER, outcome TEXT, "
        "attempts INTEGER, intervention_minutes INTEGER, defects_after_approval INTEGER)"
    )
    conn.execute(
        "CREATE TABLE audit_events ("
        "source TEXT, line_no INTEGER, seq INTEGER, ts TEXT, event TEXT, actor TEXT, detail_json TEXT)"
    )
    conn.execute(
        "CREATE TABLE contextrot ("
        "session_id TEXT, start_ts INTEGER, compactions INTEGER, turns INTEGER, total_turns INTEGER, degraded INTEGER)"
    )
    conn.execute(
        "CREATE TABLE all_events ("
        "source TEXT, ts TEXT, kind TEXT, session_id TEXT, run_id TEXT, parent_run_id TEXT, "
        "issue TEXT, client TEXT, model TEXT, decision TEXT, status TEXT, rule TEXT, "
        "exit_code INTEGER, seconds REAL, tokens INTEGER)"
    )


def _bool_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    return None


def _populate_tables(
    conn: sqlite3.Connection,
    bundle: LedgerBundle,
    since_dt: dt.datetime | None,
    *,
    deadline: float,
    max_rows: int = MAX_POPULATED_ROWS,
) -> None:
    inserted = 0
    scanned = 0

    def _tick_scan() -> None:
        nonlocal scanned
        scanned += 1
        if scanned & 255 == 0 and time.monotonic() > deadline:
            raise QueryRefusedError(
                "ledger population aborted: execution time limit exceeded"
            )

    def _insert(stmt: str, params: tuple[Any, ...]) -> None:
        nonlocal inserted
        inserted += 1
        if inserted > max_rows:
            raise QueryRefusedError(
                f"ledger population exceeded row limit ({max_rows})"
            )
        if inserted & 255 == 0 and time.monotonic() > deadline:
            raise QueryRefusedError(
                "ledger population aborted: execution time limit exceeded"
            )
        conn.execute(stmt, params)

    for row in bundle.hooks.rows:
        _tick_scan()
        ts = parse_timestamp(row.get("ts"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        ts_str = format_ts(ts)
        line_no = safe_int(row.get("_line_no")) or 0
        decision = clean_str(row.get("decision"), 32)
        model = clean_str(row.get("model"), 64)
        client = clean_str(row.get("client"), 64)
        repo = clean_str(row.get("repo"), 128)
        issue = normalize_issue(row.get("issue")) or normalize_issue(row.get("brief"))
        session_id = clean_str(row.get("session_id"), 128)
        rules = safe_rules(row.get("rules"))
        rules_json = json.dumps(list(rules), separators=(",", ":"), ensure_ascii=True)
        check_ms = safe_int(row.get("check_ms"))
        _insert(
            "INSERT INTO hooks_log VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                line_no,
                ts_str,
                decision,
                clean_str(row.get("mode"), 16),
                model,
                _bool_int(row.get("local_reachable")),
                _bool_int(row.get("local_step")),
                _bool_int(row.get("na")),
                rules_json,
                clean_str(row.get("health"), 32),
                clean_str(row.get("diagnostic"), 64),
                check_ms,
                clean_str(row.get("class"), 64),
                clean_str(row.get("pace_mode"), 32),
                clean_str(row.get("route"), 16),
                _bool_int(row.get("override")),
                client,
                repo,
                issue,
                session_id,
            ),
        )
        for rname in rules:
            _insert(
                "INSERT INTO hooks_rules VALUES (?, ?, ?, ?, ?, ?, ?)",
                (line_no, ts_str, decision, model, rname, client, repo),
            )
        _insert(
            "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "hooks",
                ts_str,
                "guard",
                session_id,
                clean_str(row.get("run_id") or row.get("run"), 64),
                clean_str(row.get("parent_run_id"), 64),
                issue,
                client,
                model,
                decision,
                clean_str(row.get("health"), 32),
                rules[0] if rules else "",
                None,
                round(check_ms / 1000.0, 3)
                if check_ms is not None and check_ms >= 0
                else None,
                None,
            ),
        )

    for ledger, default_client in bundle.worker_ledgers():
        for row in ledger.rows:
            _tick_scan()
            ts = parse_timestamp(row.get("ts"))
            if since_dt is not None and (ts is None or ts < since_dt):
                continue
            ts_str = format_ts(ts)
            run_id = clean_str(row.get("run") or row.get("run_id"), 64)
            parent_run_id = clean_str(row.get("parent_run_id"), 64)
            task_id = clean_str(row.get("task_id"), 128)
            issue = normalize_issue(row.get("issue")) or normalize_issue(task_id)
            session_id = clean_str(row.get("session_id"), 128)
            status = clean_str(row.get("status"), 32)
            client = clean_str(row.get("client"), 64) or default_client
            model = clean_str(row.get("model"), 128)
            exit_code = safe_int(row.get("exit"))
            seconds = safe_float(row.get("seconds"))
            tokens = safe_int(row.get("tokens"))
            _insert(
                "INSERT INTO worker_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ledger.source,
                    safe_int(row.get("_line_no")) or 0,
                    run_id,
                    parent_run_id,
                    task_id,
                    issue,
                    session_id,
                    status,
                    ts_str,
                    clean_str(row.get("class"), 64),
                    model,
                    client,
                    clean_str(row.get("provider"), 64),
                    clean_str(row.get("role"), 64),
                    exit_code,
                    seconds,
                    safe_int(row.get("prompt_bytes")),
                    safe_int(row.get("attempt")),
                ),
            )
            _insert(
                "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ledger.source,
                    ts_str,
                    "run",
                    session_id,
                    run_id,
                    parent_run_id,
                    issue,
                    client,
                    model,
                    "",
                    status,
                    "",
                    exit_code,
                    seconds,
                    tokens,
                ),
            )

    for row in bundle.outcomes.rows:
        _tick_scan()
        ts = parse_timestamp(row.get("date"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        ts_str = format_ts(ts)
        card = clean_str(row.get("card"), 256)
        issue = normalize_issue(card) or normalize_issue(row.get("issue"))
        raw_findings = row.get("findings")
        findings: Mapping[str, Any] = (
            raw_findings if isinstance(raw_findings, Mapping) else {}
        )
        f_crit = safe_int(findings.get("critical")) or 0
        f_imp = safe_int(findings.get("important")) or 0
        f_min = safe_int(findings.get("minor")) or 0
        f_unr = safe_int(findings.get("unrated")) or 0
        f_tot = f_crit + f_imp + f_min + f_unr
        agent = clean_str(row.get("agent"), 64)
        model = clean_str(row.get("model"), 128)
        outcome_val = clean_str(row.get("outcome"), 32) or "accepted"
        tokens = safe_int(row.get("tokens"))
        _insert(
            "INSERT INTO outcomes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                safe_int(row.get("_line_no")) or 0,
                clean_str(row.get("date"), 16),
                card,
                issue,
                agent,
                clean_str(row.get("shape"), 64),
                safe_int(row.get("review_rounds")),
                safe_int(row.get("rework_rounds")),
                f_tot,
                f_crit,
                f_imp,
                f_min,
                tokens,
                safe_int(row.get("requests")),
                model,
                safe_int(row.get("credits_used")),
                outcome_val,
                safe_int(row.get("attempts")),
                safe_int(row.get("intervention_minutes")),
                safe_int(row.get("defects_after_approval")),
            ),
        )
        _insert(
            "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "outcomes",
                ts_str,
                "outcome",
                "",
                "",
                "",
                issue,
                agent,
                model,
                "",
                outcome_val,
                "",
                None,
                None,
                tokens,
            ),
        )

    for row in bundle.egress.rows:
        _tick_scan()
        ts = parse_timestamp(row.get("ts"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        ts_str = format_ts(ts)
        raw_detail = row.get("detail")
        detail: Mapping[str, Any] = (
            raw_detail if isinstance(raw_detail, Mapping) else {}
        )
        detail_json = json.dumps(
            detail, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )[:4096]
        event = clean_str(row.get("event"), 64)
        actor = clean_str(row.get("actor"), 64)
        _insert(
            "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "egress",
                safe_int(row.get("_line_no")) or 0,
                safe_int(row.get("seq")),
                ts_str,
                event,
                actor,
                detail_json,
            ),
        )
        _insert(
            "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "egress",
                ts_str,
                "egress",
                "",
                clean_str(detail.get("run_id"), 64),
                "",
                "",
                actor,
                "",
                "deny" if "deny" in event else "allow",
                event,
                "",
                None,
                None,
                None,
            ),
        )

    for row in bundle.contextrot.rows:
        _tick_scan()
        start_ts = safe_int(row.get("start_ts"))
        ts = parse_timestamp(start_ts)
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        _insert(
            "INSERT INTO contextrot VALUES (?, ?, ?, ?, ?, ?)",
            (
                clean_str(row.get("session_id"), 128),
                start_ts,
                safe_int(row.get("compactions")),
                safe_int(row.get("turns")),
                safe_int(row.get("total_turns")),
                _bool_int(row.get("degraded")),
            ),
        )

    conn.commit()


def _readonly_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    dbname: str | None,
    source: str | None,
) -> int:
    """Strict allowlist SQLite authorizer: SELECT + allowlisted table reads + allowlisted read-only functions only."""
    del source
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if dbname not in (None, "", "main"):
            return sqlite3.SQLITE_DENY
        if arg1 in (None, "") or arg1 in ALLOWED_TABLES:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION:
        if isinstance(arg2, str) and arg2.lower() in ALLOWED_SQL_FUNCTIONS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY


def _apply_engine_limits(conn: sqlite3.Connection) -> None:
    limits = (
        (sqlite3.SQLITE_LIMIT_ATTACHED, 0),
        (sqlite3.SQLITE_LIMIT_COLUMN, 64),
        (sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 8),
        (sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 32),
        (sqlite3.SQLITE_LIMIT_FUNCTION_ARG, 16),
        (sqlite3.SQLITE_LIMIT_LENGTH, MAX_CELL_BYTES),
        (sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 128),
        (sqlite3.SQLITE_LIMIT_SQL_LENGTH, MAX_SQL_CHARS),
        (sqlite3.SQLITE_LIMIT_TRIGGER_DEPTH, 0),
        (sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 64),
        (sqlite3.SQLITE_LIMIT_WORKER_THREADS, 0),
    )
    for code, cap in limits:
        conn.setlimit(code, cap)


def execute_query(
    bundle: LedgerBundle,
    sql: str,
    *,
    now: dt.datetime,
    since: str = "",
    limit: int = DEFAULT_QUERY_LIMIT,
    timeout_s: float = DEFAULT_QUERY_TIMEOUT_S,
    max_populated_rows: int = MAX_POPULATED_ROWS,
    max_result_bytes: int = MAX_RESULT_BYTES,
) -> QueryResult:
    """Execute one strictly read-only SQLite SELECT query over local JSONL ledgers in an ephemeral :memory: DB."""
    validated = validate_sql_text(sql)
    limit, timeout_s = validate_query_bounds(limit=limit, timeout_s=timeout_s)
    if (
        isinstance(max_populated_rows, bool)
        or not isinstance(max_populated_rows, int)
        or not 1 <= max_populated_rows <= MAX_POPULATED_ROWS
    ):
        raise QueryRefusedError(
            f"max_populated_rows must be between 1 and {MAX_POPULATED_ROWS}"
        )
    if (
        isinstance(max_result_bytes, bool)
        or not isinstance(max_result_bytes, int)
        or not 1 <= max_result_bytes <= MAX_RESULT_BYTES
    ):
        raise QueryRefusedError(
            f"max_result_bytes must be between 1 and {MAX_RESULT_BYTES}"
        )
    since_dt = parse_since(since, now) if since else None

    started = time.monotonic()
    deadline = started + timeout_s

    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        if hasattr(conn, "enable_load_extension"):
            conn.enable_load_extension(False)
        _apply_engine_limits(conn)
        conn.execute("BEGIN")
        _create_tables(conn)
        _populate_tables(
            conn, bundle, since_dt, deadline=deadline, max_rows=max_populated_rows
        )

        # Lock down completely before preparing or running ANY user SQL.
        conn.execute("PRAGMA query_only = ON")
        conn.set_authorizer(_readonly_authorizer)

        ticks = [0]

        def _progress() -> int:
            ticks[0] += 1
            if ticks[0] > MAX_PROGRESS_TICKS or time.monotonic() > deadline:
                return 1
            return 0

        conn.set_progress_handler(_progress, PROGRESS_INTERVAL_OPS)
        rows_acc: list[tuple[Any, ...]] = []
        truncated = False
        try:
            cursor = conn.execute(validated)
            if cursor.description is None:
                raise QueryRefusedError("query returned no result columns")
            columns = disambiguate_columns([str(col[0]) for col in cursor.description])
            total_bytes = len(
                json.dumps(
                    list(columns),
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).replace("::", r":\u003a")
            )
            if total_bytes > max_result_bytes:
                raise QueryRefusedError(
                    f"query result exceeded byte limit ({max_result_bytes} bytes)"
                )
            while True:
                if time.monotonic() > deadline:
                    raise QueryRefusedError(
                        "query aborted: execution time limit exceeded"
                    )
                raw_row = cursor.fetchone()
                if raw_row is None:
                    break
                if len(rows_acc) >= limit:
                    truncated = True
                    break
                clean_row = tuple(sanitize_cell(cell) for cell in raw_row)
                row_json = json.dumps(
                    dict(zip(columns, clean_row, strict=True)),
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).replace("::", r":\u003a")
                total_bytes += len(row_json) + 1
                if total_bytes > max_result_bytes:
                    raise QueryRefusedError(
                        f"query result exceeded byte limit ({max_result_bytes} bytes)"
                    )
                rows_acc.append(clean_row)
        except sqlite3.OperationalError as exc:
            msg = str(exc)
            if "interrupted" in msg.lower():
                raise QueryRefusedError(
                    "query aborted: execution time or operation limit exceeded"
                ) from None
            if "not authorized" in msg.lower():
                raise QueryRefusedError(
                    f"query refused by read-only authorizer: {msg}"
                ) from None
            raise QueryRefusedError(f"SQL error: {msg}") from None
        except sqlite3.DatabaseError as exc:
            raise QueryRefusedError(f"query refused: {exc}") from None
        except sqlite3.ProgrammingError as exc:
            raise QueryRefusedError(
                f"query refused (single SELECT statement only): {exc}"
            ) from None

        rows = tuple(rows_acc)
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return QueryResult(
            columns=columns,
            rows=rows,
            truncated=truncated,
            row_count=len(rows),
            limit=limit,
            elapsed_ms=elapsed_ms,
        )
    finally:
        conn.close()


def _build_parser():
    parser = _cli.SafeParser(
        prog="ledger_query.py",
        description=(
            "Run one strictly read-only SQLite SELECT query over local SHIT JSONL ledgers in an ephemeral "
            "in-memory database. Writes, ATTACH, PRAGMA, load_extension, and recursive CTEs are denied."
        ),
    )
    parser.add_argument(
        "sql",
        nargs="?",
        default="",
        help="read-only SELECT (or non-recursive WITH) query to run",
    )
    parser.add_argument(
        "--tables",
        action="store_true",
        help="list available virtual ledger tables and their columns instead of running SQL",
    )
    parser.add_argument(
        "--since",
        default="",
        help="pre-filter ledger rows at or after this window (e.g. 24h, 7d, ISO-8601)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_QUERY_LIMIT,
        help=f"maximum rows returned (1..{MAX_QUERY_ROWS}, default {DEFAULT_QUERY_LIMIT})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_QUERY_TIMEOUT_S,
        help=(
            f"execution timeout in seconds (0.05..{MAX_QUERY_TIMEOUT_S:g}, default {DEFAULT_QUERY_TIMEOUT_S:g})"
        ),
    )
    parser.add_argument(
        "--state-dir",
        default="",
        help="override the SHIT state directory (default: $SHIT_STATE_DIR, $XDG_STATE_HOME/shit, or ~/.local/state/shit)",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
    out=None,
    err=None,
) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    env_map = os.environ if env is None else env
    stamp = now or dt.datetime.now(dt.UTC)
    try:
        args = _build_parser().parse_args(argv)
        if args.tables:
            tables = describe_tables()
            if args.as_json:
                print(
                    format_json_payload(
                        "shit query", {"tables": tables}, now=stamp, ok=True
                    ),
                    file=out,
                )
            else:
                for item in tables:
                    cols = ", ".join(
                        f"{c['name']} {c['type']}" for c in item["columns"]
                    )
                    print(f"{item['table']}: {cols}", file=out)
            return OK
        if not args.sql.strip():
            raise QueryRefusedError("pass a SQL SELECT statement or --tables")
        state_dir = resolve_state_dir(env_map, args.state_dir)
        bundle = load_ledgers(state_dir)
        result = execute_query(
            bundle,
            args.sql,
            now=stamp,
            since=args.since,
            limit=args.limit,
            timeout_s=args.timeout,
        )
        if args.as_json:
            payload = {
                **result.to_dict(),
                "since": args.since,
                "sources": bundle.summary_by_source(),
            }
            print(
                format_json_payload("shit query", payload, now=stamp, ok=True),
                file=out,
            )
        else:
            for line in render_query_text(result):
                print(line, file=out)
        return OK
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else OK
    except _cli.EXPECTED as exc:
        code = _cli.error_code(exc)
        print(
            f"shit: {_cli.ALL_MESSAGES.get(code, _cli.ALL_MESSAGES[1])} (exit {code})",
            file=err,
        )
        return code


if __name__ == "__main__":
    raise SystemExit(main())
