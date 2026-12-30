# SPDX-License-Identifier: Apache-2.0
"""Tests for read-only ephemeral `:memory:` SQLite analytics (`scripts/ledger_query.py` and `shit query`)."""

from __future__ import annotations

import datetime as dt
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
import _netguard

from shit import cli_query, observability, query_spec

ROOT = Path(__file__).resolve().parent.parent
NOW = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.UTC)
GUARD = _netguard.NetGuard()


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "ledger_query", ROOT / "scripts" / "ledger_query.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lq = _load_runner()


def setUpModule():
    GUARD.install()


def tearDownModule():
    GUARD.uninstall()


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=True) for r in rows) + "\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o600)


class LedgerQueryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name).resolve() / "state"
        self.state.mkdir(mode=0o700)
        self.before_net = len(GUARD.attempts)

        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-30T10:00:00Z",
                    "decision": "deny",
                    "mode": "block",
                    "model": "m-alpha",
                    "client": "client-1",
                    "repo": "org/app",
                    "rules": ["issue-card", "local-first"],
                    "check_ms": 20,
                    "health": "ok",
                },
                {
                    "ts": "2026-12-30T11:00:00Z",
                    "decision": "allow",
                    "mode": "block",
                    "model": "m-beta",
                    "client": "client-2",
                    "repo": "org/app",
                    "rules": [],
                    "check_ms": 5,
                    "health": "ok",
                },
            ],
        )
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r1",
                    "ts": "2026-12-30T10:30:00Z",
                    "issue": "org/app#439",
                    "status": "finished",
                    "model": "m-alpha",
                    "exit": 0,
                    "seconds": 12.5,
                    "tokens": 800,
                }
            ],
        )
        ctx_dir = self.state / "hooks" / "contextrot"
        ctx_dir.mkdir(parents=True, mode=0o700)
        os.chmod(ctx_dir.parent, 0o700)
        os.chmod(ctx_dir, 0o700)
        stale_ts = int((NOW - dt.timedelta(days=10)).timestamp())
        fresh_ts = int((NOW - dt.timedelta(hours=1)).timestamp())
        (ctx_dir / "old.json").write_text(
            json.dumps({"session_id": "old-s", "start_ts": stale_ts, "turns": 50}),
            encoding="utf-8",
        )
        (ctx_dir / "new.json").write_text(
            json.dumps({"session_id": "new-s", "start_ts": fresh_ts, "turns": 10}),
            encoding="utf-8",
        )
        os.chmod(ctx_dir / "old.json", 0o600)
        os.chmod(ctx_dir / "new.json", 0o600)

    def tearDown(self):
        self.assertEqual(GUARD.attempts[self.before_net :], [])

    def test_select_queries_and_contextrot_since_window(self):
        bundle = observability.load_ledgers(self.state)
        res = lq.execute_query(
            bundle,
            "SELECT decision, count(*) AS n FROM hooks_log GROUP BY decision ORDER BY decision",
            now=NOW,
        )
        self.assertEqual(res.columns, ("decision", "n"))
        self.assertEqual(res.rows, (("allow", 1), ("deny", 1)))

        # Contextrot respects --since window
        ctx_res = lq.execute_query(
            bundle,
            "SELECT session_id FROM contextrot ORDER BY session_id",
            now=NOW,
            since="24h",
        )
        self.assertEqual(ctx_res.rows, (("new-s",),))

    def test_non_finite_float_normalized_to_null_for_json(self):
        bundle = observability.load_ledgers(self.state)
        res = lq.execute_query(bundle, "SELECT 1e999 AS huge, -1e999 AS neg", now=NOW)
        self.assertEqual(res.rows, ((None, None),))
        encoded = observability.format_json_payload(
            "shit query", res.to_dict(), now=NOW, ok=True
        )
        parsed = json.loads(encoded)
        self.assertEqual(parsed["rows"], [{"huge": None, "neg": None}])

    def test_duplicate_column_aliases_disambiguated(self):
        bundle = observability.load_ledgers(self.state)
        res = lq.execute_query(bundle, "SELECT 1 AS x, 2 AS x, 3 AS x", now=NOW)
        self.assertEqual(res.columns, ("x", "x_2", "x_3"))
        self.assertEqual(res.to_dict()["rows"], [{"x": 1, "x_2": 2, "x_3": 3}])

    def test_seven_layer_readonly_defenses_block_all_attacks(self):
        bundle = observability.load_ledgers(self.state)
        hostile_queries = (
            "",
            "   ",
            "INSERT INTO hooks_log (line_no) VALUES (99)",
            "UPDATE hooks_log SET decision = 'allow'",
            "DELETE FROM hooks_log",
            "DROP TABLE hooks_log",
            "CREATE TABLE evil (a INT)",
            "ALTER TABLE hooks_log ADD COLUMN pwn TEXT",
            "VACUUM",
            "PRAGMA user_version",
            "ATTACH DATABASE ':memory:' AS extra",
            "SELECT * FROM sqlite_master",
            "SELECT * FROM sqlite_schema",
            "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x<10) SELECT x FROM cnt",
            "SELECT load_extension('evil.so')",
            "SELECT zeroblob(100000000)",
            "SELECT randomblob(100000000)",
            "SELECT 1; DROP TABLE hooks_log",
            "SELECT 1\x00FROM hooks_log",
            "SELECT " + ("1+" * 2500) + "1",
        )
        for sql in hostile_queries:
            with (
                self.subTest(sql=sql[:60]),
                self.assertRaises(query_spec.QueryRefusedError),
            ):
                lq.execute_query(bundle, sql, now=NOW)

    def test_population_row_cap_and_filtered_scan_deadline(self):
        bundle = observability.load_ledgers(self.state)
        with self.assertRaises(query_spec.QueryRefusedError):
            lq.execute_query(bundle, "SELECT 1", now=NOW, max_populated_rows=1)

        # Filtered-out rows still enforce the population deadline
        many = [{"ts": "2020-01-01T00:00:00Z", "decision": "allow"} for _ in range(600)]
        _write_jsonl(self.state / "hooks" / "log.jsonl", many)
        old_bundle = observability.load_ledgers(self.state)
        clock = iter([100.0, 105.0, 110.0, 115.0])
        with (
            mock.patch.object(
                lq.time, "monotonic", side_effect=lambda: next(clock, 200.0)
            ),
            self.assertRaises(query_spec.QueryRefusedError),
        ):
            lq.execute_query(
                old_bundle, "SELECT 1", now=NOW, since="24h", timeout_s=0.1
            )

    def test_render_escapes_control_and_workflow_sequences(self):
        res = query_spec.QueryResult(
            columns=("col\x1b[31m::bad",),
            rows=(("val\n::error::x\u202eflip",),),
            truncated=False,
            row_count=1,
            limit=10,
            elapsed_ms=1.0,
        )
        rendered = "\n".join(query_spec.render_query_text(res))
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\u202e", rendered)
        self.assertNotIn("::", rendered)

    def test_runner_cli_and_pure_package_cli_query(self):
        # 1. Pure-package `shit query --tables --json`
        out, err = io.StringIO(), io.StringIO()
        code = cli_query.main(["--tables", "--json"], now=NOW, out=out, err=err)
        self.assertEqual((code, err.getvalue()), (0, ""))
        tables_doc = json.loads(out.getvalue())
        self.assertEqual(tables_doc["command"], "shit query")
        self.assertEqual(
            {t["table"] for t in tables_doc["tables"]}, query_spec.ALLOWED_TABLES
        )

        # 2. Pure-package `shit query "SELECT ..." --json` validates and emits plan
        out2, err2 = io.StringIO(), io.StringIO()
        code2 = cli_query.main(
            [
                "SELECT count(*) FROM hooks_log",
                "--state-dir",
                str(self.state),
                "--json",
            ],
            now=NOW,
            out=out2,
            err=err2,
        )
        self.assertEqual((code2, err2.getvalue()), (0, ""))
        plan = json.loads(out2.getvalue())
        self.assertEqual(plan["mode"], "plan")
        self.assertEqual(plan["runner"], "scripts/ledger_query.py")

        # 3. Pure-package refuses non-SELECT statically
        out3, err3 = io.StringIO(), io.StringIO()
        code3 = cli_query.main(["DROP TABLE hooks_log"], now=NOW, out=out3, err=err3)
        self.assertEqual(code3, 2)

        # 4. External runner executes end-to-end with --json
        out4, err4 = io.StringIO(), io.StringIO()
        code4 = lq.main(
            [
                "SELECT count(*) AS n FROM all_events",
                "--state-dir",
                str(self.state),
                "--json",
            ],
            now=NOW,
            out=out4,
            err=err4,
        )
        self.assertEqual((code4, err4.getvalue()), (0, ""))
        res_doc = json.loads(out4.getvalue())
        self.assertEqual(res_doc["command"], "shit query")
        self.assertEqual(res_doc["rows"], [{"n": 3}])

    def test_result_byte_cap_and_fetch_deadline_refuse_oversized_or_slow_results(self):
        # R1-01: total result byte cap stops oversized result materialization
        big_text = "x" * 1024
        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-30T10:00:00Z",
                    "decision": "allow",
                    "repo": big_text[:120],
                    "session_id": big_text[:120],
                }
                for _ in range(30)
            ],
        )
        bundle = observability.load_ledgers(self.state)
        with self.assertRaises(query_spec.QueryRefusedError):
            lq.execute_query(
                bundle,
                "SELECT repo, session_id, repo, session_id FROM hooks_log",
                now=NOW,
                max_result_bytes=512,
            )

        # R1-04 defense-in-depth on SQL cells
        self.assertEqual(query_spec.sanitize_cell("ok\ud800bad"), "okbad")

    def test_result_byte_cap_accounts_for_ascii_json_expansion_and_column_keys(self):
        # R2-01: emoji (4 UTF-8 bytes -> 12 ASCII JSON bytes) + repeated column keys
        emoji_val = "\U0001f600" * 30  # 120 UTF-8 bytes -> 360 ASCII JSON bytes
        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-30T10:00:00Z",
                    "decision": "allow",
                    "session_id": emoji_val,
                }
                for _ in range(3)
            ],
        )
        bundle = observability.load_ledgers(self.state)
        # Raw UTF-8 is ~360 bytes, but ASCII JSON serialization is > 1200 bytes
        with self.assertRaises(query_spec.QueryRefusedError):
            lq.execute_query(
                bundle,
                "SELECT session_id AS very_long_column_alias_name FROM hooks_log",
                now=NOW,
                max_result_bytes=700,
            )

    def test_override_caps_reject_values_above_hard_maxima(self):
        # Copilot 5095101309: callers cannot bypass MAX_POPULATED_ROWS or MAX_RESULT_BYTES
        bundle = observability.load_ledgers(self.state)
        for kw in (
            {"max_populated_rows": 0},
            {"max_populated_rows": query_spec.MAX_POPULATED_ROWS + 1},
            {"max_populated_rows": True},
            {"max_result_bytes": 0},
            {"max_result_bytes": query_spec.MAX_RESULT_BYTES + 1},
            {"max_result_bytes": True},
        ):
            with (
                self.subTest(kw=kw),
                self.assertRaises(query_spec.QueryRefusedError),
            ):
                lq.execute_query(bundle, "SELECT 1", now=NOW, **kw)


if __name__ == "__main__":
    unittest.main()
