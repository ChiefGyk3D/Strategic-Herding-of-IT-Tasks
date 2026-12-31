# SPDX-License-Identifier: Apache-2.0
"""Tests for portable local-first observability: `shit trace`, `shit hooks status`, and `shit digest --anomalies`."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401
import _netguard

from shit import cli, cli_hooks, cli_trace, digest, observability

NOW = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.UTC)
GUARD = _netguard.NetGuard()


def setUpModule():
    GUARD.install()


def tearDownModule():
    GUARD.uninstall()


def _write_jsonl(path: Path, rows: list[dict | str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    lines = [
        row if isinstance(row, str) else json.dumps(row, ensure_ascii=True)
        for row in rows
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def _max_tree_depth(nodes: list[dict]) -> int:
    best = 0
    stack = [(node, 1) for node in nodes]
    while stack:
        cur, depth = stack.pop()
        best = max(best, depth)
        for child in cur.get("children", []):
            stack.append((child, depth + 1))
    return best


def _count_runs(nodes: list[dict]) -> int:
    total = 0
    stack = list(nodes)
    while stack:
        cur = stack.pop()
        if cur.get("kind") == "run":
            total += 1
        stack.extend(cur.get("children", []))
    return total


class TraceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name).resolve() / "state"
        self.state.mkdir(mode=0o700)
        self.before_net = len(GUARD.attempts)

    def tearDown(self):
        self.assertEqual(GUARD.attempts[self.before_net :], [])

    def test_stitches_parent_child_guard_egress_and_outcomes(self):
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r-parent",
                    "status": "started",
                    "ts": "2026-12-30T10:00:00Z",
                    "issue": "org/repo#439",
                    "session_id": "sess-1",
                    "client": "worker-a",
                    "model": "model-alpha",
                    "role": "implementer",
                },
                {
                    "run": "r-parent",
                    "status": "finished",
                    "ts": "2026-12-30T10:01:00Z",
                    "exit": 0,
                    "seconds": 60.0,
                    "tokens": 1200,
                },
                {
                    "run": "r-child",
                    "parent_run_id": "r-parent",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:30Z",
                    "client": "worker-b",
                    "model": "model-beta",
                    "role": "reviewer",
                    "exit": 0,
                    "seconds": 12.5,
                    "tokens": 450,
                    "attempt": 2,
                },
            ],
        )
        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-30T10:00:10Z",
                    "decision": "allow",
                    "mode": "block",
                    "run_id": "r-parent",
                    "client": "worker-a",
                    "model": "model-alpha",
                    "rules": ["issue-card"],
                    "check_ms": 15,
                    "health": "ok",
                }
            ],
        )
        _write_jsonl(
            self.state / "egress-audit.jsonl",
            [
                {
                    "seq": 1,
                    "ts": "2026-12-30T10:00:20Z",
                    "event": "egress_allow",
                    "actor": "broker",
                    "detail": {"run_id": "r-child", "reason": "ok"},
                }
            ],
        )
        _write_jsonl(
            self.state / "outcomes.jsonl",
            [
                {
                    "date": "2026-12-30",
                    "card": "https://example.invalid/org/repo/issues/439",
                    "agent": "worker-a",
                    "outcome": "accepted",
                    "tokens": 300,
                    "attempts": 2,
                }
            ],
        )

        bundle = observability.load_ledgers(self.state)
        report = observability.build_trace(bundle, now=NOW, issue="#439")
        self.assertEqual(report["summary"]["total_runs"], 2)
        self.assertEqual(report["summary"]["total_events"], 5)
        self.assertEqual(report["summary"]["retries"], 2)
        self.assertEqual(report["summary"]["total_tokens"], 1950)
        self.assertFalse(report["summary"]["depth_capped"])
        self.assertEqual(len(report["roots"]), 1)
        issue_root = report["roots"][0]
        self.assertEqual(issue_root["node_id"], "issue:org/repo#439")
        run_node = next(c for c in issue_root["children"] if c["run_id"] == "r-parent")
        child_ids = {c["node_id"] for c in run_node["children"]}
        self.assertIn("worker-runs:r-child", child_ids)
        self.assertIn("hooks:1", child_ids)
        child_run = next(c for c in run_node["children"] if c["run_id"] == "r-child")
        self.assertEqual([c["node_id"] for c in child_run["children"]], ["egress:1"])

        # CLI --json emits uniform envelope and escapes :: safely
        out, err = io.StringIO(), io.StringIO()
        code = cli_trace.main(
            ["--state-dir", str(self.state), "--issue", "#439", "--json"],
            now=NOW,
            out=out,
            err=err,
        )
        self.assertEqual((code, err.getvalue()), (0, ""))
        raw_json = out.getvalue().strip()
        self.assertTrue(raw_json.isascii())
        self.assertNotIn("::", raw_json)
        parsed = json.loads(raw_json)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["command"], "shit trace")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["summary"]["total_runs"], 2)

    def test_deep_acyclic_chain_caps_depth_without_dropping_nodes_or_recursion_error(
        self,
    ):
        total_runs = 1200
        rows = []
        base_ts = dt.datetime(2026, 12, 30, 0, 0, 0, tzinfo=dt.UTC)
        for i in range(total_runs):
            row = {
                "run": f"r-{i:04d}",
                "status": "finished",
                "ts": (base_ts + dt.timedelta(seconds=i)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "exit": 0,
                "seconds": 0.1,
            }
            if i == 0:
                row["issue"] = "org/repo#999"
            else:
                row["parent_run_id"] = f"r-{i - 1:04d}"
            rows.append(row)
        _write_jsonl(self.state / "worker-runs.jsonl", rows)

        bundle = observability.load_ledgers(self.state)
        report = observability.build_trace(
            bundle, now=NOW, issue="#999", limit=total_runs
        )
        self.assertTrue(report["summary"]["depth_capped"])
        self.assertEqual(report["summary"]["total_runs"], total_runs)
        self.assertEqual(_count_runs(report["roots"]), total_runs)
        # Depth includes synthetic issue root (+1)
        self.assertLessEqual(
            _max_tree_depth(report["roots"]), observability.MAX_TRACE_DEPTH + 2
        )

        encoded = observability.format_json_payload(
            "shit trace", report, now=NOW, ok=True
        )
        decoded = json.loads(encoded)
        self.assertEqual(_count_runs(decoded["roots"]), total_runs)
        rendered = observability.render_trace_text(decoded)
        self.assertTrue(any("depth 64" in line for line in rendered))
        self.assertGreater(len(rendered), total_runs)

    def test_two_ledgers_same_run_id_filtered_and_unfiltered_object_identity(self):
        # Two distinct worker ledgers sharing the same run_id "shared-1" with different issues
        _write_jsonl(
            self.state / "codex-runs.jsonl",
            [
                {
                    "run": "shared-1",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:00Z",
                    "issue": "org/repo#100",
                    "exit": 0,
                }
            ],
        )
        _write_jsonl(
            self.state / "agy-runs.jsonl",
            [
                {
                    "run": "shared-1",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:05Z",
                    "issue": "org/repo#200",
                    "exit": 0,
                }
            ],
        )
        bundle = observability.load_ledgers(self.state)
        # Filtered: #200 must still match the agy run (anchor_cache gated on canonical node)
        rep200 = observability.build_trace(bundle, now=NOW, issue="#200")
        self.assertEqual(rep200["summary"]["total_runs"], 1)
        self.assertEqual(rep200["roots"][0]["node_id"], "issue:org/repo#200")

        # Unfiltered: unissued codex run stays orphan while agy run groups under #200
        _write_jsonl(
            self.state / "codex-runs.jsonl",
            [
                {
                    "run": "shared-2",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:00Z",
                    "exit": 0,
                }
            ],
        )
        _write_jsonl(
            self.state / "agy-runs.jsonl",
            [
                {
                    "run": "shared-2",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:05Z",
                    "issue": "org/repo#200",
                    "exit": 0,
                }
            ],
        )
        bundle2 = observability.load_ledgers(self.state)
        unfiltered = observability.build_trace(bundle2, now=NOW)
        root_ids = [r["node_id"] for r in unfiltered["roots"]]
        self.assertIn("codex-runs:shared-2", root_ids)
        self.assertIn("issue:org/repo#200", root_ids)

    def test_cyclic_parent_run_ids_do_not_loop(self):
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "a",
                    "parent_run_id": "b",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:00Z",
                },
                {
                    "run": "b",
                    "parent_run_id": "a",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:01Z",
                },
            ],
        )
        bundle = observability.load_ledgers(self.state)
        report = observability.build_trace(bundle, now=NOW)
        self.assertEqual(report["summary"]["total_runs"], 2)
        self.assertEqual(_count_runs(report["roots"]), 2)

    def test_refuses_symlinks_fifos_hardlinks_and_world_writable_ledgers(self):
        outside = Path(self._tmp.name).resolve() / "outside.jsonl"
        outside.write_text('{"ts":"2026-12-30T10:00:00Z"}\n', encoding="utf-8")
        os.chmod(outside, 0o600)

        # Symlink ledger
        sym = self.state / "worker-runs.jsonl"
        os.symlink(outside, sym)
        with self.assertRaises(observability.UnsafeLedgerError):
            observability.load_ledgers(self.state)
        sym.unlink()

        # Hardlink ledger
        os.link(outside, sym)
        with self.assertRaises(observability.UnsafeLedgerError):
            observability.load_ledgers(self.state)
        sym.unlink()

        # FIFO ledger
        os.mkfifo(sym)
        with self.assertRaises(observability.UnsafeLedgerError):
            observability.load_ledgers(self.state)
        sym.unlink()

        # World-writable ledger
        _write_jsonl(sym, [{"ts": "2026-12-30T10:00:00Z"}])
        os.chmod(sym, 0o666)
        with self.assertRaises(observability.UnsafeLedgerError):
            observability.load_ledgers(self.state)
        os.chmod(sym, 0o600)

        # Oversize ledger
        with self.assertRaises(observability.OversizedLedgerError):
            observability.load_ledgers(self.state, max_file_bytes=4)

        # Group-writable ancestor directory refused
        grp_dir = Path(self._tmp.name).resolve() / "grp_state"
        grp_dir.mkdir(mode=0o700)
        _write_jsonl(grp_dir / "worker-runs.jsonl", [{"ts": "2026-12-30T10:00:00Z"}])
        os.chmod(grp_dir, 0o770)
        with (
            patch("shit.trust.private_group", return_value=False),
            self.assertRaises(observability.UnsafeLedgerError),
        ):
            observability.load_ledgers(grp_dir)

        # Parent traversal in --state-dir
        with self.assertRaises(observability.UnsafeLedgerError):
            observability.resolve_state_dir({}, "../escape")


class HooksStatusTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name).resolve() / "state"
        self.state.mkdir(mode=0o700)

    def test_windowed_hooks_filters_and_uniform_json(self):
        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-20T09:00:00Z",
                    "decision": "deny",
                    "mode": "block",
                    "client": "client-a",
                    "repo": "org/old",
                    "model": "m1",
                    "rules": ["r1"],
                    "health": "ok",
                },
                {
                    "ts": "2026-12-30T09:00:00Z",
                    "decision": "deny",
                    "mode": "block",
                    "client": "client-a",
                    "repo": "org/app",
                    "model": "m1",
                    "rules": ["r1", "r2"],
                    "health": "ok",
                },
                {
                    "ts": "2026-12-30T10:00:00Z",
                    "decision": "allow",
                    "mode": "block",
                    "client": "client-b",
                    "repo": "org/app",
                    "model": "m2",
                    "rules": [],
                    "health": "ok",
                    "local_step": True,
                },
            ],
        )
        out, err = io.StringIO(), io.StringIO()
        code = cli_hooks.main(
            [
                "status",
                "--state-dir",
                str(self.state),
                "--since",
                "24h",
                "--client",
                "client-a",
                "--repo",
                "org/app",
                "--rule",
                "r1",
                "--json",
            ],
            now=NOW,
            out=out,
            err=err,
        )
        self.assertEqual((code, err.getvalue()), (0, ""))
        data = json.loads(out.getvalue())
        self.assertEqual(data["command"], "shit hooks status")
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["matched"], 1)
        self.assertEqual(data["total_retained"], 3)
        self.assertEqual(data["decisions"], {"deny": 1})
        self.assertEqual(data["rules"], {"r1": 1, "r2": 1})


class AnomalyDigestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name).resolve() / "state"
        self.state.mkdir(mode=0o700)

    def test_detects_lockout_rule_spike_retries_contextrot_malformed_and_truncated(
        self,
    ):
        # 4 denies for client-x on same day (lockout + rule spike) + 1 malformed line
        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-30T08:00:00Z",
                    "decision": "deny",
                    "client": "client-x",
                    "rules": ["issue-card"],
                    "health": "ok",
                },
                {
                    "ts": "2026-12-30T08:05:00Z",
                    "decision": "deny",
                    "client": "client-x",
                    "rules": ["issue-card"],
                    "health": "ok",
                },
                {
                    "ts": "2026-12-30T08:10:00Z",
                    "decision": "deny",
                    "client": "client-x",
                    "rules": ["issue-card"],
                    "health": "ok",
                },
                {
                    "ts": "2026-12-30T08:15:00Z",
                    "decision": "deny",
                    "client": "client-x",
                    "rules": ["issue-card"],
                    "health": "degraded",
                },
                "{bad json line",
            ],
        )
        # Worker retries
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r1",
                    "ts": "2026-12-30T09:00:00Z",
                    "issue": "org/repo#12",
                    "exit": 1,
                    "attempt": 3,
                }
            ],
        )
        # Contextrot: 1 stale (outside 24h) and 1 recent (inside 24h)
        ctx_dir = self.state / "hooks" / "contextrot"
        ctx_dir.mkdir(parents=True, mode=0o700)
        os.chmod(ctx_dir.parent, 0o700)
        os.chmod(ctx_dir, 0o700)
        stale_ts = int((NOW - dt.timedelta(days=10)).timestamp())
        fresh_ts = int((NOW - dt.timedelta(hours=2)).timestamp())
        (ctx_dir / "old.json").write_text(
            json.dumps(
                {
                    "session_id": "stale-sess",
                    "start_ts": stale_ts,
                    "compactions": 9,
                    "turns": 99,
                    "degraded": True,
                }
            ),
            encoding="utf-8",
        )
        (ctx_dir / "new.json").write_text(
            json.dumps(
                {
                    "session_id": "fresh-sess",
                    "start_ts": fresh_ts,
                    "compactions": 4,
                    "turns": 50,
                    "degraded": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(ctx_dir / "old.json", 0o600)
        os.chmod(ctx_dir / "new.json", 0o600)

        out, err = io.StringIO(), io.StringIO()
        code = digest.main(
            [
                "--anomalies",
                "--since",
                "24h",
                "--state-dir",
                str(self.state),
                "--fail-on-anomalies",
                "--json",
            ],
            now=NOW,
            out=out,
            err=err,
        )
        self.assertEqual(code, 14)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["command"], "shit digest")
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["prose_state"], "disabled")
        self.assertEqual(payload["counts"]["contextrot_sessions"], 1)
        kinds = {item["kind"] for item in payload["anomalies"]}
        self.assertTrue(
            {
                "client_lockout",
                "rule_deny_spike",
                "repeated_loop_retries",
                "context_bloat_spike",
                "degraded_guard_health",
                "malformed_ledger_lines",
            }
            <= kinds
        )
        # Stale contextrot session must NOT appear
        subjects = {item["subject"] for item in payload["anomalies"]}
        self.assertIn("fresh-sess", subjects)
        self.assertNotIn("stale-sess", subjects)

        # Truncated ledger triggers high-severity truncated_ledger anomaly
        bundle_trunc = observability.load_ledgers(self.state, max_rows=2)
        rep_trunc = observability.detect_anomalies(bundle_trunc, now=NOW, since="24h")
        self.assertIn("truncated_ledger", {a["kind"] for a in rep_trunc["anomalies"]})

    def test_six_state_prose_availability_and_on_unavailable_policy(self):
        bundle = observability.load_ledgers(self.state)
        # 1. disabled (want_prose=False)
        rep_dis = observability.detect_anomalies(bundle, now=NOW, want_prose=False)
        self.assertEqual(rep_dis["prose_state"], "disabled")

        # 2. unconfigured (want_prose=True, prose_provider=None)
        rep_unc = observability.detect_anomalies(
            bundle,
            now=NOW,
            want_prose=True,
            on_unavailable="degrade_to_deterministic",
            prose_provider=None,
        )
        self.assertEqual(rep_unc["prose_state"], "unconfigured")
        self.assertIsNone(rep_unc["prose"])

        # 3. on_unavailable=fail refuses cleanly
        with self.assertRaises(observability.ObservabilityError) as caught:
            observability.detect_anomalies(
                bundle,
                now=NOW,
                want_prose=True,
                on_unavailable="fail",
                prose_provider=lambda _p: ("busy", None),
            )
        self.assertEqual(caught.exception.code, 11)

        # 4. ready returns cleaned prose
        rep_ready = observability.detect_anomalies(
            bundle,
            now=NOW,
            want_prose=True,
            prose_provider=lambda _p: ("ready", "All quiet.\x1b[31m\nNext line."),
        )
        self.assertEqual(rep_ready["prose_state"], "ready")
        self.assertEqual(rep_ready["prose"], "All quiet. Next line.")

        # 5. unavailable / unknown degrade cleanly by default
        for st in ("busy", "unavailable", "unknown"):
            rep = observability.detect_anomalies(
                bundle,
                now=NOW,
                want_prose=True,
                prose_provider=lambda _p, s=st: (s, None),
            )
            self.assertEqual(rep["prose_state"], st)

    def test_cli_routes_help_smoke(self):
        for cmd in ("trace", "hooks", "query", "eval"):
            self.assertIn(cmd, cli.ROUTES)
            self.assertIn(cmd, cli.SUMMARY)

    def test_double_colon_workflow_injection_escaped_in_json(self):
        rendered = observability.format_json_payload(
            "shit trace", {"note": "::error::boom"}, now=NOW, ok=True
        )
        self.assertNotIn("::", rendered)
        self.assertEqual(json.loads(rendered)["note"], "::error::boom")

    def test_duplicate_json_key_rejected_by_strict_parser(self):
        with self.assertRaises(ValueError):
            observability.parse_bounded_json(b'{"a":1,"a":2}', 1024)
        with self.assertRaises(ValueError):
            observability.parse_bounded_json(b'{"a":NaN}', 1024)

    def test_state_dir_mode_0600_respected(self):
        p = self.state / "hooks" / "log.jsonl"
        _write_jsonl(p, [{"ts": "2026-12-30T11:00:00Z", "decision": "allow"}])
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

    def test_huge_integers_in_ts_and_seconds_never_raise_overflow(self):
        # R1-02: 1,000-digit integer must never trigger OverflowError in float()/isfinite()
        huge = 10**1000
        self.assertIsNone(observability.parse_timestamp(huge))
        self.assertIsNone(observability.safe_float(huge))
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r-huge",
                    "status": "finished",
                    "ts": huge,
                    "seconds": huge,
                    "exit": 0,
                }
            ],
        )
        bundle = observability.load_ledgers(self.state)
        report = observability.build_trace(bundle, now=NOW)
        self.assertEqual(report["summary"]["total_runs"], 1)

    def test_lone_surrogates_rejected_in_json_and_stripped_in_clean_str(self):
        # R1-04: escaped lone surrogates fail closed in parse_bounded_json and strip in clean_str
        with self.assertRaises(ValueError):
            observability.parse_bounded_json(b'{"msg":"\\ud800"}', 1024)
        with self.assertRaises(ValueError):
            observability.parse_bounded_json(b'{"\\udc00":"v"}', 1024)
        cleaned = observability.clean_str("hello\ud800world\udfff!")
        self.assertEqual(cleaned, "helloworld!")
        cleaned.encode("utf-8")

    def test_worker_run_started_before_window_finished_in_window_included(self):
        # R1-06: run started 8 days ago and finished today with exit=1 stays inside --since 7d
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r-long",
                    "status": "started",
                    "ts": "2026-12-22T01:00:00Z",
                    "issue": "org/repo#77",
                },
                {
                    "run": "r-long",
                    "status": "finished",
                    "ts": "2026-12-30T11:00:00Z",
                    "exit": 1,
                    "attempt": 3,
                },
            ],
        )
        bundle = observability.load_ledgers(self.state)
        trace_rep = observability.build_trace(bundle, now=NOW, since="7d")
        self.assertEqual(trace_rep["summary"]["total_runs"], 1)
        anom_rep = observability.detect_anomalies(bundle, now=NOW, since="7d")
        self.assertEqual(anom_rep["counts"]["worker_runs"], 1)
        self.assertIn(
            "repeated_loop_retries", {a["kind"] for a in anom_rep["anomalies"]}
        )

    def test_out_of_order_finish_rows_preserve_latest_ts_end(self):
        # R2-02: started before window, finished in window, then out-of-order older finish row arrives
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r-ooo",
                    "status": "started",
                    "ts": "2026-12-20T00:00:00Z",
                    "issue": "org/repo#88",
                },
                {
                    "run": "r-ooo",
                    "status": "finished",
                    "ts": "2026-12-30T11:30:00Z",
                    "issue": "org/repo#88",
                    "exit": 1,
                    "attempt": 3,
                },
                {
                    "run": "r-ooo",
                    "status": "finished",
                    "ts": "2026-12-21T01:00:00Z",
                    "issue": "org/repo#88",
                    "exit": 1,
                    "attempt": 3,
                },
            ],
        )
        bundle = observability.load_ledgers(self.state)
        trace_rep = observability.build_trace(bundle, now=NOW, since="7d")
        self.assertEqual(trace_rep["summary"]["total_runs"], 1)
        run_node = trace_rep["roots"][0]["children"][0]
        self.assertEqual(run_node["ts_end"], "2026-12-30T11:30:00Z")
        anom_rep = observability.detect_anomalies(bundle, now=NOW, since="7d")
        self.assertEqual(anom_rep["counts"]["worker_runs"], 1)
        self.assertIn(
            "repeated_loop_retries", {a["kind"] for a in anom_rep["anomalies"]}
        )

    def test_copilot_colliding_run_id_out_of_order_status_and_rule_attribution(self):
        # Copilot 5095101282: colliding run_ids across sources never cross-attach child or guard nodes
        _write_jsonl(
            self.state / "codex-runs.jsonl",
            [
                {
                    "run": "dup-1",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:00Z",
                    "issue": "org/repo#10",
                    "exit": 0,
                }
            ],
        )
        _write_jsonl(
            self.state / "agy-runs.jsonl",
            [
                {
                    "run": "dup-1",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:01Z",
                    "issue": "org/repo#20",
                    "exit": 0,
                },
                {
                    "run": "agy-child",
                    "parent_run_id": "dup-1",
                    "status": "finished",
                    "ts": "2026-12-30T10:00:02Z",
                    "exit": 0,
                },
            ],
        )
        _write_jsonl(
            self.state / "hooks" / "log.jsonl",
            [
                {
                    "ts": "2026-12-30T10:00:03Z",
                    "decision": "deny",
                    "run_id": "dup-1",
                    "rules": ["issue-card"],
                },
                {
                    "ts": "2026-12-30T10:00:04Z",
                    "decision": "deny",
                    "rules": ["issue-card"],
                },
                {
                    "ts": "2026-12-30T10:00:05Z",
                    "decision": "deny",
                    "rules": ["issue-card"],
                },
                {
                    "ts": "2026-12-30T10:00:06Z",
                    "decision": "deny",
                    "rules": ["issue-card"],
                },
            ],
        )
        # Copilot 5095101338: newer ok completion is not overwritten by older failed row
        _write_jsonl(
            self.state / "worker-runs.jsonl",
            [
                {
                    "run": "r-term",
                    "status": "ok",
                    "ts": "2026-12-30T11:30:00Z",
                    "issue": "org/repo#30",
                    "exit": 0,
                    "seconds": 5.0,
                    "tokens": 100,
                },
                {
                    "run": "r-term",
                    "status": "failed",
                    "ts": "2026-12-30T10:00:00Z",
                    "issue": "org/repo#30",
                    "exit": 1,
                    "seconds": 99.0,
                    "tokens": 999,
                },
            ],
        )

        bundle = observability.load_ledgers(self.state)
        rep20 = observability.build_trace(bundle, now=NOW, issue="#20")
        self.assertEqual(rep20["summary"]["total_runs"], 2)
        agy_parent = rep20["roots"][0]["children"][0]
        self.assertEqual(agy_parent["node_id"], "agy-runs:dup-1")
        self.assertEqual(
            [c["node_id"] for c in agy_parent["children"]], ["agy-runs:agy-child"]
        )
        # Source-less guard referencing ambiguous dup-1 must not attach to #10 or #20
        rep10 = observability.build_trace(bundle, now=NOW, issue="#10")
        self.assertEqual(rep10["summary"]["guard_denies"], 0)
        self.assertEqual(rep20["summary"]["guard_denies"], 0)

        # Out-of-order terminal status stays ok / exit=0 from newest timestamp
        rep30 = observability.build_trace(bundle, now=NOW, issue="#30")
        term_node = rep30["roots"][0]["children"][0]
        self.assertEqual(term_node["status"], "ok")
        self.assertEqual(term_node["exit_code"], 0)
        self.assertEqual(term_node["seconds"], 5.0)
        self.assertEqual(term_node["tokens"], 100)

        # Copilot 5095101379: rule_deny_spike maps to documented rule_deny_spike attribution
        anom = observability.detect_anomalies(bundle, now=NOW, since="24h")
        attr_by_code = {a["code"]: a for a in anom["attributions"]}
        self.assertIn("rule_deny_spike", attr_by_code)
        self.assertEqual(
            attr_by_code["rule_deny_spike"]["rule"], "guard-rule-deny-spike"
        )
        self.assertNotIn("issue-card", attr_by_code)


if __name__ == "__main__":
    unittest.main()
